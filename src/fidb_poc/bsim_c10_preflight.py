"""Read-only, fail-closed pre-arm checks for the bounded C10 BSim campaign.

The only writes performed here are create-only JSON receipts.  In particular,
this module never updates a coordinator ledger, arms a campaign, starts a
capture, or creates a BSim database.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tempfile
import tomllib
from types import ModuleType
from typing import Any, Callable, Mapping

from fidb_poc.bsim_c10_resources import (
    resolve_from_files,
    validate_resolution_receipt,
    write_receipt_exclusive as write_worker_receipt_exclusive,
)
from fidb_poc.bsim_c10_work import ledger_status as c10_ledger_status
from fidb_poc.bsim_evidence import materialize_runtime_manifest
from fidb_poc.coordinator import CoordinatorError, inspect_coordinator_workload
from fidb_poc.source_packs import source_pack_status

SCHEMA_VERSION = "fidb-bsim-c10-preflight/v1"
PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
RUNTIME_BASE = Path("var/fidb-bsim")
EXPECTED_LIBRARIES = 10
EXPECTED_CELLS = 2_220
EXPECTED_CANARIES = 10
MAX_VALIDITY_SECONDS = 300
REQUIRED_PREFLIGHT_GATES = frozenset(
    {
        "generated-plan-recompute",
        "ignored-runtime-roots",
        "materialized-manifest-recompute",
        "plan-pinned-files",
        "full-runtime-rehash",
        "source-cache-10-of-10",
        "c10-ledger-post-canary-state",
        "historical-c53-ledger-idle",
        "main-fid-queue-idle",
        "live-hardware-and-first-production-chunk",
    }
)
REQUIRED_PREFLIGHT_BINDINGS = frozenset(
    {
        "plan",
        "intent",
        "runtime_paths",
        "manifest",
        "selected_population",
        "dispatch",
        "plan_pins",
        "runtime_tree",
        "source_cache",
        "c10_ledger",
        "historical_c53_ledger",
        "fid_queue",
        "worker_resolution",
    }
)
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


class C10PreflightError(ValueError):
    """The C10 campaign is not safe to arm."""


class _GateFailure(C10PreflightError):
    def __init__(self, gate: str, cause: Exception):
        super().__init__(str(cause))
        self.gate = gate
        self.cause = cause


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise C10PreflightError(f"{label} must be a table/object")
    return value


def _list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise C10PreflightError(f"{label} must be a list")
    return value


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise C10PreflightError(f"{label} must be a lowercase SHA-256")
    return value


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise C10PreflightError(f"could not read {label}: {path}") from error
    return dict(_mapping(value, label))


def _load_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise C10PreflightError(f"could not read {label}: {path}") from error
    return dict(_mapping(value, label))


def _inside(project_root: Path, value: Path | str, label: str) -> Path:
    candidate = Path(value)
    resolved = (
        candidate.expanduser().resolve()
        if candidate.is_absolute()
        else (project_root / candidate).resolve()
    )
    try:
        resolved.relative_to(project_root)
    except ValueError as error:
        raise C10PreflightError(f"{label} escapes the project root") from error
    return resolved


def _runtime_path(project_root: Path, value: object, label: str) -> Path:
    if not isinstance(value, (str, Path)) or not str(value):
        raise C10PreflightError(f"{label} must be a non-empty path")
    path = _inside(project_root, Path(value), label)
    base = (project_root / RUNTIME_BASE).resolve()
    try:
        path.relative_to(base)
    except ValueError as error:
        raise C10PreflightError(f"{label} must remain below var/fidb-bsim") from error
    return path


def _file_reference(path: Path, project_root: Path) -> dict[str, Any]:
    try:
        spelling = path.resolve().relative_to(project_root).as_posix()
    except ValueError:
        spelling = str(path.resolve())
    return {
        "path": spelling,
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


def _regular_file(path: Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise C10PreflightError(f"{label} is unavailable or unsafe: {path}")


def _read_repository_module(path: Path, expected_sha256: str, label: str) -> bytes:
    """Read and verify one reviewed repository helper before any execution."""

    _regular_file(path, label)
    try:
        source = path.read_bytes()
    except OSError as error:
        raise C10PreflightError(f"could not read {label}: {path}") from error
    if hashlib.sha256(source).hexdigest() != expected_sha256:
        raise C10PreflightError(f"{label} digest changed")
    return source


def _load_repository_module(path: Path, source: bytes, label: str) -> ModuleType:
    """Execute already verified repository bytes without importing ``scripts``.

    ``fidb_poc`` is independently installable, while campaign materializers are
    intentionally repository commands rather than wheel contents.  Preflight
    still needs their exact deterministic implementations, so resolve the
    reviewed file below the caller's explicit project root.  Hash the bytes
    before compiling those same bytes so unreviewed code is never executed.
    """

    module_name = (
        "_fidb_poc_repository_" + hashlib.sha256(str(path).encode("utf-8")).hexdigest()
    )
    module = ModuleType(module_name)
    module.__file__ = str(path)
    module.__package__ = ""
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as error:
        raise C10PreflightError(f"could not load {label}: {path}") from error
    return module


def _repository_builders(project_root: Path, plan: Mapping[str, Any]) -> tuple[
    Callable[[Path], str],
    Callable[..., dict[str, Any]],
    Callable[[Mapping[str, Any]], str],
]:
    """Return exact, lazily loaded authority and manifest builders."""

    execution = _mapping(plan.get("execution"), "plan execution")

    def pinned_helper(
        path_key: str, digest_key: str, exact_relative: str, label: str
    ) -> tuple[Path, bytes, str]:
        if execution.get(path_key) != exact_relative:
            raise C10PreflightError(
                f"execution.{path_key} is not the supported repository helper"
            )
        path = _inside(project_root, exact_relative, label)
        expected = _digest(execution.get(digest_key), f"execution.{digest_key}")
        return path, _read_repository_module(path, expected, label), label

    authority_source = pinned_helper(
        "authority_generator",
        "authority_generator_sha256",
        "scripts/materialize_bsim_c10_authority.py",
        "C10 authority materializer",
    )
    planner_source = pinned_helper(
        "work_materializer",
        "work_materializer_sha256",
        "scripts/plan_bsim_c10.py",
        "C10 work-plan materializer",
    )
    authority_module = _load_repository_module(*authority_source)
    planner_module = _load_repository_module(*planner_source)
    values = (
        getattr(authority_module, "build_authority", None),
        getattr(planner_module, "build_manifest", None),
        getattr(planner_module, "render_manifest", None),
    )
    if not all(callable(value) for value in values):
        raise C10PreflightError(
            "C10 repository materializers do not expose the required builders"
        )
    return values  # type: ignore[return-value]


def _generation_intent(project_root: Path, plan: Mapping[str, Any]) -> Path:
    """Resolve and independently verify the intent bound by this plan."""

    generation = _mapping(plan.get("generation"), "plan generation")
    spelling = generation.get("intent")
    if not isinstance(spelling, str) or not spelling:
        raise C10PreflightError("generation.intent has no path")
    intent = _inside(project_root, spelling, "generation.intent")
    _regular_file(intent, "generation.intent")
    expected = _digest(generation.get("intent_sha256"), "generation.intent_sha256")
    if sha256_file(intent) != expected:
        raise C10PreflightError("generation intent digest changed")
    return intent


def _recompute_plan(project_root: Path, intent: Path, plan: Mapping[str, Any]) -> str:
    build_authority, _build_manifest, _render_manifest = _repository_builders(
        project_root, plan
    )
    try:
        return build_authority(intent)
    except Exception as error:
        raise C10PreflightError("could not recompute generated C10 plan") from error


def _recompute_manifest(
    project_root: Path, plan_path: Path, plan: Mapping[str, Any]
) -> str:
    _build_authority, build_manifest, render_manifest = _repository_builders(
        project_root, plan
    )
    try:
        return render_manifest(build_manifest(project_root, plan_path))
    except Exception as error:
        raise C10PreflightError(
            "could not recompute materialized C10 manifest"
        ) from error


def _sqlite_file_identity(path: Path, label: str, *, required: bool) -> dict[str, Any]:
    """Return a content and filesystem identity without following symlinks."""

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        if required:
            raise C10PreflightError(f"{label} is unavailable: {path}") from None
        return {"exists": False}
    except OSError as error:
        raise C10PreflightError(f"{label} is unavailable or unsafe: {path}") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise C10PreflightError(f"{label} is not a regular file: {path}")
        digest = hashlib.sha256()
        while block := os.read(descriptor, 1024 * 1024):
            digest.update(block)
        after = os.fstat(descriptor)
        identity_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, key) != getattr(after, key) for key in identity_fields):
            raise C10PreflightError(f"{label} changed while it was being inspected")
    except OSError as error:
        raise C10PreflightError(f"could not hash {label}: {path}") from error
    finally:
        os.close(descriptor)
    return {
        "exists": True,
        "device": after.st_dev,
        "inode": after.st_ino,
        "bytes": after.st_size,
        "mtime_ns": after.st_mtime_ns,
        "ctime_ns": after.st_ctime_ns,
        "sha256": digest.hexdigest(),
    }


def _sqlite_file_set_identity(ledger: Path, label: str) -> dict[str, Any]:
    """Snapshot the main SQLite file and both possible WAL sidecars."""

    return {
        "main": _sqlite_file_identity(ledger, label, required=True),
        "wal": _sqlite_file_identity(
            Path(f"{ledger}-wal"), f"{label} WAL", required=False
        ),
        "shm": _sqlite_file_identity(
            Path(f"{ledger}-shm"), f"{label} SHM", required=False
        ),
    }


def _connect_sqlite_read_only(
    ledger: Path, label: str, *, timeout_seconds: int = 30
) -> sqlite3.Connection:
    """Open an existing SQLite database without write or create authority."""

    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or timeout_seconds <= 0
    ):
        raise C10PreflightError("SQLite inspection timeout must be positive")
    uri = f"{ledger.resolve().as_uri()}?mode=ro&immutable=1"
    try:
        connection = sqlite3.connect(
            uri, uri=True, timeout=float(timeout_seconds), isolation_level=None
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        query_only = connection.execute("PRAGMA query_only").fetchone()
        if query_only is None or int(query_only[0]) != 1:
            connection.close()
            raise C10PreflightError(f"{label} did not enter query-only mode")
        return connection
    except C10PreflightError:
        raise
    except sqlite3.Error as error:
        raise C10PreflightError(f"could not open {label} read-only") from error


def _stable_sqlite_status(
    ledger: Path,
    reader: Callable[[sqlite3.Connection], dict[str, Any]],
    label: str,
    *,
    timeout_seconds: int = 30,
    expected_main_sha256: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read one SQLite snapshot and reject main/WAL/SHM identity drift."""

    before = _sqlite_file_set_identity(ledger, label)
    wal = before["wal"]
    if wal.get("exists") and wal.get("bytes") != 0:
        raise C10PreflightError(
            f"{label} has a non-empty WAL and cannot be inspected immutably"
        )
    if (
        expected_main_sha256 is not None
        and before["main"].get("sha256") != expected_main_sha256
    ):
        raise C10PreflightError(f"{label} digest differs from the generated plan")
    connection = _connect_sqlite_read_only(
        ledger, label, timeout_seconds=timeout_seconds
    )
    try:
        connection.execute("BEGIN")
        status = reader(connection)
        connection.rollback()
    except C10PreflightError:
        raise
    except sqlite3.Error as error:
        raise C10PreflightError(f"could not inspect {label} read-only") from error
    finally:
        connection.close()
    after = _sqlite_file_set_identity(ledger, label)
    if before != after:
        raise C10PreflightError(
            f"{label} main/WAL/SHM identity changed during preflight"
        )
    return status, after


def _plan_contract(plan: Mapping[str, Any]) -> None:
    if plan.get("schema_version") != PLAN_SCHEMA:
        raise C10PreflightError("unsupported generated C10 plan schema")
    if plan.get("state") != "approved-disarmed":
        raise C10PreflightError("generated C10 plan is not approved-disarmed")
    if plan.get("portable_signatures_only") is not True:
        raise C10PreflightError("C10 plan is not portable-signatures-only")
    if plan.get("postgresql_materialization") is not False:
        raise C10PreflightError("C10 plan does not forbid PostgreSQL materialization")
    selection = _mapping(plan.get("selection"), "plan selection")
    if (
        selection.get("expected_libraries") != EXPECTED_LIBRARIES
        or selection.get("expected_exact_cells") != EXPECTED_CELLS
        or selection.get("expected_cells_per_library") != 222
    ):
        raise C10PreflightError("generated plan does not bind the exact 2,220-cell C10")
    execution = _mapping(plan.get("execution"), "plan execution")
    if (
        execution.get("hard_max_workers") != 10
        or execution.get("production_workers") != 10
        or execution.get(
            "max_active_library_batches", execution.get("max_active_chunks")
        )
        != 1
        or execution.get("stop_on_first_failure") is not True
        or execution.get("require_idle_fid_ledger_before_arm") is not True
        or execution.get("require_historical_c53_ledger_disarmed") is not True
    ):
        raise C10PreflightError("generated plan weakens the reviewed execution limits")
    for key in (
        "historical_c53_work_ledger",
        "historical_c53_campaign_id",
        "main_fid_work_ledger",
    ):
        if not isinstance(execution.get(key), str) or not execution[key]:
            raise C10PreflightError(f"execution.{key} must be a non-empty string")
    for key in (
        "historical_c53_work_ledger_sha256",
        "historical_c53_expected_plan_digest",
        "historical_c53_expected_manifest_digest",
        "historical_c53_expected_source_population_digest",
    ):
        _digest(execution.get(key), f"execution.{key}")
    catalogue = _mapping(plan.get("catalogue"), "plan catalogue")
    if (
        catalogue.get("live_backend") != "disabled-portable-signatures-only"
        or catalogue.get("live_materialization_state") != "not-authorized"
    ):
        raise C10PreflightError(
            "generated plan does not disable live BSim materialization"
        )


def _resolve_pin(project_root: Path, spelling: object, label: str) -> Path:
    if not isinstance(spelling, str) or not spelling:
        raise C10PreflightError(f"{label} has no path")
    candidate = Path(spelling)
    path = (
        candidate.resolve()
        if candidate.is_absolute()
        else (project_root / candidate).resolve()
    )
    if not candidate.is_absolute():
        try:
            path.relative_to(project_root)
        except ValueError as error:
            raise C10PreflightError(f"{label} escapes the project root") from error
    _regular_file(path, label)
    return path


def verify_plan_pins(project_root: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    """Rehash every file identity carried by the generated plan and dispatch."""

    pins: list[tuple[str, Path, str]] = []
    consumed: set[tuple[str, str]] = set()

    def add(
        section_name: str,
        path_key: str,
        digest_key: str,
        *,
        path_override: object | None = None,
    ) -> None:
        section = _mapping(plan.get(section_name), f"plan {section_name}")
        expected = _digest(section.get(digest_key), f"{section_name}.{digest_key}")
        path = _resolve_pin(
            project_root,
            section.get(path_key) if path_override is None else path_override,
            f"{section_name}.{path_key}",
        )
        pins.append((f"{section_name}.{digest_key}", path, expected))
        consumed.add((section_name, digest_key))

    add("source_population", "authority", "authority_sha256")
    add("source_population", "safeguard_receipt", "safeguard_receipt_sha256")
    add("source_population", "ledger_snapshot", "ledger_snapshot_sha256")
    add("generation", "intent", "intent_sha256")
    add("selection", "source_authority", "source_authority_sha256")
    add("analysis_policy_bridge", "path", "sha256")
    add("dispatch", "path", "sha256")

    for path_key, digest_key in (
        ("ghidra_application_properties", "ghidra_application_properties_sha256"),
        ("ghidra_runtime_manifest_object_key", "ghidra_runtime_manifest_sha256"),
        ("bsim_jar", "bsim_jar_sha256"),
        ("generic_jar", "generic_jar_sha256"),
        ("decompiler_jar", "decompiler_jar_sha256"),
        ("software_modeling_jar", "software_modeling_jar_sha256"),
        ("base_jar", "base_jar_sha256"),
        ("native_decompiler", "native_decompiler_sha256"),
        ("configuration_path", "configuration_sha256"),
        ("weights_path", "weights_sha256"),
        ("bsim_launcher", "bsim_launcher_sha256"),
    ):
        add("profile", path_key, digest_key)

    execution = _mapping(plan.get("execution"), "plan execution")
    profile_aliases = {
        "exporter_sha256": execution.get("capture_driver")
        and _mapping(plan.get("profile"), "plan profile").get("bsim_jar"),
        "semantic_normalizer_sha256": execution.get("evidence_module"),
        "inventory_reconciler_sha256": execution.get("evidence_module"),
        "program_inventory_exporter_sha256": execution.get(
            "program_inventory_exporter"
        ),
        "capture_driver_sha256": execution.get("capture_driver"),
        "sealed_import_driver_sha256": execution.get("sealed_import_driver"),
        "sealed_object_module_sha256": execution.get("sealed_object_module"),
        "capture_verifier_sha256": execution.get("capture_verifier"),
        "catalogue_builder_sha256": "scripts/build_bsim_capture_catalogue.py",
    }
    for digest_key, path in profile_aliases.items():
        add(
            "profile",
            digest_key.removesuffix("_sha256"),
            digest_key,
            path_override=path,
        )

    for key, value in execution.items():
        digest_key = f"{key}_sha256"
        if digest_key in execution:
            expected = _digest(execution[digest_key], f"execution.{digest_key}")
            path = _resolve_pin(project_root, value, f"execution.{key}")
            pins.append((f"execution.{digest_key}", path, expected))
            consumed.add(("execution", digest_key))

    raw_qualification_execution = plan.get("qualification_execution")
    if raw_qualification_execution is not None:
        qualification_execution = _mapping(
            raw_qualification_execution, "plan qualification_execution"
        )
        for key, value in qualification_execution.items():
            digest_key = f"{key}_sha256"
            if digest_key in qualification_execution:
                expected = _digest(
                    qualification_execution[digest_key],
                    f"qualification_execution.{digest_key}",
                )
                path = _resolve_pin(
                    project_root,
                    value,
                    f"qualification_execution.{key}",
                )
                pins.append((f"qualification_execution.{digest_key}", path, expected))
                consumed.add(("qualification_execution", digest_key))

    add("catalogue", "evidence_schema", "evidence_schema_sha256")
    add(
        "catalogue",
        "database_generation_schema",
        "database_generation_schema_sha256",
    )
    profile = _mapping(plan.get("profile"), "plan profile")
    if isinstance(plan.get("database_index"), dict):
        add(
            "database_index",
            "capture_template",
            "capture_template_sha256",
            path_override=profile.get("configuration_path"),
        )

    semantic_digests = {("source_population", "population_sha256")}
    for section_name, value in plan.items():
        if not isinstance(value, dict):
            continue
        for key, candidate in value.items():
            if not isinstance(candidate, str):
                continue
            if key.endswith("_sha256") or key == "sha256":
                identity = (section_name, key)
                if identity not in consumed and identity not in semantic_digests:
                    raise C10PreflightError(
                        f"unhandled generated-plan digest binding: {section_name}.{key}"
                    )

    dispatch_section = _mapping(plan.get("dispatch"), "plan dispatch")
    dispatch_path = _resolve_pin(project_root, dispatch_section.get("path"), "dispatch")
    dispatch = _load_toml(dispatch_path, "workload dispatch")
    for ordinal, row in enumerate(
        _list(dispatch.get("benchmark"), "dispatch benchmarks"), start=1
    ):
        benchmark = _mapping(row, f"dispatch benchmark {ordinal}")
        for path_key, digest_key in (
            ("policy", "policy_sha256"),
            ("result", "result_sha256"),
        ):
            path = _resolve_pin(
                project_root,
                benchmark.get(path_key),
                f"dispatch benchmark {ordinal} {path_key}",
            )
            expected = _digest(
                benchmark.get(digest_key),
                f"dispatch benchmark {ordinal} {digest_key}",
            )
            pins.append((f"dispatch.benchmark[{ordinal}].{digest_key}", path, expected))

    observed: dict[tuple[Path, str], dict[str, Any]] = {}
    bindings: list[dict[str, Any]] = []
    for name, path, expected in pins:
        cache_key = (path, expected)
        if cache_key not in observed:
            actual = sha256_file(path)
            if actual != expected:
                raise C10PreflightError(f"plan-pinned file digest mismatch: {name}")
            try:
                spelling = path.relative_to(project_root).as_posix()
            except ValueError:
                spelling = str(path)
            observed[cache_key] = {
                "path": spelling,
                "sha256": actual,
                "bytes": path.stat().st_size,
            }
        bindings.append({"name": name, **observed[cache_key]})
    return {"binding_count": len(bindings), "bindings": bindings}


def verify_runtime_tree(project_root: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    """Recompute the full Ghidra runtime manifest, not merely its CAS object hash."""

    profile = _mapping(plan.get("profile"), "plan profile")
    runtime_value = profile.get("ghidra_runtime_root")
    if not isinstance(runtime_value, str) or not runtime_value:
        raise C10PreflightError("profile has no Ghidra runtime root")
    runtime_root = Path(runtime_value).resolve()
    expected = _digest(
        profile.get("ghidra_runtime_manifest_sha256"),
        "profile Ghidra runtime-manifest digest",
    )
    with tempfile.TemporaryDirectory(prefix="fidb-bsim-c10-preflight-") as temporary:
        result = materialize_runtime_manifest(
            runtime_root, Path(temporary) / "ghidra-runtime.manifest"
        )
    manifest = _mapping(result.get("manifest"), "runtime manifest result")
    if manifest.get("sha256") != expected:
        raise C10PreflightError("live Ghidra runtime differs from the generated plan")
    return {
        "root": str(runtime_root),
        "schema_version": result.get("schema_version"),
        "files": result.get("files"),
        "manifest_sha256": expected,
        "manifest_bytes": manifest.get("bytes"),
    }


def verify_source_cache(project_root: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    selection = _mapping(plan.get("selection"), "plan selection")
    source_path = _inside(
        project_root, str(selection.get("source_authority")), "source authority"
    )
    status = source_pack_status(project_root, source_path)
    summary = _mapping(status.get("summary"), "source-cache summary")
    if (
        summary.get("selected_sources") != EXPECTED_LIBRARIES
        or summary.get("verified_cached_sources") != EXPECTED_LIBRARIES
        or summary.get("missing_or_broken_sources") != 0
        or summary.get("ready") is not True
    ):
        raise C10PreflightError("C10 source cache is not 10/10 checksum-verified")
    rows = _list(status.get("sources"), "source-cache rows")
    ordered = _list(selection.get("ordered_libraries"), "ordered C10 libraries")
    if [row.get("id") for row in rows if isinstance(row, dict)] != ordered:
        raise C10PreflightError("source-cache status differs from C10 rank order")
    return {
        "catalog": {
            "path": source_path.relative_to(project_root).as_posix(),
            "sha256": status.get("catalog_sha256"),
        },
        "summary": dict(summary),
        "sources": [
            {
                "rank": row.get("rank"),
                "id": row.get("id"),
                "version": row.get("version"),
                "sha256": row.get("sha256"),
                "cache": dict(_mapping(row.get("cache"), "source cache entry")),
            }
            for row in rows
            if isinstance(row, dict)
        ],
    }


def _stable_status(
    ledger: Path, reader: Callable[[Path], dict[str, Any]], label: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    before = _sqlite_file_set_identity(ledger, label)
    status = reader(ledger)
    after = _sqlite_file_set_identity(ledger, label)
    if before != after:
        raise C10PreflightError(
            f"{label} main/WAL/SHM identity changed during preflight"
        )
    return status, after


def _historical_status_from_connection(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    rows = connection.execute("SELECT * FROM campaign").fetchmany(2)
    if len(rows) != 1:
        raise C10PreflightError(
            "historical C53 ledger must contain exactly one campaign"
        )
    chunks = {
        str(row["state"]): int(row["count"])
        for row in connection.execute(
            "SELECT state,count(*) AS count FROM chunk GROUP BY state"
        )
    }
    jobs = {
        str(row["state"]): int(row["count"])
        for row in connection.execute(
            "SELECT state,count(*) AS count FROM job GROUP BY state"
        )
    }
    running = [
        str(row[0])
        for row in connection.execute(
            "SELECT chunk_id FROM chunk WHERE state='running' ORDER BY chunk_id"
        )
    ]
    return {
        "schema_version": "fidb-bsim-work-ledger-status/v1",
        "campaign": dict(rows[0]),
        "chunks": chunks,
        "jobs": jobs,
        "running_chunks": running,
    }


def _fid_status_from_connection(connection: sqlite3.Connection) -> dict[str, Any]:
    try:
        workload = inspect_coordinator_workload(connection)
    except CoordinatorError as error:
        raise C10PreflightError(
            "main FID ledger has no valid coordinator workload identity"
        ) from error
    if workload != "fid":
        raise C10PreflightError("main FID ledger workload is not FID")
    state_rows = connection.execute(
        "SELECT armed,paused FROM coordinator_state WHERE singleton=1"
    ).fetchmany(2)
    if len(state_rows) != 1:
        raise C10PreflightError(
            "main FID ledger must contain exactly one coordinator state"
        )
    state = state_rows[0]
    if state["armed"] not in (0, 1) or state["paused"] not in (0, 1):
        raise C10PreflightError("main FID ledger has invalid coordinator state")
    counts_row = connection.execute("""
        SELECT
          COALESCE(SUM(CASE WHEN jobs.state='queued' THEN 1 ELSE 0 END),0) AS queued,
          COALESCE(SUM(CASE WHEN jobs.state='leased' THEN 1 ELSE 0 END),0) AS leased,
          COALESCE(SUM(CASE WHEN jobs.state='running' THEN 1 ELSE 0 END),0) AS running,
          COALESCE(SUM(CASE WHEN jobs.state='failed' THEN 1 ELSE 0 END),0) AS failed
        FROM jobs JOIN batches ON batches.batch_id=jobs.batch_id
        WHERE jobs.active=1 AND batches.active=1
        """).fetchone()
    if counts_row is None:
        raise C10PreflightError("main FID ledger job counts are unavailable")
    armed = bool(state["armed"])
    paused = bool(state["paused"])
    return {
        "schema_version": "fidb-bsim-c10-fid-queue-read-only-status/v1",
        "status": "disarmed" if not armed else ("paused" if paused else "armed"),
        "armed": armed,
        "paused": paused,
        "counts": {
            key: int(counts_row[key])
            for key in ("queued", "leased", "running", "failed")
        },
    }


def verify_c10_ledger(
    project_root: Path,
    plan: Mapping[str, Any],
    manifest: Mapping[str, Any],
    ledger: Path,
    plan_path: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    expected_ledger = _inside(
        project_root, str(outputs.get("work_ledger")), "planned C10 ledger"
    )
    if ledger != expected_ledger:
        raise C10PreflightError("requested C10 ledger differs from the generated plan")
    status, ledger_files = _stable_status(ledger, c10_ledger_status, "C10 ledger")
    ledger_sha = str(ledger_files["main"]["sha256"])
    campaign = _mapping(status.get("campaign"), "C10 ledger campaign")
    counts = _mapping(manifest.get("counts"), "manifest counts")
    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    selected_sha = _digest(
        manifest.get("selected_population_sha256"), "selected-population digest"
    )
    expected = {
        "plan_sha256": sha256_file(plan_path),
        "manifest_sha256": sha256_file(manifest_path),
        "selected_population_sha256": selected_sha,
        "dispatch_sha256": dispatch.get("sha256"),
        "expected_libraries": EXPECTED_LIBRARIES,
        "expected_jobs": EXPECTED_CELLS,
        "expected_canary_chunks": EXPECTED_CANARIES,
        "expected_production_chunks": counts.get("production_chunks"),
        "expected_chunks": counts.get("chunks"),
    }
    mismatched = [key for key, value in expected.items() if campaign.get(key) != value]
    if mismatched:
        raise C10PreflightError(
            "C10 ledger authority binding mismatch: " + ", ".join(mismatched)
        )
    if campaign.get("state") != "disarmed":
        raise C10PreflightError("C10 ledger is not disarmed")
    if campaign.get("preflight_receipt_sha256") is not None:
        raise C10PreflightError("C10 ledger already records a preflight receipt")

    chunks = _mapping(status.get("chunks"), "C10 chunk counts")
    jobs = _mapping(status.get("jobs"), "C10 job counts")
    expected_production_chunks = int(counts["production_chunks"])
    allowed_chunk_counts = {
        "complete": EXPECTED_CANARIES,
        "planned": expected_production_chunks,
    }
    if any(
        chunks.get(state, 0) != value for state, value in allowed_chunk_counts.items()
    ):
        raise C10PreflightError(
            "C10 ledger does not have exactly ten completed canaries"
        )
    if any(chunks.get(state, 0) for state in ("running", "failed")) or set(chunks) - {
        "complete",
        "planned",
    }:
        raise C10PreflightError(
            "C10 ledger contains an active, failed, or unknown chunk"
        )
    if (
        jobs.get("complete", 0) != EXPECTED_CANARIES
        or jobs.get("planned", 0) != EXPECTED_CELLS - EXPECTED_CANARIES
        or jobs.get("running", 0) != 0
        or jobs.get("failed", 0) != 0
        or set(jobs) - {"complete", "planned"}
    ):
        raise C10PreflightError(
            "C10 ledger job state is not the exact post-canary state"
        )
    if status.get("running_chunks") != []:
        raise C10PreflightError("C10 ledger reports a running chunk")
    next_chunk = _mapping(status.get("next_chunk"), "C10 next chunk")
    if next_chunk.get("kind") != "production" or next_chunk.get("state") != "planned":
        raise C10PreflightError("C10 ledger next chunk is not planned production")

    qualifications = _list(status.get("qualifications"), "C10 qualifications")
    libraries = _list(manifest.get("libraries"), "manifest libraries")
    expected_pairs = [
        (row.get("library_id"), row.get("workload_stratum_id"))
        for row in libraries
        if isinstance(row, dict)
    ]
    actual_pairs = [
        (row.get("library_id"), row.get("workload_stratum_id"))
        for row in qualifications
        if isinstance(row, dict)
    ]
    if len(qualifications) != EXPECTED_LIBRARIES or actual_pairs != expected_pairs:
        raise C10PreflightError(
            "C10 ledger does not contain the exact ten qualifications"
        )
    qualification_root = _runtime_path(
        project_root, outputs.get("qualification_root"), "qualification root"
    )
    qualification_refs = []
    for row in qualifications:
        item = _mapping(row, "C10 qualification")
        if item.get("state") != "qualified":
            raise C10PreflightError("a C10 workload stratum is not qualified")
        receipt_sha = _digest(
            item.get("receipt_sha256"), "qualification receipt digest"
        )
        stratum = str(item.get("workload_stratum_id"))
        if _SAFE_TOKEN.fullmatch(stratum) is None:
            raise C10PreflightError("qualification has an unsafe workload-stratum ID")
        receipt_path = qualification_root / f"{stratum}.json"
        _regular_file(receipt_path, "qualification receipt")
        if sha256_file(receipt_path) != receipt_sha:
            raise C10PreflightError(f"qualification receipt changed: {stratum}")
        qualification_refs.append(
            {
                "library_id": item.get("library_id"),
                "workload_stratum_id": stratum,
                "path": receipt_path.relative_to(project_root).as_posix(),
                "sha256": receipt_sha,
            }
        )
    return {
        "path": ledger.relative_to(project_root).as_posix(),
        "sha256": ledger_sha,
        "sqlite_files": ledger_files,
        "status_sha256": canonical_sha256(status),
        "campaign": dict(campaign),
        "chunks": dict(chunks),
        "jobs": dict(jobs),
        "qualifications": qualification_refs,
        "next_chunk": dict(next_chunk),
    }


def verify_historical_ledger(
    project_root: Path,
    ledger: Path,
    plan: Mapping[str, Any],
) -> dict[str, Any]:
    execution = _mapping(plan.get("execution"), "plan execution")
    expected_ledger = _inside(
        project_root,
        execution.get("historical_c53_work_ledger"),
        "planned historical C53 ledger",
    )
    if ledger != expected_ledger:
        raise C10PreflightError(
            "requested historical C53 ledger differs from the generated plan"
        )
    expected_ledger_sha = _digest(
        execution.get("historical_c53_work_ledger_sha256"),
        "execution.historical_c53_work_ledger_sha256",
    )
    status, ledger_files = _stable_sqlite_status(
        ledger,
        _historical_status_from_connection,
        "historical C53 ledger",
        expected_main_sha256=expected_ledger_sha,
    )
    ledger_sha = str(ledger_files["main"]["sha256"])
    campaign = _mapping(status.get("campaign"), "historical C53 campaign")
    chunks = _mapping(status.get("chunks"), "historical C53 chunk counts")
    jobs = _mapping(status.get("jobs"), "historical C53 job counts")
    expected_campaign = {
        "campaign_id": execution.get("historical_c53_campaign_id"),
        "plan_sha256": _digest(
            execution.get("historical_c53_expected_plan_digest"),
            "execution.historical_c53_expected_plan_digest",
        ),
        "manifest_sha256": _digest(
            execution.get("historical_c53_expected_manifest_digest"),
            "execution.historical_c53_expected_manifest_digest",
        ),
        "source_population_sha256": _digest(
            execution.get("historical_c53_expected_source_population_digest"),
            "execution.historical_c53_expected_source_population_digest",
        ),
    }
    mismatched = [
        key for key, value in expected_campaign.items() if campaign.get(key) != value
    ]
    if mismatched:
        raise C10PreflightError(
            "historical C53 campaign authority mismatch: " + ", ".join(mismatched)
        )
    if campaign.get("state") != "disarmed":
        raise C10PreflightError("historical C53 ledger is not disarmed")
    if (
        chunks.get("running", 0)
        or jobs.get("running", 0)
        or status.get("running_chunks")
    ):
        raise C10PreflightError("historical C53 ledger still has running work")
    return {
        "path": ledger.relative_to(project_root).as_posix(),
        "sha256": ledger_sha,
        "sqlite_files": ledger_files,
        "status_sha256": canonical_sha256(status),
        "campaign": dict(campaign),
        "chunks": dict(chunks),
        "jobs": dict(jobs),
    }


def read_fid_queue_status(
    project_root: Path, ledger: Path, *, timeout_seconds: int = 30
) -> dict[str, Any]:
    status, ledger_files = _stable_sqlite_status(
        ledger,
        _fid_status_from_connection,
        "main FID ledger",
        timeout_seconds=timeout_seconds,
    )
    counts = _mapping(status.get("counts"), "FID queue counts")
    if (
        status.get("status") != "disarmed"
        or status.get("armed") is not False
        or status.get("paused") is not True
        or any(
            counts.get(key, 0) != 0 for key in ("queued", "leased", "running", "failed")
        )
    ):
        raise C10PreflightError("main FID queue is not disarmed, paused, and idle")
    return {
        "path": ledger.relative_to(project_root).as_posix(),
        "sha256": ledger_files["main"]["sha256"],
        "sqlite_files": ledger_files,
        "status_sha256": canonical_sha256(status),
        "status": status,
    }


def verify_fid_queue(
    project_root: Path,
    ledger: Path,
    plan: Mapping[str, Any],
    *,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Require the plan-selected mutable FID ledger, then inspect it read-only."""

    execution = _mapping(plan.get("execution"), "plan execution")
    expected_ledger = _inside(
        project_root,
        execution.get("main_fid_work_ledger"),
        "planned main FID ledger",
    )
    if ledger != expected_ledger:
        raise C10PreflightError(
            "requested main FID ledger differs from the generated plan"
        )
    return read_fid_queue_status(project_root, ledger, timeout_seconds=timeout_seconds)


def require_git_ignored(project_root: Path, paths: list[Path]) -> None:
    for path in paths:
        relative = path.relative_to(project_root).as_posix()
        try:
            result = subprocess.run(
                [
                    "git",
                    "-C",
                    str(project_root),
                    "check-ignore",
                    "--quiet",
                    "--",
                    relative,
                ],
                cwd=project_root,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise C10PreflightError("could not verify ignored runtime paths") from error
        if result.returncode != 0:
            raise C10PreflightError(f"runtime path is not ignored by Git: {relative}")


def verify_runtime_paths(
    project_root: Path,
    plan: Mapping[str, Any],
    output: Path,
) -> dict[str, Any]:
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    keys = (
        "runtime_root",
        "work_ledger",
        "coordinator_database",
        "materialized_manifest",
        "canary_root",
        "production_root",
        "qualification_root",
        "worker_resolution_root",
        "report_root",
        "object_root",
        "input_object_root",
        "receipt_root",
        "evidence_catalogue",
    )
    paths = {
        key: _runtime_path(project_root, outputs.get(key), f"outputs.{key}")
        for key in keys
    }
    report_root = paths["report_root"]
    try:
        output.relative_to(report_root)
    except ValueError as error:
        raise C10PreflightError(
            "preflight output must be below the reviewed report root"
        ) from error
    production = paths["production_root"]
    if production.exists() or production.is_symlink():
        raise C10PreflightError("production root already exists")
    require_git_ignored(project_root, list(paths.values()) + [output])
    return {
        key: value.relative_to(project_root).as_posix() for key, value in paths.items()
    }


def _first_production_chunk(manifest: Mapping[str, Any]) -> Mapping[str, Any]:
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    rows = [
        *_list(chunks.get("canary_chunks"), "manifest canary chunks"),
        *_list(chunks.get("production_chunks"), "manifest production chunks"),
    ]
    by_id = {
        str(_mapping(row, "manifest chunk").get("chunk_id")): _mapping(
            row, "manifest chunk"
        )
        for row in rows
    }
    order = _list(manifest.get("explicit_chunk_order"), "explicit chunk order")
    for chunk_id in order:
        row = by_id.get(str(chunk_id))
        if row is None:
            raise C10PreflightError("explicit chunk order contains an unknown chunk")
        if row.get("kind") == "production":
            return row
    raise C10PreflightError("manifest has no predeclared production chunk")


def resolve_live_workers(
    *,
    project_root: Path,
    plan: Mapping[str, Any],
    manifest: Mapping[str, Any],
    plan_path: Path,
    manifest_path: Path,
    output: Path,
    now: datetime | None,
) -> dict[str, Any]:
    chunk = _first_production_chunk(manifest)
    chunk_id = str(chunk.get("chunk_id"))
    stratum = str(chunk.get("workload_stratum_id"))
    if (
        _SAFE_TOKEN.fullmatch(chunk_id) is None
        or _SAFE_TOKEN.fullmatch(stratum) is None
    ):
        raise C10PreflightError("first production chunk has an unsafe identity")
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    qualification_root = _runtime_path(
        project_root, outputs.get("qualification_root"), "qualification root"
    )
    worker_root = _runtime_path(
        project_root, outputs.get("worker_resolution_root"), "worker-resolution root"
    )
    qualification_path = qualification_root / f"{stratum}.json"
    output_token = hashlib.sha256(
        output.relative_to(project_root).as_posix().encode("utf-8")
    ).hexdigest()[:16]
    worker_path = worker_root / f"pre-arm-{chunk_id}-{output_token}.json"
    receipt = resolve_from_files(
        project_root=project_root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
        now=now,
    )
    write_worker_receipt_exclusive(worker_path, receipt)
    worker_reference = _file_reference(worker_path, project_root)
    if receipt.get("status") != "pass":
        return {
            "status": "blocked",
            "receipt": worker_reference,
            "chunk_id": chunk_id,
            "workload_stratum_id": stratum,
            "qualification": receipt.get("qualification"),
            "resolved_workers": receipt.get("resolved_workers"),
            "created_at": receipt.get("created_at"),
            "valid_until": receipt.get("valid_until"),
            "live_snapshot": receipt.get("live_snapshot"),
            "limits": receipt.get("limits"),
            "blockers": receipt.get("blockers"),
        }
    workers = receipt.get("resolved_workers")
    snapshot = _mapping(receipt.get("live_snapshot"), "live hardware snapshot")
    if (
        not isinstance(workers, int)
        or isinstance(workers, bool)
        or not 1 <= workers <= 10
        or snapshot.get("cpu_temperature_c") is None
        or receipt.get("blockers") != []
    ):
        raise C10PreflightError(
            "live worker resolution did not pass every mandatory gate"
        )
    created = datetime.fromisoformat(str(receipt.get("created_at")))
    valid_until = datetime.fromisoformat(str(receipt.get("valid_until")))
    reference_now = now or datetime.now(UTC)
    if (
        created.tzinfo is None
        or valid_until.tzinfo is None
        or valid_until - created > timedelta(seconds=MAX_VALIDITY_SECONDS)
        or not created <= reference_now.astimezone(UTC) <= valid_until
    ):
        raise C10PreflightError("live worker-resolution receipt is stale or overlong")
    return {
        "status": "pass",
        "receipt": worker_reference,
        "chunk_id": chunk_id,
        "workload_stratum_id": stratum,
        "qualification": receipt.get("qualification"),
        "resolved_workers": workers,
        "created_at": receipt.get("created_at"),
        "valid_until": receipt.get("valid_until"),
        "live_snapshot": dict(snapshot),
        "limits": receipt.get("limits"),
    }


def write_receipt_exclusive_atomic(path: Path, receipt: Mapping[str, Any]) -> None:
    """Publish complete JSON atomically without ever replacing an existing path."""

    path.parent.mkdir(parents=True, exist_ok=True)
    body = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".part", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise C10PreflightError(
                f"preflight output already exists: {path}"
            ) from error
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def validate_preflight_receipt(
    *,
    project_root: Path,
    receipt_path: Path,
    plan_path: Path,
    manifest_path: Path,
    c10_ledger: Path,
    c53_ledger: Path,
    fid_ledger: Path,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Recompute every durable pre-arm binding without mutating campaign state."""

    root = project_root.expanduser().resolve()
    receipt_path = _inside(root, receipt_path, "preflight receipt")
    plan_path = _inside(root, plan_path, "generated plan")
    manifest_path = _inside(root, manifest_path, "materialized manifest")
    c10_ledger = _inside(root, c10_ledger, "C10 qualification ledger")
    c53_ledger = _inside(root, c53_ledger, "historical C53 ledger")
    fid_ledger = _inside(root, fid_ledger, "main FID ledger")
    for path, label in (
        (receipt_path, "preflight receipt"),
        (plan_path, "generated plan"),
        (manifest_path, "materialized manifest"),
    ):
        _regular_file(path, label)
    receipt = _load_json(receipt_path, "preflight receipt")
    if set(receipt) != {
        "schema_version",
        "status",
        "created_at",
        "valid_until",
        "validity_seconds",
        "portable_signatures_only",
        "postgresql_materialization",
        "checks",
        "blockers",
        "bindings",
    }:
        raise C10PreflightError("preflight receipt field set is not exact")
    if (
        receipt.get("schema_version") != SCHEMA_VERSION
        or receipt.get("status") != "pass"
        or receipt.get("blockers") != []
        or receipt.get("portable_signatures_only") is not True
        or receipt.get("postgresql_materialization") is not False
    ):
        raise C10PreflightError("preflight receipt is not an unblocked portable pass")
    try:
        created = datetime.fromisoformat(str(receipt.get("created_at")))
        valid_until = datetime.fromisoformat(str(receipt.get("valid_until")))
    except ValueError as error:
        raise C10PreflightError("preflight receipt has invalid timestamps") from error
    current = (now or datetime.now(UTC)).astimezone(UTC)
    if (
        created.tzinfo is None
        or valid_until.tzinfo is None
        or valid_until <= created
        or valid_until - created > timedelta(seconds=MAX_VALIDITY_SECONDS)
        or not created.astimezone(UTC) <= current <= valid_until.astimezone(UTC)
        or receipt.get("validity_seconds")
        != int((valid_until - created).total_seconds())
    ):
        raise C10PreflightError("preflight receipt is stale or has invalid validity")

    checks = _list(receipt.get("checks"), "preflight checks")
    gate_states: dict[str, str] = {}
    for raw in checks:
        row = _mapping(raw, "preflight check")
        if set(row) != {"gate", "status"}:
            raise C10PreflightError("passing preflight check has unexpected fields")
        gate = row.get("gate")
        state = row.get("status")
        if not isinstance(gate, str) or gate in gate_states:
            raise C10PreflightError("preflight check identities are invalid")
        if not isinstance(state, str):
            raise C10PreflightError("preflight check state is invalid")
        gate_states[gate] = state
    if set(gate_states) != REQUIRED_PREFLIGHT_GATES or any(
        state != "pass" for state in gate_states.values()
    ):
        raise C10PreflightError("preflight did not pass every mandatory gate")

    plan = _load_toml(plan_path, "generated C10 plan")
    manifest = _load_json(manifest_path, "materialized C10 manifest")
    intent = _generation_intent(root, plan)
    if plan_path.read_text(encoding="utf-8") != _recompute_plan(root, intent, plan):
        raise C10PreflightError("generated C10 plan no longer reproduces")
    if manifest_path.read_text(encoding="utf-8") != _recompute_manifest(
        root, plan_path, plan
    ):
        raise C10PreflightError("materialized C10 manifest no longer reproduces")
    _plan_contract(plan)
    bindings = _mapping(receipt.get("bindings"), "preflight bindings")
    if set(bindings) != REQUIRED_PREFLIGHT_BINDINGS:
        raise C10PreflightError("preflight binding set is incomplete or broadened")
    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    dispatch_path = _resolve_pin(root, dispatch.get("path"), "workload dispatch")
    live_bindings = {
        "plan": _file_reference(plan_path, root),
        "intent": _file_reference(intent, root),
        "runtime_paths": verify_runtime_paths(root, plan, receipt_path),
        "manifest": _file_reference(manifest_path, root),
        "selected_population": {
            "sha256": _digest(
                manifest.get("selected_population_sha256"),
                "selected-population digest",
            ),
            "libraries": EXPECTED_LIBRARIES,
            "cells": EXPECTED_CELLS,
        },
        "dispatch": _file_reference(dispatch_path, root),
        "plan_pins": verify_plan_pins(root, plan),
        "runtime_tree": verify_runtime_tree(root, plan),
        "source_cache": verify_source_cache(root, plan),
        "c10_ledger": verify_c10_ledger(
            root, plan, manifest, c10_ledger, plan_path, manifest_path
        ),
        "historical_c53_ledger": verify_historical_ledger(root, c53_ledger, plan),
        "fid_queue": verify_fid_queue(root, fid_ledger, plan),
    }
    for name, expected in live_bindings.items():
        if bindings.get(name) != expected:
            raise C10PreflightError(f"preflight {name} binding changed")

    worker = _mapping(bindings.get("worker_resolution"), "worker resolution")
    if worker.get("status") != "pass" or worker.get("blockers", []) != []:
        raise C10PreflightError("preflight worker resolution is not a pass")
    reference = _mapping(worker.get("receipt"), "worker-resolution receipt reference")
    worker_path = _inside(root, str(reference.get("path")), "worker receipt")
    _regular_file(worker_path, "worker receipt")
    if (
        reference.get("sha256") != sha256_file(worker_path)
        or reference.get("bytes") != worker_path.stat().st_size
    ):
        raise C10PreflightError("worker-resolution receipt identity changed")
    chunk = _first_production_chunk(manifest)
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    qualification_root = _runtime_path(
        root, outputs.get("qualification_root"), "qualification root"
    )
    qualification_path = qualification_root / f"{chunk['workload_stratum_id']}.json"
    validated = validate_resolution_receipt(
        project_root=root,
        receipt=_load_json(worker_path, "worker-resolution receipt"),
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=str(chunk["chunk_id"]),
        qualification_path=qualification_path,
        now=current,
    )
    if worker.get("chunk_id") != chunk.get("chunk_id"):
        raise C10PreflightError("preflight worker selected a different chunk")
    return {
        "receipt": receipt,
        "receipt_sha256": sha256_file(receipt_path),
        "worker_receipt": worker_path,
        "worker_resolution": validated,
        "plan": plan,
        "manifest": manifest,
    }


def run_preflight(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    c10_ledger: Path,
    c53_ledger: Path,
    fid_ledger: Path,
    output: Path,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run every gate, retain a pass/blocked receipt, and never mutate a ledger."""

    root = project_root.expanduser().resolve()
    if not root.is_dir() or root.is_symlink():
        raise C10PreflightError(f"project root is unavailable or unsafe: {root}")
    plan_path = _inside(root, plan_path, "generated plan")
    manifest_path = _inside(root, manifest_path, "materialized manifest")
    c10_ledger = _inside(root, c10_ledger, "C10 ledger")
    c53_ledger = _inside(root, c53_ledger, "historical C53 ledger")
    fid_ledger = _inside(root, fid_ledger, "main FID ledger")
    output = _runtime_path(root, output, "preflight output")
    if output.exists() or output.is_symlink():
        raise C10PreflightError(f"preflight output already exists: {output}")
    if len({c10_ledger, c53_ledger, fid_ledger}) != 3:
        raise C10PreflightError("C10, C53, and FID ledgers must be separate files")

    checks: list[dict[str, Any]] = []
    bindings: dict[str, Any] = {}
    blocker: _GateFailure | None = None

    def gate(name: str, operation: Callable[[], Any]) -> Any:
        try:
            value = operation()
        except Exception as error:
            checks.append(
                {
                    "gate": name,
                    "status": "blocked",
                    "error_type": type(error).__name__,
                    "message": str(error),
                }
            )
            raise _GateFailure(name, error) from error
        checks.append({"gate": name, "status": "pass"})
        return value

    plan: dict[str, Any] | None = None
    manifest: dict[str, Any] | None = None
    try:

        def plan_gate() -> dict[str, Any]:
            _regular_file(plan_path, "generated C10 plan")
            loaded = _load_toml(plan_path, "generated C10 plan")
            intent = _generation_intent(root, loaded)
            recomputed = _recompute_plan(root, intent, loaded)
            observed = plan_path.read_text(encoding="utf-8")
            if observed != recomputed:
                raise C10PreflightError(
                    "generated C10 plan is stale or non-deterministic"
                )
            _plan_contract(loaded)
            return loaded

        plan = gate("generated-plan-recompute", plan_gate)
        intent = _generation_intent(root, plan)
        bindings["plan"] = _file_reference(plan_path, root)
        bindings["intent"] = _file_reference(intent, root)
        bindings["runtime_paths"] = gate(
            "ignored-runtime-roots",
            lambda: verify_runtime_paths(root, plan, output),
        )

        def manifest_gate() -> dict[str, Any]:
            _regular_file(manifest_path, "materialized C10 manifest")
            observed = manifest_path.read_text(encoding="utf-8")
            recomputed = _recompute_manifest(root, plan_path, plan)
            if observed != recomputed:
                raise C10PreflightError(
                    "materialized C10 manifest is stale or non-deterministic"
                )
            loaded = _load_json(manifest_path, "materialized C10 manifest")
            if loaded.get("schema_version") != MANIFEST_SCHEMA:
                raise C10PreflightError("unsupported materialized C10 manifest schema")
            counts = _mapping(loaded.get("counts"), "manifest counts")
            if (
                counts.get("libraries") != EXPECTED_LIBRARIES
                or counts.get("work_items") != EXPECTED_CELLS
                or counts.get("canary_chunks") != EXPECTED_CANARIES
            ):
                raise C10PreflightError(
                    "manifest is not the exact bounded C10 population"
                )
            return loaded

        manifest = gate("materialized-manifest-recompute", manifest_gate)
        bindings["manifest"] = _file_reference(manifest_path, root)
        bindings["selected_population"] = {
            "sha256": _digest(
                manifest.get("selected_population_sha256"),
                "selected-population digest",
            ),
            "libraries": EXPECTED_LIBRARIES,
            "cells": EXPECTED_CELLS,
        }
        dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
        dispatch_path = _resolve_pin(root, dispatch.get("path"), "workload dispatch")
        bindings["dispatch"] = _file_reference(dispatch_path, root)
        bindings["plan_pins"] = gate(
            "plan-pinned-files", lambda: verify_plan_pins(root, plan)
        )
        bindings["runtime_tree"] = gate(
            "full-runtime-rehash", lambda: verify_runtime_tree(root, plan)
        )
        bindings["source_cache"] = gate(
            "source-cache-10-of-10", lambda: verify_source_cache(root, plan)
        )
        bindings["c10_ledger"] = gate(
            "c10-ledger-post-canary-state",
            lambda: verify_c10_ledger(
                root, plan, manifest, c10_ledger, plan_path, manifest_path
            ),
        )
        bindings["historical_c53_ledger"] = gate(
            "historical-c53-ledger-idle",
            lambda: verify_historical_ledger(root, c53_ledger, plan),
        )
        bindings["fid_queue"] = gate(
            "main-fid-queue-idle",
            lambda: verify_fid_queue(root, fid_ledger, plan),
        )

        def worker_gate() -> dict[str, Any]:
            resolution = resolve_live_workers(
                project_root=root,
                plan=plan,
                manifest=manifest,
                plan_path=plan_path,
                manifest_path=manifest_path,
                output=output,
                now=now,
            )
            # Preserve the supported worker receipt binding even when a live
            # hardware gate blocks production admission.
            bindings["worker_resolution"] = resolution
            if resolution.get("status") != "pass":
                raise C10PreflightError(
                    f"live worker resolution blocked: {resolution.get('blockers')}"
                )
            return resolution

        bindings["worker_resolution"] = gate(
            "live-hardware-and-first-production-chunk", worker_gate
        )
    except _GateFailure as error:
        blocker = error
    except Exception as error:
        blocker = _GateFailure("preflight-internal", error)
        checks.append(
            {
                "gate": blocker.gate,
                "status": "blocked",
                "error_type": type(error).__name__,
                "message": str(error),
            }
        )

    created = (now or datetime.now(UTC)).astimezone(UTC)
    valid_until = created + timedelta(seconds=MAX_VALIDITY_SECONDS)
    worker = bindings.get("worker_resolution")
    if blocker is None and isinstance(worker, dict):
        worker_expiry = datetime.fromisoformat(str(worker["valid_until"])).astimezone(
            UTC
        )
        valid_until = min(valid_until, worker_expiry)
        if valid_until <= created:
            blocker = _GateFailure(
                "live-hardware-and-first-production-chunk",
                C10PreflightError(
                    "worker resolution expired before preflight publication"
                ),
            )
            checks.append(
                {
                    "gate": blocker.gate,
                    "status": "blocked",
                    "error_type": type(blocker.cause).__name__,
                    "message": str(blocker.cause),
                }
            )
            valid_until = created + timedelta(seconds=MAX_VALIDITY_SECONDS)

    receipt = {
        "schema_version": SCHEMA_VERSION,
        "status": "pass" if blocker is None else "blocked",
        "created_at": created.isoformat(),
        "valid_until": valid_until.isoformat(),
        "validity_seconds": int((valid_until - created).total_seconds()),
        "portable_signatures_only": True,
        "postgresql_materialization": False,
        "checks": checks,
        "blockers": (
            []
            if blocker is None
            else [
                {
                    "gate": blocker.gate,
                    "error_type": type(blocker.cause).__name__,
                    "message": str(blocker.cause),
                }
            ]
        ),
        "bindings": bindings,
    }
    write_receipt_exclusive_atomic(output, receipt)
    return receipt
