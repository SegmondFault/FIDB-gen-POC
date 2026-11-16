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
import shlex
import sqlite3
import stat
import subprocess
import tempfile
import tomllib
from types import ModuleType
from typing import Any, Callable, Mapping

from fidb_poc.bsim_admission import (
    BSimAdmissionError,
    canonical_sha256 as admission_canonical_sha256,
    validate_typed_canary_admission,
)
from fidb_poc.bsim_c10_resources import (
    resolve_from_files,
    validate_resolution_receipt,
    write_receipt_exclusive as write_worker_receipt_exclusive,
)
from fidb_poc.bsim_c10_work import (
    ledger_status as c10_ledger_status,
    production_scope_library_order,
)
from fidb_poc.bsim_evidence import materialize_runtime_manifest
from fidb_poc.bsim_queue import resolve_bsim_typed_canary_plan
from fidb_poc.bsim_runtime import (
    BSimRuntimeError,
    HOST_OS_TCB_RESIDUAL,
    OUTER_UNSET_ENVIRONMENT,
    PYTHON_PYCACHE_PREFIX,
    PYTHON_STDLIB_REQUIRED_ABSENT_PATHS,
    isolated_bsim_cli_command,
    validate_sealed_runtime_profile,
)
from fidb_poc.coordinator import CoordinatorError, inspect_coordinator_workload
from fidb_poc.coordinator_config import QueueConfig
from fidb_poc.source_packs import source_pack_status

SCHEMA_VERSION = "fidb-bsim-c10-preflight/v1"
PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
RUNTIME_BASE = Path("var/fidb-bsim")
EXPECTED_LIBRARIES = 10
EXPECTED_CELLS = 2_220
EXPECTED_CANARIES = 10
MAX_VALIDITY_SECONDS = 300
TYPED_CANARY_TERMINAL_SCHEMA = "fidb-bsim-typed-canary-terminal-evidence/v1"
TYPED_CANARY_TERMINAL_DOMAIN = "fidb-bsim-typed-canary-terminal-evidence-v1"
TYPED_CANARY_UNIT_ROOT = Path("/home/grayadmin/.config/systemd/user")
QUALIFICATION_TERMINAL_SCHEMA = "fidb-bsim-qualification-terminal-evidence/v1"
QUALIFICATION_TERMINAL_DOMAIN = "fidb-bsim-qualification-terminal-evidence-v1"
QUALIFICATION_RUNTIME_DOMAIN = "fidb-bsim-qualification-runtime-evidence-v1"
QUALIFICATION_RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
QUALIFICATION_SANDBOX_SCHEMA = "fidb-bsim-qualification-systemd-sandbox/v1"
QUALIFICATION_MOUNT_SCHEMA = "fidb-bsim-qualification-mount-sandbox/v1"
QUALIFICATION_UNIT = "fidb-bsim-qualification-v46.service"
QUALIFICATION_UNIT_ROOT = Path("/home/grayadmin/.config/systemd/user")
REQUIRED_PREFLIGHT_GATES = frozenset(
    {
        "generated-plan-recompute",
        "ignored-runtime-roots",
        "materialized-manifest-recompute",
        "plan-pinned-files",
        "full-runtime-rehash",
        "source-cache-10-of-10",
        "typed-coordinator-canary-pass",
        "c10-ledger-post-canary-state",
        "qualification-systemd-terminal-pass",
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
        "typed_canary",
        "c10_ledger",
        "qualification_terminal",
        "historical_c53_ledger",
        "fid_queue",
        "worker_resolution",
    }
)
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}\Z")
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


def _reject_symlink_components(path: Path, label: str) -> None:
    if not path.is_absolute():
        raise C10PreflightError(f"{label} must be an absolute path")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise C10PreflightError(f"{label} traverses a symlink: {current}")


def _inside(project_root: Path, value: Path | str, label: str) -> Path:
    candidate = Path(value)
    lexical = (
        candidate.expanduser() if candidate.is_absolute() else project_root / candidate
    )
    _reject_symlink_components(lexical, label)
    resolved = lexical.resolve()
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
    _reject_symlink_components(path, label)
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
        profile = _mapping(plan.get("profile"), "plan profile")
        if "source_git_commit" in profile or "source_git_tree" in profile:
            return build_authority(
                intent,
                source_revision={
                    "source_git_commit": profile.get("source_git_commit"),
                    "source_git_tree": profile.get("source_git_tree"),
                },
            )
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


def _recompute_typed_canary_queue(
    project_root: Path,
    plan: Mapping[str, Any],
    manifest_path: Path,
    manifest: Mapping[str, Any],
) -> str:
    """Render the typed queue with the exact digest-pinned planner module."""

    _build_authority, _build_manifest, render_manifest = _repository_builders(
        project_root, plan
    )
    renderer = render_manifest.__globals__.get("render_typed_canary_queue")
    if not callable(renderer):
        raise C10PreflightError(
            "C10 work-plan materializer lacks the typed-canary renderer"
        )
    try:
        return renderer(project_root, manifest_path, manifest)
    except Exception as error:
        raise C10PreflightError(
            "could not recompute typed-canary queue authority"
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
        or execution.get("stop_on_first_failure") is not False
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
    profile = _mapping(plan.get("profile"), "plan profile")
    native_libraries = profile.get("native_runtime_libraries")
    native_paths = (
        ("libpython", "/usr/lib/libpython3.14.so.1.0"),
        ("libsqlite3", "/usr/lib/libsqlite3.so.3.54.0"),
        ("libcrypto", "/usr/lib/libcrypto.so.3"),
        ("libzstd", "/usr/lib/libzstd.so.1.5.7"),
    )
    native_runtime_valid = isinstance(native_libraries, list) and len(
        native_libraries
    ) == len(native_paths)
    if native_runtime_valid:
        for row, (role, path) in zip(native_libraries, native_paths, strict=True):
            if (
                not isinstance(row, Mapping)
                or set(row) != {"role", "path", "sha256"}
                or row["role"] != role
                or row["path"] != path
                or not isinstance(row["sha256"], str)
                or _HEX64.fullmatch(row["sha256"]) is None
            ):
                native_runtime_valid = False
                break
    source_revision_valid = all(
        isinstance(profile.get(key), str)
        and len(profile[key]) in {40, 64}
        and all(character in "0123456789abcdef" for character in profile[key])
        for key in ("source_git_commit", "source_git_tree")
    )
    tool_authority_valid = all(
        profile.get(f"{role}_executable") == path
        and isinstance(profile.get(f"{role}_executable_sha256"), str)
        and _HEX64.fullmatch(profile[f"{role}_executable_sha256"]) is not None
        for role, path in (
            ("source_revision", "/usr/bin/git"),
            ("hardware_sensors", "/usr/bin/sensors"),
            ("systemctl", "/usr/bin/systemctl"),
        )
    )
    ghidra_execution_root = profile.get("ghidra_execution_root")
    java_home = profile.get("java_home")
    java_executable = profile.get("java_executable")
    sealed_runtime_paths_valid = all(
        isinstance(value, str)
        and Path(value).is_absolute()
        and ".." not in Path(value).parts
        for value in (ghidra_execution_root, java_home, java_executable)
    )
    if sealed_runtime_paths_valid:
        sealed_runtime_paths_valid = (
            Path(java_executable) == Path(java_home) / "bin/java"
        )
    if "ghidra_execution_root" in profile and (
        not sealed_runtime_paths_valid
        or profile.get("ghidra_execution_manifest_symlink_policy")
        != "reject-all-symlinks-and-special-files"
        or profile.get("java_tool_options")
        != "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4"
        or profile.get("java_vm_args") != []
        or profile.get("java_active_processor_count") != 4
        or profile.get("python_executable") != ".venv/bin/python"
        or profile.get("python_resolved_executable") != "/usr/bin/python3.14"
        or profile.get("python_stdlib_root") != "/usr/lib/python3.14"
        or profile.get("python_stdlib_required_absent_paths")
        != list(PYTHON_STDLIB_REQUIRED_ABSENT_PATHS)
        or profile.get("python_site_packages") != ".venv/lib/python3.14/site-packages"
        or profile.get("python_project_source") != "src"
        or profile.get("python_pycache_prefix") != "/proc/fidb-bsim-disabled-pycache"
        or not native_runtime_valid
        or profile.get("zstd_executable") != "/usr/bin/zstd"
        or profile.get("zstd_shared_library_soname") != "/usr/lib/libzstd.so.1"
        or profile.get("host_os_tcb_residual") != list(HOST_OS_TCB_RESIDUAL)
        or profile.get("require_worker_cgroup_evidence") is not True
        or not source_revision_valid
        or not tool_authority_valid
    ):
        raise C10PreflightError("generated plan weakens the sealed runtime boundary")
    raw_typed = plan.get("typed_canary")
    if raw_typed is None:
        if "ghidra_execution_root" in profile:
            raise C10PreflightError("runtime-sealed plan lacks a typed-canary boundary")
    elif _mapping(raw_typed, "plan typed canary") != {
        "mode": "isolated-one-cell-prearm",
        "selection": "minimum-program-count-among-exact-p95-canary-chunks",
        "chunk_id": "canary-02-sqlite",
        "library_id": "sqlite",
        "workload_stratum_id": "c10-sqlite",
        "expected_cells": 1,
        "expected_programs": 1,
        "max_workers": 1,
        "require_h2_round_trip": True,
        "required_before_production_arm": True,
        "counts_toward_stratum_qualification": False,
        "require_terminal_evidence": True,
        "systemd_unit": "fidb-bsim-typed-canary-v46.service",
    }:
        raise C10PreflightError("generated plan weakens the typed-canary boundary")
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
    if plan.get("continuation") is not None:
        add(
            "continuation",
            "population_manifest",
            "population_manifest_sha256",
        )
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
    profile = _mapping(plan.get("profile"), "plan profile")
    if "ghidra_patch_file_sha256" in profile:
        add("profile", "ghidra_patch_file", "ghidra_patch_file_sha256")
        for key in (
            "ghidra_original_software_modeling_jar_sha256",
            "ghidra_patched_software_modeling_jar_sha256",
            "ghidra_patched_software_modeling_source_zip_sha256",
        ):
            _digest(profile.get(key), f"profile.{key}")
            consumed.add(("profile", key))
        if profile["ghidra_patched_software_modeling_jar_sha256"] != profile.get(
            "software_modeling_jar_sha256"
        ):
            raise C10PreflightError(
                "patched SoftwareModeling identity differs from the sealed JAR"
            )
    if "ghidra_execution_manifest_sha256" in profile:
        for path_key, digest_key in (
            (
                "ghidra_execution_manifest_object_key",
                "ghidra_execution_manifest_sha256",
            ),
            ("java_executable", "java_executable_sha256"),
            ("python_venv_config", "python_venv_config_sha256"),
            (
                "java_home_manifest_object_key",
                "java_home_manifest_sha256",
            ),
            (
                "python_stdlib_manifest_object_key",
                "python_stdlib_manifest_sha256",
            ),
            (
                "python_site_packages_manifest_object_key",
                "python_site_packages_manifest_sha256",
            ),
            (
                "python_project_source_manifest_object_key",
                "python_project_source_manifest_sha256",
            ),
            (
                "source_revision_executable",
                "source_revision_executable_sha256",
            ),
            (
                "hardware_sensors_executable",
                "hardware_sensors_executable_sha256",
            ),
            ("systemctl_executable", "systemctl_executable_sha256"),
            ("zstd_executable", "zstd_executable_sha256"),
        ):
            add("profile", path_key, digest_key)
        add(
            "profile",
            "python_resolved_executable",
            "python_executable_sha256",
        )
        native_libraries = _list(
            profile.get("native_runtime_libraries"),
            "profile native_runtime_libraries",
        )
        for ordinal, raw_library in enumerate(native_libraries):
            if not isinstance(raw_library, Mapping) or set(raw_library) != {
                "role",
                "path",
                "sha256",
            }:
                raise C10PreflightError(
                    f"native runtime library {ordinal} is malformed"
                )
            spelling = raw_library["path"]
            raw_sha256 = raw_library["sha256"]
            expected = _digest(raw_sha256, f"native runtime library {ordinal} digest")
            path = _resolve_pin(
                project_root,
                spelling,
                f"native runtime library {ordinal}",
            )
            pins.append(
                (f"profile.native_runtime_libraries[{ordinal}]", path, expected)
            )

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
        "catalogue_builder_sha256": execution.get("catalogue_builder"),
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
    if isinstance(plan.get("database_index"), dict):
        add(
            "database_index",
            "capture_template",
            "capture_template_sha256",
            path_override=profile.get("configuration_path"),
        )

    semantic_digests = {
        ("source_population", "population_sha256"),
        ("continuation", "population_sha256"),
    }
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
    """Recompute every sealed runtime tree, not merely its CAS object hash."""

    profile = _mapping(plan.get("profile"), "plan profile")
    if "ghidra_execution_root" in profile:
        try:
            runtime = validate_sealed_runtime_profile(
                profile,
                project_root,
                require_current_python=False,
                require_isolated_python=False,
            )
        except BSimRuntimeError as error:
            raise C10PreflightError(str(error)) from error
        if runtime is None:
            raise C10PreflightError("sealed runtime identity is unavailable")
        return runtime
    execution_root = "ghidra_execution_root" in profile
    runtime_value = profile.get(
        "ghidra_execution_root" if execution_root else "ghidra_runtime_root"
    )
    if not isinstance(runtime_value, str) or not runtime_value:
        raise C10PreflightError("profile has no Ghidra runtime root")
    runtime_root = Path(runtime_value).resolve()
    digest_key = (
        "ghidra_execution_manifest_sha256"
        if execution_root
        else "ghidra_runtime_manifest_sha256"
    )
    expected = _digest(profile.get(digest_key), f"profile {digest_key}")
    with tempfile.TemporaryDirectory(prefix="fidb-bsim-c10-preflight-") as temporary:
        result = materialize_runtime_manifest(
            runtime_root, Path(temporary) / "ghidra-execution.manifest"
        )
    manifest = _mapping(result.get("manifest"), "runtime manifest result")
    if manifest.get("sha256") != expected:
        raise C10PreflightError(
            "live Ghidra execution root differs from the generated plan"
        )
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


def _qualification_scope(manifest: Mapping[str, Any]) -> dict[str, Any]:
    libraries = _list(manifest.get("libraries"), "manifest libraries")
    ordered_pairs = [
        (row.get("library_id"), row.get("workload_stratum_id"))
        for row in libraries
        if isinstance(row, Mapping)
    ]
    if len(ordered_pairs) != len(libraries) or len(set(ordered_pairs)) != len(
        ordered_pairs
    ):
        raise C10PreflightError("manifest qualification strata are not exact")
    continuation = manifest.get("continuation")
    if continuation is None:
        counts = _mapping(manifest.get("counts"), "manifest counts")
        chunks = _mapping(manifest.get("chunks"), "manifest chunks")
        canary_chunks = _list(chunks.get("canary_chunks"), "manifest canary chunks")
        production_chunks = _list(
            chunks.get("production_chunks"), "manifest production chunks"
        )
        if manifest.get("production_scope") is None:
            qualification_order = tuple(pair[0] for pair in ordered_pairs)
            job_count = counts.get("work_items")
            if not isinstance(job_count, int) or isinstance(job_count, bool):
                raise C10PreflightError("manifest work-item count is not exact")
        else:
            cell_counts = {
                row.get("cell_count") for row in libraries if isinstance(row, Mapping)
            }
            if (
                len(cell_counts) != 1
                or not isinstance(next(iter(cell_counts)), int)
                or isinstance(next(iter(cell_counts)), bool)
                or next(iter(cell_counts)) <= 0
            ):
                raise C10PreflightError(
                    "production scope requires one exact per-library cell count"
                )
            cells_per_library = next(iter(cell_counts))
            try:
                qualification_order = production_scope_library_order(
                    manifest,
                    [str(pair[0]) for pair in ordered_pairs],
                    cells_per_library,
                )
            except ValueError as error:
                raise C10PreflightError(str(error)) from error
            job_count = len(qualification_order) * cells_per_library
            for kind, rows in (
                ("canary", canary_chunks),
                ("production", production_chunks),
            ):
                observed = tuple(
                    row.get("library_id") for row in rows if isinstance(row, Mapping)
                )
                if observed != qualification_order:
                    raise C10PreflightError(
                        f"manifest {kind} chunks differ from the qualification scope"
                    )
        target_pairs = {
            pair for pair in ordered_pairs if pair[0] in qualification_order
        }
        production_count = len(production_chunks)
    else:
        work_items = _list(manifest.get("work_items"), "manifest work items")
        work_by_id = {
            row.get("source_cell_id"): row
            for row in work_items
            if isinstance(row, Mapping) and isinstance(row.get("source_cell_id"), str)
        }
        if len(work_by_id) != len(work_items):
            raise C10PreflightError("manifest work items are not exact")
        continuation = _mapping(continuation, "manifest continuation")
        source_ids = _list(
            continuation.get("source_cell_ids"), "continuation source cells"
        )
        if (
            continuation.get("schema_version") != "fidb-bsim-successor-continuation/v1"
            or not source_ids
            or len(source_ids) != len(set(source_ids))
            or continuation.get("selected_cells") != len(source_ids)
            or any(source_id not in work_by_id for source_id in source_ids)
        ):
            raise C10PreflightError("successor qualification scope is not exact")
        target_pairs = {
            (
                work_by_id[source_id].get("library_id"),
                work_by_id[source_id].get("workload_stratum_id"),
            )
            for source_id in source_ids
        }
        production_count = len(target_pairs)
        job_count = sum(
            1
            for row in work_by_id.values()
            if (row.get("library_id"), row.get("workload_stratum_id")) in target_pairs
        )

    pairs = [pair for pair in ordered_pairs if pair in target_pairs]
    if not pairs or set(pairs) != target_pairs:
        raise C10PreflightError("successor qualification strata are not declared")
    return {
        "pairs": pairs,
        "libraries": len(pairs),
        "jobs": job_count,
        "canary_chunks": len(pairs),
        "production_chunks": production_count,
        "chunks": len(pairs) + production_count,
    }


def _validate_manifest_population(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the full census and its exact admitted production projection."""

    counts = _mapping(manifest.get("counts"), "manifest counts")
    if (
        counts.get("libraries") != EXPECTED_LIBRARIES
        or counts.get("work_items") != EXPECTED_CELLS
    ):
        raise C10PreflightError("manifest is not the exact bounded C10 population")
    scope = _qualification_scope(manifest)
    expected_scope_counts = {
        "canary_chunks": scope["canary_chunks"],
        "production_chunks": scope["production_chunks"],
        "chunks": scope["chunks"],
    }
    mismatched = [
        key for key, value in expected_scope_counts.items() if counts.get(key) != value
    ]
    if manifest.get("production_scope") is not None:
        if counts.get("production_cells") != scope["jobs"]:
            mismatched.append("production_cells")
    elif counts.get("canary_chunks") != EXPECTED_CANARIES:
        mismatched.append("canary_chunks")
    if mismatched:
        raise C10PreflightError(
            "manifest production projection differs from the exact admitted scope: "
            + ", ".join(sorted(set(mismatched)))
        )
    return scope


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
    qualification_scope = _qualification_scope(manifest)
    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    selected_sha = _digest(
        manifest.get("selected_population_sha256"), "selected-population digest"
    )
    expected = {
        "plan_sha256": sha256_file(plan_path),
        "manifest_sha256": sha256_file(manifest_path),
        "selected_population_sha256": selected_sha,
        "dispatch_sha256": dispatch.get("sha256"),
        "expected_libraries": qualification_scope["libraries"],
        "expected_jobs": qualification_scope["jobs"],
        "expected_canary_chunks": qualification_scope["canary_chunks"],
        "expected_production_chunks": qualification_scope["production_chunks"],
        "expected_chunks": qualification_scope["chunks"],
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
    allowed_chunk_counts = {
        "complete": qualification_scope["canary_chunks"],
        "planned": qualification_scope["production_chunks"],
    }
    if any(
        chunks.get(state, 0) != value for state, value in allowed_chunk_counts.items()
    ):
        raise C10PreflightError("C10 ledger does not have the exact canary scope")
    if any(chunks.get(state, 0) for state in ("running", "failed")) or set(chunks) - {
        "complete",
        "planned",
    }:
        raise C10PreflightError(
            "C10 ledger contains an active, failed, or unknown chunk"
        )
    if (
        jobs.get("complete", 0) != qualification_scope["canary_chunks"]
        or jobs.get("planned", 0)
        != qualification_scope["jobs"] - qualification_scope["canary_chunks"]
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
    expected_pairs = qualification_scope["pairs"]
    actual_pairs = [
        (row.get("library_id"), row.get("workload_stratum_id"))
        for row in qualifications
        if isinstance(row, dict)
    ]
    if len(qualifications) != len(expected_pairs) or actual_pairs != expected_pairs:
        raise C10PreflightError("C10 ledger does not contain the exact qualifications")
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


def _qualification_supervisor_command(
    project_root: Path, plan_path: Path, manifest_path: Path
) -> list[str]:
    return [
        str(project_root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(project_root / "scripts/supervise_bsim_c10_v46.py"),
        "--project-root",
        str(project_root),
        "--plan",
        str(plan_path),
        "--manifest",
        str(manifest_path),
        "canaries",
        "--execute",
    ]


def _qualification_terminal_recorder_command(
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    runtime_root: Path,
    report_root: Path,
    installed_fragment: Path,
) -> list[str]:
    return [
        str(project_root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(project_root / "scripts/record_bsim_qualification_terminal_v46.py"),
        "--project-root",
        str(project_root),
        "--plan",
        str(plan_path),
        "--manifest",
        str(manifest_path),
        "--progress-root",
        str(report_root / "supervisor-progress"),
        "--runtime-evidence",
        str(runtime_root / "qualification-worker-runtime/runtime-evidence.json"),
        "--output",
        str(runtime_root / "qualification-terminal-evidence.json"),
        "--unit",
        QUALIFICATION_UNIT,
        "--unit-fragment",
        str(installed_fragment),
    ]


def _recorded_systemd_commands(value: object, label: str) -> list[str]:
    if not isinstance(value, str):
        raise C10PreflightError(f"{label} is not a systemd command property")
    return [part.split(" ;", 1)[0] for part in value.split("argv[]=")[1:]]


def _validate_qualification_mount_sandbox(
    *,
    project_root: Path,
    runtime_root: Path,
    report_root: Path,
    manifest_path: Path,
    typed_canary_root: Path,
    namespace: Mapping[str, Any],
) -> None:
    targets = _mapping(namespace.get("targets"), "qualification mount-sandbox targets")
    expected_targets = {
        "runtime_root": runtime_root.resolve(),
        "report_root": report_root.resolve(),
        "materialized_manifest": manifest_path.resolve(),
        "typed_canary_root": typed_canary_root.resolve(),
        "project_root": project_root.resolve(),
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
    }
    if (
        set(namespace)
        != {
            "schema_version",
            "status",
            "targets",
            "only_qualification_roots_writable_below_project",
        }
        or namespace.get("schema_version") != QUALIFICATION_MOUNT_SCHEMA
        or namespace.get("status") != "pass"
        or namespace.get("only_qualification_roots_writable_below_project") is not True
        or set(targets) != set(expected_targets)
    ):
        raise C10PreflightError("qualification mount-sandbox evidence is invalid")
    writable_names = {"runtime_root", "report_root"}
    protected_names = {"materialized_manifest", "typed_canary_root"}
    for name, expected_path in expected_targets.items():
        target = _mapping(targets.get(name), f"qualification {name} mount")
        raw_options = target.get("options")
        options = set(raw_options) if isinstance(raw_options, list) else set()
        observed_writable = "rw" in options and "ro" not in options
        if (
            set(target)
            != {
                "path",
                "mount_id",
                "mount_point",
                "options",
                "filesystem",
                "source",
                "writable",
            }
            or target.get("path") != str(expected_path)
            or not isinstance(target.get("mount_id"), str)
            or not target.get("mount_id")
            or not isinstance(target.get("mount_point"), str)
            or not str(target.get("mount_point")).startswith("/")
            or not isinstance(raw_options, list)
            or not raw_options
            or not all(isinstance(option, str) and option for option in raw_options)
            or not isinstance(target.get("filesystem"), str)
            or not target.get("filesystem")
            or not isinstance(target.get("source"), str)
            or not target.get("source")
            or target.get("writable") is not (name in writable_names)
            or observed_writable is not (name in writable_names)
            or (
                name in writable_names | protected_names
                and target.get("mount_point") != str(expected_path)
            )
        ):
            raise C10PreflightError(
                f"qualification {name} mount differs from the sealed sandbox"
            )


def _validate_qualification_runtime_evidence(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    plan: Mapping[str, Any],
    runtime_root: Path,
    report_root: Path,
    runtime_path: Path,
    invocation_id: str,
    reviewed_fragment: Path,
    installed_fragment: Path,
) -> dict[str, Any]:
    _regular_file(runtime_path, "qualification runtime evidence")
    runtime = _load_json(runtime_path, "qualification runtime evidence")
    fields = {
        "schema_version",
        "status",
        "worker_id",
        "worker_ordinal",
        "unit",
        "cgroup_path",
        "invocation_id",
        "limits",
        "sandbox",
        "evidence_id",
    }
    core = {key: value for key, value in runtime.items() if key != "evidence_id"}
    cgroup_path = runtime.get("cgroup_path")
    if (
        set(runtime) != fields
        or runtime.get("schema_version") != QUALIFICATION_RUNTIME_SCHEMA
        or runtime.get("status") != "pass"
        or runtime.get("worker_id") != "qualification-v46"
        or runtime.get("worker_ordinal") != 1
        or runtime.get("unit") != QUALIFICATION_UNIT
        or runtime.get("invocation_id") != invocation_id
        or not isinstance(cgroup_path, str)
        or not cgroup_path.startswith("/")
        or ".." in Path(cgroup_path).parts
        or Path(cgroup_path).name != QUALIFICATION_UNIT
        or runtime.get("evidence_id")
        != canonical_sha256({"domain": QUALIFICATION_RUNTIME_DOMAIN, "evidence": core})
    ):
        raise C10PreflightError(
            "qualification runtime evidence is not the exact v46 service receipt"
        )

    limits = _mapping(runtime.get("limits"), "qualification cgroup limits")
    if set(limits) != {
        "cpu_max",
        "cpu_quota_ratio",
        "memory_high",
        "memory_max",
        "pids_max",
    }:
        raise C10PreflightError("qualification cgroup limit field set is not exact")
    cpu_max = limits.get("cpu_max")
    try:
        cpu_parts = str(cpu_max).split()
        if len(cpu_parts) != 2 or "max" in cpu_parts:
            raise ValueError
        quota, period = (int(value) for value in cpu_parts)
    except (TypeError, ValueError) as error:
        raise C10PreflightError("qualification CPU limit is malformed") from error
    numeric_limits = (
        limits.get("cpu_quota_ratio"),
        limits.get("memory_high"),
        limits.get("memory_max"),
        limits.get("pids_max"),
    )
    if (
        any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in numeric_limits
        )
        or period < 1
        or quota != period * 4
        or limits.get("cpu_quota_ratio") != 4
        or limits.get("memory_high") != 6 * 1024**3
        or limits.get("memory_max") != 8 * 1024**3
        or limits.get("pids_max") != 2048
    ):
        raise C10PreflightError("qualification cgroup limits are not 4CPU/6G/8G/2048")

    sandbox = _mapping(runtime.get("sandbox"), "qualification systemd sandbox")
    sandbox_fields = {
        "schema_version",
        "status",
        "unit",
        "invocation_id",
        "fragment",
        "reviewed_fragment",
        "properties",
        "process_argv",
        "plan",
        "manifest",
        "mount_namespace",
    }
    expected_plan = _file_reference(plan_path, project_root)
    expected_manifest = _file_reference(manifest_path, project_root)
    expected_reviewed = _file_reference(reviewed_fragment, project_root)
    expected_installed = _file_reference(installed_fragment, project_root)
    if (
        set(sandbox) != sandbox_fields
        or sandbox.get("schema_version") != QUALIFICATION_SANDBOX_SCHEMA
        or sandbox.get("status") != "pass"
        or sandbox.get("unit") != QUALIFICATION_UNIT
        or sandbox.get("invocation_id") != invocation_id
        or sandbox.get("fragment") != expected_installed
        or sandbox.get("reviewed_fragment") != expected_reviewed
        or sandbox.get("plan") != expected_plan
        or sandbox.get("manifest") != expected_manifest
        or sandbox.get("process_argv")
        != _qualification_supervisor_command(project_root, plan_path, manifest_path)
    ):
        raise C10PreflightError(
            "qualification runtime sandbox differs from the reviewed service"
        )

    properties = _mapping(
        sandbox.get("properties"), "qualification effective systemd properties"
    )
    property_fields = {
        "FragmentPath",
        "DropInPaths",
        "ExecStartPre",
        "ExecStart",
        "ExecStartPost",
        "ExecStopPost",
        "Environment",
        "UnsetEnvironment",
        "ControlGroup",
        "MainPID",
        "InvocationID",
        "ActiveState",
        "SubState",
        "ProtectSystem",
        "ProtectHome",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "PrivateTmp",
        "PrivateDevices",
        "PrivateUsers",
        "ProtectKernelTunables",
        "NoNewPrivileges",
        "SystemCallFilter",
        "RestrictNamespaces",
        "LimitCORE",
    }
    expected_properties = {
        "FragmentPath": str(installed_fragment),
        "DropInPaths": "",
        "ControlGroup": cgroup_path,
        "InvocationID": invocation_id,
        "ActiveState": "active",
        "SubState": "running",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": f"{runtime_root} {report_root}",
        "ReadOnlyPaths": (
            f"{manifest_path} {runtime_root / 'typed-canary'} "
            "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
        ),
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
    }
    if set(properties) != property_fields or any(
        properties.get(key) != value for key, value in expected_properties.items()
    ):
        raise C10PreflightError(
            "qualification effective systemd properties differ from authority"
        )
    try:
        main_pid = int(str(properties.get("MainPID")))
        environment = dict(
            entry.split("=", 1)
            for entry in shlex.split(str(properties.get("Environment")))
        )
        unset_environment = set(shlex.split(str(properties.get("UnsetEnvironment"))))
    except (TypeError, ValueError) as error:
        raise C10PreflightError(
            "qualification effective systemd environment is malformed"
        ) from error
    private_root = runtime_root / ".qualification-runtime"
    if (
        main_pid < 1
        or environment
        != {
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "TMPDIR": str(private_root / "tmp"),
            "TMP": str(private_root / "tmp"),
            "TEMP": str(private_root / "tmp"),
            "HOME": str(private_root / "home"),
        }
        or unset_environment != set(OUTER_UNSET_ENVIRONMENT)
    ):
        raise C10PreflightError(
            "qualification effective systemd environment differs from authority"
        )
    expected_pre = [
        f"/usr/bin/install -d -m 0700 {private_root / 'tmp'}",
        f"/usr/bin/install -d -m 0700 {private_root / 'home'}",
        (
            "/usr/bin/install -d -m 0700 "
            f"{runtime_root / 'qualification-worker-runtime'}"
        ),
    ]
    expected_start = " ".join(
        _qualification_supervisor_command(project_root, plan_path, manifest_path)
    )
    expected_stop = " ".join(
        _qualification_terminal_recorder_command(
            project_root,
            plan_path,
            manifest_path,
            runtime_root,
            report_root,
            installed_fragment,
        )
    )
    if (
        _recorded_systemd_commands(
            properties.get("ExecStartPre"), "qualification ExecStartPre"
        )
        != expected_pre
        or _recorded_systemd_commands(
            properties.get("ExecStart"), "qualification ExecStart"
        )
        != [expected_start]
        or _recorded_systemd_commands(
            properties.get("ExecStartPost"), "qualification ExecStartPost"
        )
        != []
        or _recorded_systemd_commands(
            properties.get("ExecStopPost"), "qualification ExecStopPost"
        )
        != [expected_stop]
        or not isinstance(properties.get("SystemCallFilter"), str)
        or "mount" not in properties["SystemCallFilter"]
    ):
        raise C10PreflightError(
            "qualification effective systemd command boundary differs"
        )
    namespace = _mapping(sandbox.get("mount_namespace"), "qualification mount sandbox")
    _validate_qualification_mount_sandbox(
        project_root=project_root,
        runtime_root=runtime_root,
        report_root=report_root,
        manifest_path=manifest_path,
        typed_canary_root=runtime_root / "typed-canary",
        namespace=namespace,
    )
    return runtime


def verify_qualification_terminal_evidence(
    project_root: Path,
    plan: Mapping[str, Any],
    manifest: Mapping[str, Any],
    plan_path: Path,
    manifest_path: Path,
    c10_binding: Mapping[str, Any],
) -> dict[str, Any]:
    """Revalidate the one durable v46 qualification service invocation."""

    qualification = _mapping(
        plan.get("qualification_execution"), "plan qualification_execution"
    )
    if qualification.get("qualification_systemd_unit") != QUALIFICATION_UNIT:
        raise C10PreflightError("qualification systemd unit differs from v46")
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    expected_runtime_relative = "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46"
    expected_report_relative = "var/fidb-bsim/scheduled-c10-20261115-v46"
    if (
        outputs.get("runtime_root") != expected_runtime_relative
        or outputs.get("report_root") != expected_report_relative
        or outputs.get("qualification_root")
        != f"{expected_runtime_relative}/qualifications"
        or outputs.get("canary_root") != f"{expected_runtime_relative}/canaries"
    ):
        raise C10PreflightError(
            "qualification output paths differ from the fixed v46 authority"
        )
    runtime_root = _runtime_path(
        project_root, outputs.get("runtime_root"), "qualification runtime root"
    )
    report_root = _runtime_path(
        project_root, outputs.get("report_root"), "qualification report root"
    )
    qualification_root = _runtime_path(
        project_root,
        outputs.get("qualification_root"),
        "qualification receipt root",
    )
    canary_root = _runtime_path(
        project_root, outputs.get("canary_root"), "qualification canary root"
    )
    typed_canary_root = runtime_root / "typed-canary"
    _reject_symlink_components(
        typed_canary_root, "qualification typed-canary evidence root"
    )
    if not typed_canary_root.is_dir():
        raise C10PreflightError(
            "qualification typed-canary evidence root is unavailable"
        )
    terminal_path = runtime_root / "qualification-terminal-evidence.json"
    runtime_path = runtime_root / "qualification-worker-runtime/runtime-evidence.json"
    recorder = _inside(
        project_root,
        str(qualification.get("qualification_terminal_recorder")),
        "qualification terminal recorder",
    )
    service = _inside(
        project_root,
        str(qualification.get("qualification_service_template")),
        "qualification service authority",
    )
    expected_recorder = (
        project_root / "scripts/record_bsim_qualification_terminal_v46.py"
    ).resolve()
    expected_service = (
        project_root / "operations/fidb-bsim-qualification-v46.service"
    ).resolve()
    recorder_digest = _digest(
        qualification.get("qualification_terminal_recorder_sha256"),
        "qualification terminal recorder digest",
    )
    service_digest = _digest(
        qualification.get("qualification_service_template_sha256"),
        "qualification service authority digest",
    )
    installed_fragment = QUALIFICATION_UNIT_ROOT / QUALIFICATION_UNIT
    for path, label in (
        (terminal_path, "qualification terminal evidence"),
        (recorder, "qualification terminal recorder"),
        (service, "qualification service authority"),
        (installed_fragment, "qualification installed unit fragment"),
    ):
        _regular_file(path, label)
    if (
        recorder != expected_recorder
        or service != expected_service
        or sha256_file(recorder) != recorder_digest
        or sha256_file(service) != service_digest
        or sha256_file(installed_fragment) != service_digest
        or service.read_bytes() != installed_fragment.read_bytes()
    ):
        raise C10PreflightError(
            "qualification recorder or installed service differs from authority"
        )

    terminal = _load_json(terminal_path, "qualification terminal evidence")
    terminal_fields = {
        "schema_version",
        "status",
        "recorded_at",
        "systemd_unit",
        "invocation_id",
        "service_result",
        "exit_code",
        "exit_status",
        "plan",
        "manifest",
        "qualification_runtime_evidence",
        "canaries_complete_progress",
        "recorder",
        "reviewed_unit_fragment",
        "unit_fragment",
        "failures",
        "evidence_id",
    }
    terminal_core = {
        key: value for key, value in terminal.items() if key != "evidence_id"
    }
    invocation_id = terminal.get("invocation_id")
    if (
        set(terminal) != terminal_fields
        or terminal.get("schema_version") != QUALIFICATION_TERMINAL_SCHEMA
        or terminal.get("status") != "pass"
        or terminal.get("systemd_unit") != QUALIFICATION_UNIT
        or terminal.get("service_result") != "success"
        or terminal.get("exit_code") != "exited"
        or terminal.get("exit_status") != "0"
        or terminal.get("failures") != []
        or not isinstance(invocation_id, str)
        or _INVOCATION_ID.fullmatch(invocation_id) is None
        or terminal.get("evidence_id")
        != canonical_sha256(
            {"domain": QUALIFICATION_TERMINAL_DOMAIN, "evidence": terminal_core}
        )
    ):
        raise C10PreflightError(
            "qualification terminal evidence is not an exact exited/0 pass"
        )
    try:
        recorded_at = datetime.fromisoformat(str(terminal.get("recorded_at")))
    except ValueError as error:
        raise C10PreflightError(
            "qualification terminal evidence has an invalid timestamp"
        ) from error
    if recorded_at.tzinfo is None or recorded_at.utcoffset() is None:
        raise C10PreflightError(
            "qualification terminal evidence timestamp lacks a timezone"
        )
    expected_plan = _file_reference(plan_path, project_root)
    expected_manifest = _file_reference(manifest_path, project_root)
    expected_recorder_reference = _file_reference(recorder, project_root)
    expected_service_reference = _file_reference(service, project_root)
    expected_installed_reference = _file_reference(installed_fragment, project_root)
    if (
        terminal.get("plan") != expected_plan
        or terminal.get("manifest") != expected_manifest
        or terminal.get("recorder") != expected_recorder_reference
        or terminal.get("reviewed_unit_fragment") != expected_service_reference
        or terminal.get("unit_fragment") != expected_installed_reference
    ):
        raise C10PreflightError(
            "qualification terminal evidence binds different authority bytes"
        )

    runtime = _validate_qualification_runtime_evidence(
        project_root=project_root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        plan=plan,
        runtime_root=runtime_root,
        report_root=report_root,
        runtime_path=runtime_path,
        invocation_id=invocation_id,
        reviewed_fragment=service,
        installed_fragment=installed_fragment,
    )
    runtime_reference = _file_reference(runtime_path, project_root)
    if terminal.get("qualification_runtime_evidence") != runtime_reference:
        raise C10PreflightError(
            "qualification terminal evidence binds a different runtime receipt"
        )

    progress_root = report_root / "supervisor-progress"
    if not progress_root.is_dir() or progress_root.is_symlink():
        raise C10PreflightError("qualification supervisor progress is unavailable")
    progress_candidates = sorted(progress_root.glob("*-canaries-complete.json"))
    if len(progress_candidates) != 1:
        raise C10PreflightError(
            "qualification requires exactly one canaries-complete progress receipt"
        )
    progress_path = progress_candidates[0]
    _regular_file(progress_path, "qualification canaries-complete progress")
    progress = _load_json(progress_path, "qualification canaries-complete progress")
    if terminal.get("canaries_complete_progress") != _file_reference(
        progress_path, project_root
    ):
        raise C10PreflightError(
            "qualification terminal binds different completion progress"
        )
    plan_binding = {key: expected_plan[key] for key in ("path", "sha256")}
    manifest_binding = {key: expected_manifest[key] for key in ("path", "sha256")}
    ledger_status = _mapping(
        progress.get("ledger_status"), "qualification progress ledger status"
    )
    snapshot = _mapping(
        ledger_status.get("snapshot"), "qualification progress ledger snapshot"
    )
    progress_campaign = _mapping(
        snapshot.get("campaign"), "qualification progress campaign"
    )
    progress_chunks = _mapping(
        snapshot.get("chunks"), "qualification progress chunk counts"
    )
    progress_jobs = _mapping(snapshot.get("jobs"), "qualification progress job counts")
    progress_next = _mapping(
        snapshot.get("next_chunk"), "qualification progress next chunk"
    )
    current_qualifications = _list(
        c10_binding.get("qualifications"), "current qualification references"
    )
    progress_qualifications = _list(
        snapshot.get("qualifications"), "qualification progress qualifications"
    )
    current_rows = [
        (
            row.get("library_id"),
            row.get("workload_stratum_id"),
            row.get("sha256"),
        )
        for row in current_qualifications
        if isinstance(row, Mapping)
    ]
    progress_rows = [
        (
            row.get("library_id"),
            row.get("workload_stratum_id"),
            row.get("receipt_sha256"),
        )
        for row in progress_qualifications
        if isinstance(row, Mapping) and row.get("state") == "qualified"
    ]
    qualification_scope = _qualification_scope(manifest)
    expected_ledger_binding = {key: c10_binding.get(key) for key in ("path", "sha256")}
    if (
        progress.get("schema_version") != "fidb-bsim-c10-supervisor-progress/v1"
        or progress.get("event") != "canaries-complete"
        or progress.get("campaign_id") != plan.get("id")
        or progress.get("campaign_state") != "disarmed"
        or progress.get("plan") != plan_binding
        or progress.get("manifest") != manifest_binding
        or progress.get("ledger") != expected_ledger_binding
        or ledger_status.get("schema_version") != "fidb-bsim-c10-work-ledger-status/v2"
        or ledger_status.get("canonical_sha256") != canonical_sha256(snapshot)
        or ledger_status.get("canonical_sha256") != c10_binding.get("status_sha256")
        or progress_campaign.get("campaign_id") != plan.get("id")
        or progress_campaign.get("state") != "disarmed"
        or progress_campaign.get("plan_sha256") != expected_plan["sha256"]
        or progress_campaign.get("manifest_sha256") != expected_manifest["sha256"]
        or progress_chunks
        != {
            "complete": qualification_scope["canary_chunks"],
            "planned": qualification_scope["production_chunks"],
        }
        or progress_jobs
        != {
            "complete": qualification_scope["canary_chunks"],
            "planned": qualification_scope["jobs"]
            - qualification_scope["canary_chunks"],
        }
        or progress_next != c10_binding.get("next_chunk")
        or snapshot.get("running_chunks") != []
        or len(current_rows) != qualification_scope["libraries"]
        or len(progress_qualifications) != qualification_scope["libraries"]
        or progress_rows != current_rows
    ):
        raise C10PreflightError(
            "qualification completion progress is not the exact post-canary state"
        )
    try:
        progress_created_at = datetime.fromisoformat(str(progress.get("created_at")))
    except ValueError as error:
        raise C10PreflightError(
            "qualification completion progress has an invalid timestamp"
        ) from error
    if (
        progress_created_at.tzinfo is None
        or progress_created_at.utcoffset() is None
        or recorded_at < progress_created_at
    ):
        raise C10PreflightError("qualification terminal predates canary completion")

    expected_runtime_wrapper = {
        "file": {
            "path": str(runtime_path.resolve()),
            "bytes": runtime_path.stat().st_size,
            "sha256": sha256_file(runtime_path),
        },
        "document": runtime,
    }
    capture_bindings: list[dict[str, Any]] = []
    seen_captures: set[Path] = set()
    for raw in current_qualifications:
        reference = _mapping(raw, "current qualification reference")
        stratum = str(reference.get("workload_stratum_id"))
        if _SAFE_TOKEN.fullmatch(stratum) is None:
            raise C10PreflightError("qualification receipt has an unsafe stratum")
        qualification_path = qualification_root / f"{stratum}.json"
        _regular_file(qualification_path, f"qualification receipt {stratum}")
        if reference.get("path") != qualification_path.relative_to(
            project_root
        ).as_posix() or reference.get("sha256") != sha256_file(qualification_path):
            raise C10PreflightError(
                f"qualification ledger binds a different receipt: {stratum}"
            )
        receipt = _load_json(qualification_path, f"qualification receipt {stratum}")
        if (
            receipt.get("schema_version") != "fidb-bsim-c10-stratum-qualification/v1"
            or receipt.get("status") != "pass"
            or receipt.get("library_id") != reference.get("library_id")
            or receipt.get("workload_stratum_id") != stratum
            or receipt.get("plan") != plan_binding
            or receipt.get("manifest") != manifest_binding
        ):
            raise C10PreflightError(
                f"qualification receipt authority differs: {stratum}"
            )
        capture_reference = _mapping(
            receipt.get("capture"), f"qualification capture reference {stratum}"
        )
        if set(capture_reference) != {"path", "sha256"}:
            raise C10PreflightError(
                f"qualification capture reference field set differs: {stratum}"
            )
        capture_path = _inside(
            project_root,
            str(capture_reference.get("path")),
            f"qualification capture result {stratum}",
        )
        try:
            capture_path.relative_to(canary_root)
        except ValueError as error:
            raise C10PreflightError(
                f"qualification capture escaped the canary root: {stratum}"
            ) from error
        _regular_file(capture_path, f"qualification capture result {stratum}")
        if capture_path in seen_captures or capture_reference.get(
            "sha256"
        ) != sha256_file(capture_path):
            raise C10PreflightError(
                f"qualification capture reference differs or repeats: {stratum}"
            )
        seen_captures.add(capture_path)
        capture = _load_json(capture_path, f"qualification capture result {stratum}")
        environment = _mapping(
            capture.get("execution_environment"),
            f"qualification capture environment {stratum}",
        )
        worker_runtime = _mapping(
            environment.get("worker_runtime"),
            f"qualification worker runtime {stratum}",
        )
        if (
            capture.get("schema_version") != "fidb-bsim-project-capture-result/v1"
            or capture.get("status") != "pass"
            or worker_runtime != expected_runtime_wrapper
            or _mapping(
                worker_runtime.get("document"),
                f"qualification runtime document {stratum}",
            ).get("invocation_id")
            != invocation_id
        ):
            raise C10PreflightError(
                f"qualification capture used a different service invocation: {stratum}"
            )
        capture_bindings.append(
            {
                "library_id": reference.get("library_id"),
                "workload_stratum_id": stratum,
                "qualification": _file_reference(qualification_path, project_root),
                "capture_result": _file_reference(capture_path, project_root),
            }
        )
    if len(capture_bindings) != qualification_scope["libraries"]:
        raise C10PreflightError(
            "qualification did not bind the exact invocation-matched captures"
        )
    return {
        "terminal_evidence": _file_reference(terminal_path, project_root),
        "runtime_evidence": runtime_reference,
        "canaries_complete_progress": _file_reference(progress_path, project_root),
        "systemd_unit": QUALIFICATION_UNIT,
        "invocation_id": invocation_id,
        "service_result": "success",
        "exit_code": "exited",
        "exit_status": "0",
        "recorder": expected_recorder_reference,
        "reviewed_unit_fragment": expected_service_reference,
        "unit_fragment": expected_installed_reference,
        "qualification_captures": capture_bindings,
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
    keys = [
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
    ]
    if plan.get("typed_canary") is not None:
        keys.append("typed_canary_root")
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


def _typed_status_from_connection(connection: sqlite3.Connection) -> dict[str, Any]:
    try:
        workload = inspect_coordinator_workload(connection)
    except CoordinatorError as error:
        raise C10PreflightError(
            "typed-canary coordinator lacks a workload identity"
        ) from error
    if workload != "bsim":
        raise C10PreflightError("typed-canary coordinator workload is not BSim")
    rows = connection.execute("""
        SELECT armed, paused, sync_generation, config_path, config_sha256,
               arm_authority_id, active_batch_id, active_admission_id,
               lookahead_batch_id, lookahead_admission_id
        FROM coordinator_state WHERE singleton=1
        """).fetchmany(2)
    if len(rows) != 1:
        raise C10PreflightError("typed-canary coordinator state is not unique")
    counts = {str(row["state"]): int(row["count"]) for row in connection.execute("""
            SELECT jobs.state,count(*) AS count
            FROM jobs JOIN batches ON batches.batch_id=jobs.batch_id
            WHERE jobs.active=1 AND batches.active=1
            GROUP BY jobs.state
            """)}
    job_rows = connection.execute("""
        SELECT jobs.job_id, jobs.batch_id, jobs.plan_digest,
               jobs.base_cell_id, jobs.state, jobs.attempt_count,
               jobs.lease_generation, jobs.result_json, jobs.error,
               jobs.failure_class, jobs.queue_row_json
        FROM jobs JOIN batches ON batches.batch_id=jobs.batch_id
        WHERE jobs.active=1 AND batches.active=1
        ORDER BY jobs.position,jobs.job_id
        """).fetchmany(2)
    if len(job_rows) != 1:
        raise C10PreflightError(
            "typed-canary coordinator does not contain exactly one active job"
        )
    job_row = job_rows[0]
    attempt_rows = connection.execute(
        """
        SELECT attempt_number, lease_generation, worker_id, state,
               started_at, ended_at, error
        FROM attempts WHERE job_id=? ORDER BY attempt_number
        """,
        (job_row["job_id"],),
    ).fetchmany(2)
    if len(attempt_rows) != 1:
        raise C10PreflightError(
            "typed-canary coordinator does not contain exactly one attempt"
        )
    attempt_row = attempt_rows[0]
    try:
        result = (
            json.loads(str(job_row["result_json"]))
            if job_row["result_json"] is not None
            else None
        )
        queue_row = json.loads(str(job_row["queue_row_json"]))
    except json.JSONDecodeError as error:
        raise C10PreflightError(
            "typed-canary coordinator contains malformed job evidence"
        ) from error
    state = rows[0]
    return {
        "armed": bool(state["armed"]),
        "paused": bool(state["paused"]),
        "sync_generation": int(state["sync_generation"]),
        "config_path": state["config_path"],
        "config_sha256": state["config_sha256"],
        "arm_authority_id": state["arm_authority_id"],
        "active_batch_id": state["active_batch_id"],
        "active_admission_id": state["active_admission_id"],
        "lookahead_batch_id": state["lookahead_batch_id"],
        "lookahead_admission_id": state["lookahead_admission_id"],
        "counts": {
            name: counts.get(name, 0)
            for name in ("blocked", "queued", "leased", "running", "complete", "failed")
        },
        "job": {
            "job_id": str(job_row["job_id"]),
            "batch_id": str(job_row["batch_id"]),
            "plan_digest": str(job_row["plan_digest"]),
            "base_cell": str(job_row["base_cell_id"]),
            "state": str(job_row["state"]),
            "attempt_count": int(job_row["attempt_count"]),
            "lease_generation": int(job_row["lease_generation"]),
            "result": result,
            "error": job_row["error"],
            "failure_class": job_row["failure_class"],
            "queue_row": queue_row,
            "attempt": {
                "attempt_number": int(attempt_row["attempt_number"]),
                "lease_generation": int(attempt_row["lease_generation"]),
                "worker_id": str(attempt_row["worker_id"]),
                "state": str(attempt_row["state"]),
                "started_at": str(attempt_row["started_at"]),
                "ended_at": attempt_row["ended_at"],
                "error": attempt_row["error"],
            },
        },
    }


def _typed_reference(
    project_root: Path,
    reference: object,
    label: str,
    *,
    expected: Path | None = None,
    within: Path | None = None,
) -> Path:
    value = dict(_mapping(reference, label))
    if set(value) != {"path", "bytes", "sha256"}:
        raise C10PreflightError(f"{label} has unexpected reference fields")
    spelling = value.get("path")
    if not isinstance(spelling, str) or not spelling:
        raise C10PreflightError(f"{label} has no path")
    path = _inside(project_root, spelling, label)
    _regular_file(path, label)
    if value != _file_reference(path, project_root):
        raise C10PreflightError(f"{label} identity changed")
    if expected is not None and path != expected.resolve():
        raise C10PreflightError(f"{label} path changed")
    if within is not None:
        try:
            path.relative_to(within.resolve())
        except ValueError as error:
            raise C10PreflightError(f"{label} escapes the isolated root") from error
    return path


def _typed_queue_authority(
    project_root: Path,
    plan: Mapping[str, Any],
    manifest: Mapping[str, Any],
    manifest_path: Path,
    queue_path: Path,
) -> tuple[QueueConfig, dict[str, Any]]:
    try:
        observed = queue_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise C10PreflightError("typed-canary queue is unreadable") from error
    expected = _recompute_typed_canary_queue(
        project_root, plan, manifest_path, manifest
    )
    if observed != expected:
        raise C10PreflightError(
            "typed-canary queue differs from the digest-pinned renderer"
        )
    try:
        config = QueueConfig.load(queue_path, project_root)
        resolved = resolve_bsim_typed_canary_plan(manifest_path, project_root)
    except Exception as error:
        raise C10PreflightError(
            "typed-canary queue does not resolve against the full manifest"
        ) from error
    if (
        len(config.batches) != 1
        or config.batches[0].queue_digest != resolved.get("queue_digest")
        or len(_list(resolved.get("cells"), "typed-canary resolved cells")) != 1
        or len(_list(resolved.get("queue_preview"), "typed-canary queue preview")) != 1
    ):
        raise C10PreflightError("typed-canary queue is not the exact one-cell plan")
    return config, dict(resolved)


def _validate_typed_allocation_generation(
    *,
    project_root: Path,
    typed_root: Path,
    path: Path,
    admission: Mapping[str, Any],
    queue_path: Path,
    plan_path: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    document = _load_json(path, "typed-canary allocation generation")
    core = {
        "schema_version": "fidb-bsim-c10-allocation-generation/v1",
        "admission_id": admission.get("admission_id"),
        "batch_id": admission.get("batch_id"),
        "chunk_id": admission.get("chunk_id"),
        "sync_generation": admission.get("sync_generation"),
        "queue_sha256": sha256_file(queue_path),
        "plan_sha256": sha256_file(plan_path),
        "manifest_sha256": sha256_file(manifest_path),
        "resolved_workers": 1,
        "hard_max_workers": 10,
    }
    identity = {
        key: value
        for key, value in core.items()
        if key not in {"resolved_workers", "hard_max_workers"}
    }
    generation_id = admission_canonical_sha256(
        "fidb-bsim-c10-allocation-generation-v1", identity
    )
    expected = {**core, "generation_id": generation_id}
    expected_path = typed_root / "allocation-generations" / f"{generation_id}.json"
    if document != expected or path.resolve() != expected_path.resolve():
        raise C10PreflightError(
            "typed-canary allocation generation differs from admission"
        )
    return document


def _typed_terminal_recorder_command(
    *, project_root: Path, typed_root: Path, unit: str
) -> list[str]:
    return [
        str(project_root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(project_root / "scripts/record_bsim_typed_terminal_v46.py"),
        "--project-root",
        str(project_root),
        "--typed-root",
        str(typed_root),
        "--result",
        str(typed_root / "typed-canary-result.json"),
        "--output",
        str(typed_root / "terminal-evidence.json"),
        "--unit",
        unit,
        "--unit-fragment",
        str(TYPED_CANARY_UNIT_ROOT / unit),
    ]


def _validate_typed_runtime_evidence(
    *,
    project_root: Path,
    typed_root: Path,
    path: Path,
    descriptor: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> dict[str, Any]:
    document = _load_json(path, "typed-canary runtime evidence")
    limits = _mapping(document.get("limits"), "typed-canary runtime limits")
    cpu_max = str(limits.get("cpu_max", "")).split()
    try:
        cpu_ratio_is_exact = (
            len(cpu_max) == 2
            and cpu_max[0] != "max"
            and cpu_max[1] != "max"
            and int(cpu_max[0]) == 4 * int(cpu_max[1])
            and int(cpu_max[1]) > 0
        )
    except ValueError:
        cpu_ratio_is_exact = False
    unit = descriptor.get("systemd_unit")
    cgroup_path = document.get("cgroup_path")
    invocation_id = document.get("invocation_id")
    if (
        document.get("schema_version") != "fidb-bsim-worker-runtime/v1"
        or document.get("status") != "pass"
        or document.get("worker_id") != "typed-canary-v46"
        or document.get("worker_ordinal") != 1
        or document.get("unit") != unit
        or not isinstance(invocation_id, str)
        or _INVOCATION_ID.fullmatch(invocation_id) is None
        or not isinstance(cgroup_path, str)
        or not cgroup_path.startswith("/")
        or Path(cgroup_path).name != unit
        or not cpu_ratio_is_exact
        or limits.get("cpu_quota_ratio") != 4
        or limits.get("memory_high") != 6 * 1024**3
        or limits.get("memory_max") != 8 * 1024**3
        or limits.get("pids_max") != 2048
    ):
        raise C10PreflightError(
            "typed-canary runtime evidence differs from the exact resource envelope"
        )
    observed_at = document.get("observed_at")
    try:
        timestamp = datetime.fromisoformat(str(observed_at))
    except ValueError as error:
        raise C10PreflightError(
            "typed-canary runtime evidence has an invalid timestamp"
        ) from error
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise C10PreflightError(
            "typed-canary runtime evidence timestamp is not timezone-aware"
        )
    identity = canonical_sha256(
        {
            "domain": "fidb-bsim-worker-runtime-evidence-v1",
            "document": document,
        }
    )
    expected_path = typed_root / "worker-runtime" / f"{identity}.json"
    if path.resolve() != expected_path.resolve():
        raise C10PreflightError(
            "typed-canary runtime evidence path differs from its identity"
        )
    sandbox = _mapping(document.get("sandbox"), "typed-canary systemd sandbox evidence")
    execution = _mapping(plan.get("execution"), "plan execution")
    service_spelling = execution.get("typed_canary_service_template")
    if not isinstance(service_spelling, str) or not service_spelling:
        raise C10PreflightError("plan lacks the typed-canary service authority")
    service_source = _inside(
        project_root, service_spelling, "typed-canary service authority"
    )
    _regular_file(service_source, "typed-canary service authority")
    service_sha256 = _digest(
        execution.get("typed_canary_service_template_sha256"),
        "typed-canary service authority digest",
    )
    fragment = _mapping(sandbox.get("fragment"), "typed-canary installed fragment")
    fragment_path = Path(str(fragment.get("path"))).resolve()
    _regular_file(fragment_path, "typed-canary installed fragment")
    properties = _mapping(
        sandbox.get("properties"), "typed-canary effective systemd properties"
    )
    expected_command = " ".join(
        isolated_bsim_cli_command(
            project_root,
            "bsim-queue",
            "typed-canary",
            "--project-root",
            project_root,
            "--queue",
            project_root / "bsim/backfill-c10-fresh-v46.typed-canary.queue.toml",
            "--execute",
        )
    )

    def command_argv(value: object) -> list[str]:
        return [
            fragment.split(" ;", 1)[0] for fragment in str(value).split("argv[]=")[1:]
        ]

    expected_pre = [
        f"/usr/bin/install -d -m 0700 {typed_root / name}"
        for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
    ]
    expected_stop = " ".join(
        _typed_terminal_recorder_command(
            project_root=project_root,
            typed_root=typed_root,
            unit=str(unit),
        )
    )
    expected_properties = {
        "DropInPaths": "",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": str(typed_root.resolve()),
        "ReadOnlyPaths": "/tmp /var/tmp /dev/shm /sys/fs/cgroup",
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
    }
    expected_environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(typed_root / "tmp"),
        "TMP": str(typed_root / "tmp"),
        "TEMP": str(typed_root / "tmp"),
        "HOME": str(typed_root / "home"),
        "XDG_CACHE_HOME": str(typed_root / "xdg-cache"),
        "XDG_CONFIG_HOME": str(typed_root / "xdg-config"),
        "XDG_DATA_HOME": str(typed_root / "xdg-data"),
    }
    try:
        effective_environment = dict(
            value.split("=", 1)
            for value in shlex.split(str(properties.get("Environment")))
        )
        unset_environment = set(shlex.split(str(properties.get("UnsetEnvironment"))))
    except ValueError:
        effective_environment = {}
        unset_environment = set()
    try:
        main_pid = int(str(properties.get("MainPID")))
    except ValueError:
        main_pid = 0
    if (
        sandbox.get("schema_version") != "fidb-bsim-typed-canary-systemd-sandbox/v1"
        or sandbox.get("status") != "pass"
        or sandbox.get("unit") != descriptor.get("systemd_unit")
        or sandbox.get("reviewed_fragment")
        != _file_reference(service_source, project_root)
        or sha256_file(service_source) != service_sha256
        or fragment.get("sha256") != service_sha256
        or fragment.get("bytes") != fragment_path.stat().st_size
        or sha256_file(fragment_path) != service_sha256
        or properties.get("FragmentPath") != str(fragment_path)
        or properties.get("ControlGroup") != cgroup_path
        or main_pid < 1
        or any(
            properties.get(key) != value for key, value in expected_properties.items()
        )
        or effective_environment != expected_environment
        or unset_environment != set(OUTER_UNSET_ENVIRONMENT)
        or command_argv(properties.get("ExecStartPre")) != expected_pre
        or command_argv(properties.get("ExecStart")) != [expected_command]
        or command_argv(properties.get("ExecStartPost"))
        or command_argv(properties.get("ExecStopPost")) != [expected_stop]
        or "mount" not in str(properties.get("SystemCallFilter", ""))
    ):
        raise C10PreflightError(
            "typed-canary effective systemd sandbox differs from authority"
        )
    namespace = _mapping(sandbox.get("mount_namespace"), "typed-canary mount namespace")
    targets = _mapping(namespace.get("targets"), "typed-canary sandbox mounts")
    expected_targets = {
        "typed_root": typed_root.resolve(),
        "project_root": project_root.resolve(),
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
    }
    if (
        namespace.get("schema_version") != "fidb-bsim-typed-canary-mount-sandbox/v1"
        or namespace.get("status") != "pass"
        or namespace.get("only_typed_root_writable_below_project") is not True
        or set(targets) != set(expected_targets)
    ):
        raise C10PreflightError("typed-canary mount namespace evidence is invalid")
    for name, expected_target in expected_targets.items():
        target = _mapping(targets.get(name), f"typed-canary {name} mount")
        if (
            target.get("path") != str(expected_target.resolve())
            or not isinstance(target.get("mount_id"), str)
            or not target.get("mount_id")
            or not isinstance(target.get("options"), list)
            or not isinstance(target.get("filesystem"), str)
            or not isinstance(target.get("source"), str)
            or target.get("writable") is not (name == "typed_root")
            or (
                name == "typed_root"
                and target.get("mount_point") != str(typed_root.resolve())
            )
        ):
            raise C10PreflightError(
                f"typed-canary {name} mount evidence differs from isolation"
            )
    return document


def _validate_typed_terminal_evidence(
    *,
    project_root: Path,
    typed_root: Path,
    terminal_path: Path,
    result_path: Path,
    result: Mapping[str, Any],
    runtime: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> dict[str, Any]:
    """Require durable systemd success/exited/0 for the exact typed invocation."""

    _regular_file(terminal_path, "typed-canary terminal evidence")
    terminal = _load_json(terminal_path, "typed-canary terminal evidence")
    fields = {
        "schema_version",
        "status",
        "recorded_at",
        "systemd_unit",
        "invocation_id",
        "service_result",
        "exit_code",
        "exit_status",
        "typed_canary_result",
        "recorder",
        "unit_fragment",
        "failures",
        "evidence_id",
    }
    core = {key: value for key, value in terminal.items() if key != "evidence_id"}
    unit = descriptor.get("systemd_unit")
    invocation_id = terminal.get("invocation_id")
    if (
        descriptor.get("require_terminal_evidence") is not True
        or unit != "fidb-bsim-typed-canary-v46.service"
        or set(terminal) != fields
        or terminal.get("schema_version") != TYPED_CANARY_TERMINAL_SCHEMA
        or terminal.get("status") != "pass"
        or terminal.get("systemd_unit") != unit
        or terminal.get("service_result") != "success"
        or terminal.get("exit_code") != "exited"
        or terminal.get("exit_status") != "0"
        or terminal.get("failures") != []
        or not isinstance(invocation_id, str)
        or _INVOCATION_ID.fullmatch(invocation_id) is None
        or terminal.get("evidence_id")
        != canonical_sha256({"domain": TYPED_CANARY_TERMINAL_DOMAIN, "evidence": core})
    ):
        raise C10PreflightError(
            "typed-canary terminal evidence is not an exact exited/0 pass"
        )
    try:
        recorded_at = datetime.fromisoformat(str(terminal.get("recorded_at")))
        completed_at = datetime.fromisoformat(str(result.get("completed_at")))
    except ValueError as error:
        raise C10PreflightError(
            "typed-canary terminal evidence has an invalid timestamp"
        ) from error
    if (
        recorded_at.tzinfo is None
        or recorded_at.utcoffset() is None
        or completed_at.tzinfo is None
        or completed_at.utcoffset() is None
        or recorded_at < completed_at
    ):
        raise C10PreflightError(
            "typed-canary terminal evidence timestamp precedes its result"
        )
    if terminal.get("typed_canary_result") != _file_reference(
        result_path, project_root
    ):
        raise C10PreflightError(
            "typed-canary terminal evidence binds a different result"
        )
    execution = _mapping(plan.get("execution"), "plan execution")
    recorder = _inside(
        project_root,
        str(execution.get("typed_terminal_recorder")),
        "typed terminal recorder",
    )
    expected_recorder = (
        project_root / "scripts/record_bsim_typed_terminal_v46.py"
    ).resolve()
    recorder_sha256 = _digest(
        execution.get("typed_terminal_recorder_sha256"),
        "typed terminal recorder digest",
    )
    _regular_file(recorder, "typed terminal recorder")
    if (
        recorder != expected_recorder
        or sha256_file(recorder) != recorder_sha256
        or terminal.get("recorder") != _file_reference(recorder, project_root)
    ):
        raise C10PreflightError(
            "typed-canary terminal evidence binds a different recorder"
        )
    service_source = _inside(
        project_root,
        str(execution.get("typed_canary_service_template")),
        "typed-canary service authority",
    )
    expected_service = (
        project_root / "operations/fidb-bsim-typed-canary-v46.service"
    ).resolve()
    service_sha256 = _digest(
        execution.get("typed_canary_service_template_sha256"),
        "typed-canary service authority digest",
    )
    _regular_file(service_source, "typed-canary service authority")
    fragment_path = TYPED_CANARY_UNIT_ROOT / str(unit)
    _regular_file(fragment_path, "typed-canary installed fragment")
    expected_fragment = {
        "path": str(fragment_path.resolve()),
        "sha256": sha256_file(fragment_path),
        "bytes": fragment_path.stat().st_size,
    }
    sandbox = _mapping(runtime.get("sandbox"), "typed-canary systemd sandbox")
    properties = _mapping(
        sandbox.get("properties"), "typed-canary effective systemd properties"
    )
    if (
        service_source != expected_service
        or sha256_file(service_source) != service_sha256
        or expected_fragment.get("sha256") != service_sha256
        or terminal.get("unit_fragment") != expected_fragment
        or runtime.get("schema_version") != "fidb-bsim-worker-runtime/v1"
        or runtime.get("status") != "pass"
        or runtime.get("worker_id") != "typed-canary-v46"
        or runtime.get("unit") != unit
        or runtime.get("invocation_id") != invocation_id
        or sandbox.get("status") != "pass"
        or sandbox.get("unit") != unit
        or sandbox.get("fragment") != expected_fragment
        or sandbox.get("reviewed_fragment")
        != _file_reference(service_source, project_root)
        or properties.get("FragmentPath") != str(fragment_path)
    ):
        raise C10PreflightError(
            "typed-canary terminal evidence does not bind its runtime invocation"
        )
    return terminal


_WORKER_CODE_IDENTITY_KEYS = (
    "coordinator_module",
    "coordinator_config_module",
    "plan_request_module",
    "bsim_queue_module",
    "bsim_queue_cli_module",
    "bsim_admission_module",
    "bsim_preflight_module",
    "bsim_sequencer_module",
    "evidence_module",
    "capture_contract_module",
    "collision_index_module",
    "hardware_worker_module",
    "isolated_cli_launcher",
    "worker_service_template",
    "typed_canary_service_template",
    "typed_terminal_recorder",
    "capture_support_driver",
    "bulk_signature_dumper",
    "capture_verifier",
    "runtime_module",
    "queue_service_module",
    "operations_policy_module",
    "pipeline_module",
    "validation_analysis_module",
)


def _expected_worker_code_identity(
    project_root: Path, plan: Mapping[str, Any]
) -> dict[str, dict[str, object]]:
    execution = _mapping(plan.get("execution"), "plan execution")
    identities: dict[str, dict[str, object]] = {}
    for key in _WORKER_CODE_IDENTITY_KEYS:
        spelling = execution.get(key)
        if not isinstance(spelling, str) or not spelling:
            raise C10PreflightError(f"plan execution.{key} has no path")
        path = _inside(project_root, spelling, f"execution.{key}")
        _regular_file(path, f"execution.{key}")
        digest = _digest(execution.get(f"{key}_sha256"), f"execution.{key}_sha256")
        if sha256_file(path) != digest:
            raise C10PreflightError(f"execution.{key} changed")
        identities[key] = _file_reference(path, project_root)
    return identities


def _validate_typed_cell_seal(
    *,
    project_root: Path,
    typed_root: Path,
    descriptor: Mapping[str, Any],
    plan: Mapping[str, Any],
    plan_path: Path,
    manifest_path: Path,
    queue_path: Path,
    admission_path: Path,
    allocation_path: Path,
    allocation_generation_path: Path,
    runtime_path: Path,
    seal_path: Path,
    job: Mapping[str, Any],
) -> dict[str, Any]:
    seal = _load_json(seal_path, "typed-canary cell seal")
    if set(seal) != {
        "schema_version",
        "status",
        "created_at",
        "job",
        "authority",
        "capture",
        "publication",
        "outputs",
        "relationships",
    } or (
        seal.get("schema_version") != "fidb-bsim-cell-seal/v1"
        or seal.get("status") != "pass"
    ):
        raise C10PreflightError("typed-canary cell seal is not an exact pass")
    seal_job = _mapping(seal.get("job"), "typed-canary cell-seal job")
    if (
        seal_job.get("job_id") != job.get("job_id")
        or seal_job.get("batch_id") != "typed-canary-sqlite"
        or seal_job.get("base_cell") != descriptor.get("source_cell_id")
        or seal_job.get("attempt_number") != 1
        or seal_job.get("lease_generation") != job.get("lease_generation")
        or seal_job.get("plan_digest") != job.get("plan_digest")
    ):
        raise C10PreflightError("typed-canary cell seal differs from coordinator job")
    authority = _mapping(seal.get("authority"), "typed-canary cell-seal authority")
    for name, expected in (
        ("queue", queue_path),
        ("materialized_manifest", manifest_path),
        ("generated_plan", plan_path),
        ("library_admission", admission_path),
        ("allocation_generation", allocation_generation_path),
    ):
        _typed_reference(
            project_root,
            authority.get(name),
            f"typed-canary cell-seal {name}",
            expected=expected,
        )
    allocation_reference = _mapping(
        authority.get("worker_allocation"),
        "typed-canary cell-seal worker allocation",
    )
    allocation_identity = _file_reference(allocation_path, project_root)
    if (
        any(
            allocation_reference.get(key) != value
            for key, value in allocation_identity.items()
        )
        or allocation_reference.get("worker_ordinal") != 1
        or allocation_reference.get("chunk_id") != descriptor.get("chunk_id")
        or allocation_reference.get("library_id") != descriptor.get("library_id")
        or allocation_reference.get("workload_stratum_id")
        != descriptor.get("workload_stratum_id")
    ):
        raise C10PreflightError(
            "typed-canary cell seal does not bind the worker allocation"
        )
    if authority.get("worker_execution_code") != _expected_worker_code_identity(
        project_root, plan
    ):
        raise C10PreflightError(
            "typed-canary cell seal does not bind the current worker code"
        )
    source_seal = _typed_reference(
        project_root,
        authority.get("source_cell_seal"),
        "typed-canary source cell seal",
    )
    del source_seal

    publication_root = (typed_root / "publication").resolve()
    final = seal_path.parent.resolve()
    try:
        final.relative_to(publication_root)
    except ValueError as error:
        raise C10PreflightError(
            "typed-canary publication escapes its isolated root"
        ) from error
    outputs = _mapping(seal.get("outputs"), "typed-canary cell-seal outputs")
    required_outputs = {
        "bundle",
        "provenance_receipt",
        "capture_result",
        "content_manifest",
        "semantic_summary",
        "vector_index",
        "reconciliation",
        "program_mapping",
        "fresh_import_receipt",
        "program_inventory",
        "sealed_object_inventory",
        "staged_object_inventory",
        "logs_manifest",
        "independent_verification",
        "vector_corpus_admission",
        "catalogue_entry",
    }
    if set(outputs) != required_outputs:
        raise C10PreflightError("typed-canary cell seal is relationship-incomplete")
    output_paths = {
        name: _typed_reference(
            project_root,
            reference,
            f"typed-canary published {name}",
            within=final,
        )
        for name, reference in outputs.items()
    }
    publication = _mapping(
        seal.get("publication"), "typed-canary cell-seal publication"
    )
    if (
        publication.get("state") != "atomically-published"
        or publication.get("method") != "same-filesystem-directory-rename"
        or publication.get("final_directory")
        != final.relative_to(project_root).as_posix()
        or publication.get("outputs_sha256") != canonical_sha256(outputs)
        or publication.get("capture_attempt_work") != "retained"
        or publication.get("capture_work_pruned") is not False
    ):
        raise C10PreflightError("typed-canary publication evidence is invalid")

    capture = _mapping(seal.get("capture"), "typed-canary cell-seal capture")
    capture_output = _inside(
        project_root, str(capture.get("output")), "typed-canary capture output"
    )
    try:
        capture_output.relative_to(typed_root)
    except ValueError as error:
        raise C10PreflightError(
            "typed-canary capture output escapes its isolated root"
        ) from error
    capture_result_path = capture_output / "capture-result.json"
    _regular_file(capture_result_path, "typed-canary retained capture result")
    capture_result = _load_json(
        capture_result_path, "typed-canary retained capture result"
    )
    capture_source = _mapping(
        capture_result.get("source_cell"), "typed-canary capture source"
    )
    normalized = _mapping(
        capture_result.get("normalized"), "typed-canary normalized capture"
    )
    h2 = _mapping(capture_result.get("h2_round_trip"), "typed-canary H2 result")
    if (
        capture.get("method") != "fresh-sealed-object-import/v1"
        or capture.get("source_cell_id") != descriptor.get("source_cell_id")
        or capture.get("exact_identity") != descriptor.get("exact_identity")
        or capture.get("capture_result_sha256") != sha256_file(capture_result_path)
        or capture_result.get("schema_version") != "fidb-bsim-project-capture-result/v1"
        or capture_result.get("capture_method") != "fresh-sealed-object-import/v1"
        or capture_result.get("status") != "pass"
        or capture_source.get("source_cell_id") != descriptor.get("source_cell_id")
        or capture_source.get("exact_identity") != descriptor.get("exact_identity")
        or normalized.get("program_count") != descriptor.get("expected_programs")
        or normalized.get("vector_hash_collision_count") != 0
        or h2.get("status") != "pass"
    ):
        raise C10PreflightError("typed-canary retained capture is not an exact pass")
    if sha256_file(output_paths["capture_result"]) != sha256_file(capture_result_path):
        raise C10PreflightError(
            "typed-canary published capture result differs from retained capture"
        )

    verification = _load_json(
        output_paths["independent_verification"],
        "typed-canary independent verification",
    )
    relationships = _mapping(
        seal.get("relationships"), "typed-canary cell-seal relationships"
    )
    if (
        verification.get("schema_version")
        != "fidb-bsim-independent-capture-verification/v1"
        or verification.get("status") != "pass"
        or verification.get("program_count") != descriptor.get("expected_programs")
        or relationships.get("independent_verification_sha256")
        != canonical_sha256(verification)
        or relationships.get("program_count") != descriptor.get("expected_programs")
        or relationships.get("vector_hash_collision_count") != 0
        or relationships.get("h2_round_trip_status") != "pass"
        or relationships.get("h2_round_trip_sha256") != canonical_sha256(h2)
    ):
        raise C10PreflightError(
            "typed-canary independent verification relationships are invalid"
        )
    job_result = _mapping(job.get("result"), "typed-canary coordinator result")
    if (
        job_result.get("schema_version") != "fidb-bsim-coordinator-job-result/v1"
        or job_result.get("status") != "pass"
        or job_result.get("cell_seal") != _file_reference(seal_path, project_root)
        or job_result.get("worker_allocation_sha256") != sha256_file(allocation_path)
        or job_result.get("worker_runtime_evidence")
        != _file_reference(runtime_path, project_root)
        or job_result.get("independent_verification")
        != dict(outputs["independent_verification"])
        or job_result.get("content_sha256") != verification.get("content_sha256")
        or job_result.get("semantic_sha256") != verification.get("semantic_sha256")
    ):
        raise C10PreflightError(
            "typed-canary coordinator result differs from published evidence"
        )
    return seal


def verify_typed_canary(
    project_root: Path,
    plan: Mapping[str, Any],
    manifest: Mapping[str, Any],
    plan_path: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    """Revalidate the isolated typed coordinator canary without mutating it."""

    outputs = _mapping(plan.get("outputs"), "plan outputs")
    typed_root = _runtime_path(
        project_root, outputs.get("typed_canary_root"), "typed-canary root"
    )
    result_path = typed_root / "typed-canary-result.json"
    terminal_path = typed_root / "terminal-evidence.json"
    state_path = typed_root / "coordinator.sqlite3"
    queue_path = _inside(
        project_root,
        str(outputs.get("typed_canary_queue_authority")),
        "typed-canary queue",
    )
    for path, label in (
        (result_path, "typed-canary result"),
        (state_path, "typed-canary coordinator"),
        (queue_path, "typed-canary queue"),
    ):
        _regular_file(path, label)
    descriptor = dict(_mapping(manifest.get("typed_canary"), "typed canary"))
    expected_descriptor = dict(
        _mapping(plan.get("typed_canary"), "plan typed canary")
    ) | {
        "schema_version": "fidb-bsim-c10-typed-canary/v1",
        "source_cell_id": descriptor.get("source_cell_id"),
        "exact_identity": descriptor.get("exact_identity"),
        "sealed_object_inventory_sha256": descriptor.get(
            "sealed_object_inventory_sha256"
        ),
        "chunk_sha256": descriptor.get("chunk_sha256"),
        "production_admission_effect": "none",
    }
    if (
        descriptor != expected_descriptor
        or not isinstance(descriptor.get("source_cell_id"), str)
        or not descriptor.get("source_cell_id")
        or not isinstance(descriptor.get("exact_identity"), str)
        or not descriptor.get("exact_identity")
        or _HEX64.fullmatch(str(descriptor.get("sealed_object_inventory_sha256")))
        is None
        or _HEX64.fullmatch(str(descriptor.get("chunk_sha256"))) is None
    ):
        raise C10PreflightError("typed-canary descriptor differs from generated plan")
    config, resolved = _typed_queue_authority(
        project_root, plan, manifest, manifest_path, queue_path
    )
    resolved_cell = _mapping(
        _list(resolved.get("cells"), "typed-canary resolved cells")[0],
        "typed-canary resolved cell",
    )
    resolved_bsim = _mapping(
        resolved_cell.get("bsim"),
        "typed-canary resolved BSim cell",
    )
    if (
        resolved_cell.get("id") != descriptor.get("source_cell_id")
        or resolved_bsim.get("source_cell_id") != descriptor.get("source_cell_id")
        or resolved_bsim.get("exact_identity") != descriptor.get("exact_identity")
        or _mapping(
            resolved_bsim.get("sealed_object_inventory"),
            "typed-canary resolved object inventory",
        ).get("inventory_sha256")
        != descriptor.get("sealed_object_inventory_sha256")
    ):
        raise C10PreflightError("typed-canary queue resolves a different source cell")
    result = _load_json(result_path, "typed-canary result")
    core = {key: value for key, value in result.items() if key != "result_id"}
    if (
        result.get("schema_version") != "fidb-bsim-c10-typed-canary-result/v1"
        or result.get("status") != "pass"
        or result.get("typed_canary") != descriptor
        or result.get("production_admission_effect") != "none"
        or result.get("counts_toward_stratum_qualification") is not False
        or result.get("result_id")
        != canonical_sha256(
            {"domain": "fidb-bsim-c10-typed-canary-result-v1", "result": core}
        )
    ):
        raise C10PreflightError("typed-canary result is not an exact pass")
    production_invariant = _mapping(
        result.get("production_state_invariant"),
        "typed-canary production-state invariant",
    )
    expected_absence = {
        "schema_version": "fidb-bsim-typed-canary-production-absence/v1",
        "status": "absent",
        "coordinator_state": str(outputs.get("coordinator_database")),
        "production_root": str(outputs.get("production_root")),
    }
    if (
        production_invariant.get("before") != expected_absence
        or production_invariant.get("after") != expected_absence
    ):
        raise C10PreflightError(
            "typed-canary result does not prove production stayed absent"
        )

    _typed_reference(
        project_root, result.get("plan"), "typed-canary plan", expected=plan_path
    )
    _typed_reference(
        project_root,
        result.get("manifest"),
        "typed-canary manifest",
        expected=manifest_path,
    )
    _typed_reference(
        project_root,
        result.get("queue"),
        "typed-canary queue",
        expected=queue_path,
    )
    retained: dict[str, Path] = {}
    for name in (
        "admission",
        "worker_allocation",
        "allocation_generation",
        "worker_runtime_evidence",
        "cell_seal",
    ):
        retained[name] = _typed_reference(
            project_root,
            result.get(name),
            f"typed-canary {name}",
            within=typed_root,
        )
    if (
        result.get("coordinator_state")
        != state_path.relative_to(project_root).as_posix()
    ):
        raise C10PreflightError("typed-canary result binds a different coordinator")
    status, sqlite_files = _stable_sqlite_status(
        state_path, _typed_status_from_connection, "typed-canary coordinator"
    )
    counts = _mapping(status.get("counts"), "typed-canary counts")
    job = _mapping(status.get("job"), "typed-canary coordinator job")
    attempt = _mapping(job.get("attempt"), "typed-canary coordinator attempt")
    queue_preview = _list(
        resolved.get("queue_preview"), "typed-canary resolved queue preview"
    )
    if (
        status.get("armed") is not True
        or status.get("paused") is not False
        or status.get("sync_generation") != 1
        or Path(str(status.get("config_path"))).resolve() != queue_path
        or status.get("config_sha256") != sha256_file(queue_path)
        or any(
            status.get(name) is not None
            for name in (
                "active_batch_id",
                "active_admission_id",
                "lookahead_batch_id",
                "lookahead_admission_id",
            )
        )
        or counts.get("complete") != 1
        or any(
            counts.get(name) != 0
            for name in ("blocked", "queued", "leased", "running", "failed")
        )
        or job.get("batch_id") != "typed-canary-sqlite"
        or job.get("base_cell") != descriptor.get("source_cell_id")
        or job.get("state") != "complete"
        or job.get("attempt_count") != 1
        or job.get("lease_generation") != 1
        or job.get("plan_digest") != resolved.get("plan_digest")
        or job.get("queue_row") != queue_preview[0]
        or job.get("error") is not None
        or job.get("failure_class") is not None
        or attempt.get("attempt_number") != 1
        or attempt.get("lease_generation") != 1
        or attempt.get("worker_id") != "typed-canary-v46"
        or attempt.get("state") != "complete"
        or not isinstance(attempt.get("started_at"), str)
        or not attempt.get("started_at")
        or not isinstance(attempt.get("ended_at"), str)
        or not attempt.get("ended_at")
        or attempt.get("error") is not None
    ):
        raise C10PreflightError("typed-canary coordinator is not one drained pass")

    try:
        admission = validate_typed_canary_admission(
            root=project_root,
            receipt_path=retained["admission"],
            state=state_path,
            queue=queue_path,
            plan=plan_path,
            manifest=manifest_path,
            config=config,
            descriptor=descriptor,
            status=status,
        )
    except BSimAdmissionError as error:
        raise C10PreflightError("typed-canary admission is invalid") from error
    admission_id = admission.get("admission_id")
    if status.get("arm_authority_id") != admission_id:
        raise C10PreflightError(
            "typed-canary coordinator does not bind its exact admission"
        )

    allocation = _load_json(
        retained["worker_allocation"], "typed-canary worker allocation"
    )
    try:
        allocation_created = datetime.fromisoformat(str(allocation.get("created_at")))
    except ValueError as error:
        raise C10PreflightError(
            "typed-canary worker allocation has an invalid timestamp"
        ) from error
    if allocation_created.tzinfo is None or allocation_created.utcoffset() is None:
        raise C10PreflightError(
            "typed-canary worker allocation timestamp is not timezone-aware"
        )
    try:
        validated_allocation = validate_resolution_receipt(
            project_root=project_root,
            receipt=allocation,
            plan_path=plan_path,
            manifest_path=manifest_path,
            chunk_id=str(descriptor["chunk_id"]),
            qualification_path=None,
            now=allocation_created,
        )
    except (TypeError, ValueError) as error:
        raise C10PreflightError(
            "typed-canary worker allocation does not reproduce"
        ) from error
    allocation_chunk = _mapping(
        validated_allocation.get("chunk"), "typed-canary allocation chunk"
    )
    allocation_id = canonical_sha256(
        {
            "domain": "fidb-bsim-c10-typed-canary-worker-allocation-v1",
            "receipt": allocation,
        }
    )
    expected_allocation_path = typed_root / "allocations" / f"{allocation_id}.json"
    if (
        retained["worker_allocation"].resolve() != expected_allocation_path.resolve()
        or validated_allocation.get("resolved_workers") != 1
        or allocation_chunk.get("kind") != "canary"
        or allocation_chunk.get("chunk_id") != descriptor.get("chunk_id")
        or allocation_chunk.get("source_cell_ids") != [descriptor.get("source_cell_id")]
        or allocation_chunk.get("cell_count") != 1
    ):
        raise C10PreflightError(
            "typed-canary worker allocation differs from the one-cell authority"
        )

    _validate_typed_allocation_generation(
        project_root=project_root,
        typed_root=typed_root,
        path=retained["allocation_generation"],
        admission=admission,
        queue_path=queue_path,
        plan_path=plan_path,
        manifest_path=manifest_path,
    )
    runtime = _validate_typed_runtime_evidence(
        project_root=project_root,
        typed_root=typed_root,
        path=retained["worker_runtime_evidence"],
        descriptor=descriptor,
        plan=plan,
    )
    _validate_typed_terminal_evidence(
        project_root=project_root,
        typed_root=typed_root,
        terminal_path=terminal_path,
        result_path=result_path,
        result=result,
        runtime=runtime,
        descriptor=descriptor,
        plan=plan,
    )
    _validate_typed_cell_seal(
        project_root=project_root,
        typed_root=typed_root,
        descriptor=descriptor,
        plan=plan,
        plan_path=plan_path,
        manifest_path=manifest_path,
        queue_path=queue_path,
        admission_path=retained["admission"],
        allocation_path=retained["worker_allocation"],
        allocation_generation_path=retained["allocation_generation"],
        runtime_path=retained["worker_runtime_evidence"],
        seal_path=retained["cell_seal"],
        job=job,
    )
    recorded_status = _mapping(result.get("queue_status"), "typed-canary result status")
    recorded_counts = _mapping(
        recorded_status.get("counts"), "typed-canary result counts"
    )
    recorded_block = _mapping(
        result.get("execution_block"), "typed-canary result execution block"
    )
    if (
        recorded_status.get("sync_generation") != 1
        or recorded_status.get("armed") is not True
        or recorded_status.get("paused") is not False
        or recorded_status.get("config_sha256") != sha256_file(queue_path)
        or recorded_status.get("arm_authority_id") != admission_id
        or recorded_counts.get("complete") != 1
        or recorded_block.get("active") is not False
    ):
        raise C10PreflightError("typed-canary result status is not one drained pass")
    return {
        "result": _file_reference(result_path, project_root),
        "coordinator": state_path.relative_to(project_root).as_posix(),
        "sqlite_files": sqlite_files,
        "status": status,
        "admission": _file_reference(retained["admission"], project_root),
        "worker_allocation": _file_reference(
            retained["worker_allocation"], project_root
        ),
        "allocation_generation": _file_reference(
            retained["allocation_generation"], project_root
        ),
        "worker_runtime_evidence": _file_reference(
            retained["worker_runtime_evidence"], project_root
        ),
        "terminal_evidence": _file_reference(terminal_path, project_root),
        "cell_seal": _file_reference(retained["cell_seal"], project_root),
        "production_admission_effect": "none",
        "counts_toward_stratum_qualification": False,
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

    plan = _load_toml(plan_path, "generated C10 plan")
    required_gates = set(REQUIRED_PREFLIGHT_GATES)
    required_bindings = set(REQUIRED_PREFLIGHT_BINDINGS)
    if plan.get("typed_canary") is None:
        required_gates.remove("typed-coordinator-canary-pass")
        required_bindings.remove("typed_canary")
    if plan.get("qualification_execution") is None:
        required_gates.remove("qualification-systemd-terminal-pass")
        required_bindings.remove("qualification_terminal")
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
    if set(gate_states) != required_gates or any(
        state != "pass" for state in gate_states.values()
    ):
        raise C10PreflightError("preflight did not pass every mandatory gate")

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
    if set(bindings) != required_bindings:
        raise C10PreflightError("preflight binding set is incomplete or broadened")
    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    dispatch_path = _resolve_pin(root, dispatch.get("path"), "workload dispatch")
    c10_binding = verify_c10_ledger(
        root, plan, manifest, c10_ledger, plan_path, manifest_path
    )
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
        "c10_ledger": c10_binding,
        "historical_c53_ledger": verify_historical_ledger(root, c53_ledger, plan),
        "fid_queue": verify_fid_queue(root, fid_ledger, plan),
    }
    if plan.get("typed_canary") is not None:
        live_bindings["typed_canary"] = verify_typed_canary(
            root, plan, manifest, plan_path, manifest_path
        )
    if plan.get("qualification_execution") is not None:
        live_bindings["qualification_terminal"] = (
            verify_qualification_terminal_evidence(
                root,
                plan,
                manifest,
                plan_path,
                manifest_path,
                c10_binding,
            )
        )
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
            _validate_manifest_population(loaded)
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
        if plan.get("typed_canary") is not None:
            bindings["typed_canary"] = gate(
                "typed-coordinator-canary-pass",
                lambda: verify_typed_canary(
                    root, plan, manifest, plan_path, manifest_path
                ),
            )
        bindings["c10_ledger"] = gate(
            "c10-ledger-post-canary-state",
            lambda: verify_c10_ledger(
                root, plan, manifest, c10_ledger, plan_path, manifest_path
            ),
        )
        if plan.get("qualification_execution") is not None:
            bindings["qualification_terminal"] = gate(
                "qualification-systemd-terminal-pass",
                lambda: verify_qualification_terminal_evidence(
                    root,
                    plan,
                    manifest,
                    plan_path,
                    manifest_path,
                    _mapping(bindings["c10_ledger"], "C10 ledger binding"),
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
