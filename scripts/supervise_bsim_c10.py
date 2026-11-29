#!/usr/bin/env python3
"""Run fixed C10 scratch qualification under a digest-bound legacy ledger."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any, Callable, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc import bsim_c10_preflight as preflight_checks  # noqa: E402
from fidb_poc import bsim_c10_resources as resource_checks  # noqa: E402
from fidb_poc import bsim_c10_work as work  # noqa: E402
from fidb_poc.bsim_c10_resources import (  # noqa: E402
    canonical_sha256,
    source_cell_list_sha256,
    validate_resolution_receipt,
)
from scripts import bsim_c10_work as runner_processes  # noqa: E402

PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
PREFLIGHT_SCHEMA = "fidb-bsim-c10-preflight/v1"
RESOLUTION_SCHEMA = "fidb-bsim-c10-worker-resolution/v2"
PROGRESS_SCHEMA = "fidb-bsim-c10-supervisor-progress/v1"
SUPERVISOR_ABORT_SCHEMA = "fidb-bsim-c10-supervisor-abort/v1"
LEDGER_STATUS_SCHEMA = "fidb-bsim-c10-work-ledger-status/v2"
CHUNK_STATUS_SCHEMA = "fidb-bsim-c10-work-ledger-chunk-status/v1"
QUALIFICATION_ONLY_SCOPE = "scratch-canary-qualification-only"
LEGACY_CAMPAIGN_SCOPE = "legacy-canary-and-production"
MAX_FRESH_SECONDS = 300
MAX_RESOLVER_TIMEOUT_SECONDS = 300
MAX_SUPERVISOR_OVERHEAD_SECONDS = 300
MAX_TERMINATION_GRACE_SECONDS = 60
EXPECTED_CELLS = 2_220
EXPECTED_CELLS_PER_LIBRARY = 222
MAX_CHUNK_WAVES = EXPECTED_CELLS_PER_LIBRARY
EXPECTED_LIBRARY_ORDER = (
    "openssl",
    "sqlite",
    "xz",
    "zstd",
    "pcre2",
    "lz4",
    "gettext",
    "nghttp2",
    "readline",
    "gmp",
)
REQUIRED_PREFLIGHT_GATES = {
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
REQUIRED_PREFLIGHT_BINDINGS = {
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
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_PROGRESS_NAME = re.compile(r"([0-9]{6})-[A-Za-z0-9_.-]+\.json\Z")


class SupervisorError(ValueError):
    """The bounded supervisor refused to change campaign state."""


class ChildProcessError(SupervisorError):
    def __init__(self, stage: str, returncode: int, log_path: Path):
        super().__init__(
            f"{stage} subprocess exited {returncode}; preserved log: {log_path}"
        )
        self.stage = stage
        self.returncode = returncode
        self.log_path = log_path


class ChildProcessTimeoutError(ChildProcessError):
    def __init__(self, stage: str, timeout_seconds: int, log_path: Path):
        SupervisorError.__init__(
            self,
            f"{stage} subprocess exceeded {timeout_seconds}s; preserved log: {log_path}",
        )
        self.stage = stage
        self.returncode = -signal.SIGKILL
        self.log_path = log_path
        self.timeout_seconds = timeout_seconds


@dataclass(frozen=True)
class Authority:
    project_root: Path
    plan_path: Path
    plan_sha256: str
    manifest_path: Path
    manifest_sha256: str
    dispatch_path: Path
    dispatch_sha256: str
    plan: dict[str, Any]
    manifest: dict[str, Any]
    campaign_id: str
    supervisor_scope: str
    selected_population_sha256: str
    runtime_root: Path
    ledger: Path
    schema: Path
    report_root: Path
    resolution_root: Path
    qualification_root: Path
    receipt_root: Path
    production_root: Path
    historical_c53_ledger: Path
    main_fid_ledger: Path
    historical_c53_expected: dict[str, str]
    runner: Path
    resolver: Path
    resolver_timeout_seconds: int
    outer_cell_timeout_seconds: int
    supervisor_chunk_timeout_seconds: int
    termination_grace_seconds: int
    chunks: dict[str, dict[str, Any]]
    order: tuple[str, ...]
    canary_order: tuple[str, ...]
    production_order: tuple[str, ...]
    code_references: dict[str, tuple[Path, str]]


@dataclass(frozen=True)
class RunnerRegistryBinding:
    path: Path
    chunk_id: str
    runner_pid: int
    runner_start_ticks: int


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_document_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SupervisorError(f"{label} must be an object/table")
    return value


def _list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise SupervisorError(f"{label} must be a list")
    return value


def _string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise SupervisorError(f"{label} must be a non-empty string")
    return value


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise SupervisorError(f"{label} must be a lowercase SHA-256")
    return value


def _positive_int(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise SupervisorError(f"{label} must be a positive integer")
    return value


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SupervisorError(f"could not read {label}: {path}") from error
    return dict(_mapping(value, label))


def _load_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise SupervisorError(f"could not read {label}: {path}") from error
    return dict(_mapping(value, label))


def _inside(
    project_root: Path,
    value: object,
    label: str,
    *,
    regular_file: bool = False,
) -> Path:
    spelling = _string(value, label)
    candidate = Path(spelling)
    unresolved = (
        candidate.expanduser() if candidate.is_absolute() else project_root / candidate
    )
    if unresolved.is_symlink():
        raise SupervisorError(f"{label} must not be a symlink: {unresolved}")
    resolved = unresolved.resolve()
    try:
        resolved.relative_to(project_root)
    except ValueError as error:
        raise SupervisorError(f"{label} escapes the project root") from error
    if regular_file and (not resolved.is_file() or resolved.is_symlink()):
        raise SupervisorError(f"{label} is unavailable or unsafe: {resolved}")
    return resolved


def _relative(path: Path, project_root: Path) -> str:
    return path.resolve().relative_to(project_root.resolve()).as_posix()


def _reference(
    project_root: Path,
    value: object,
    label: str,
    *,
    expected_path: Path | None = None,
    expected_sha256: str | None = None,
) -> tuple[Path, str]:
    row = _mapping(value, label)
    path = _inside(project_root, row.get("path"), f"{label} path", regular_file=True)
    digest = _digest(row.get("sha256"), f"{label} digest")
    if sha256_file(path) != digest:
        raise SupervisorError(f"{label} digest mismatch")
    if expected_path is not None and path != expected_path.resolve():
        raise SupervisorError(f"{label} path differs from the current authority")
    if expected_sha256 is not None and digest != expected_sha256:
        raise SupervisorError(f"{label} digest differs from the current authority")
    return path, digest


def _parse_time(value: object, label: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(_string(value, label))
    except ValueError as error:
        raise SupervisorError(f"{label} is not ISO-8601") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise SupervisorError(f"{label} must include a UTC offset")
    return parsed.astimezone(UTC)


def _validate_freshness(
    document: Mapping[str, Any], now: datetime, label: str
) -> tuple[datetime, datetime]:
    created = _parse_time(document.get("created_at"), f"{label} created_at")
    valid_until = _parse_time(document.get("valid_until"), f"{label} valid_until")
    lifetime = (valid_until - created).total_seconds()
    current = now.astimezone(UTC)
    if not 0 < lifetime <= MAX_FRESH_SECONDS:
        raise SupervisorError(f"{label} validity must be 1..300 seconds")
    if not created <= current <= valid_until:
        raise SupervisorError(f"{label} is stale or not yet valid")
    return created, valid_until


def _validate_plan_file(
    root: Path, section: Mapping[str, Any], path_key: str, digest_key: str, label: str
) -> tuple[Path, str]:
    return _reference(
        root,
        {"path": section.get(path_key), "sha256": section.get(digest_key)},
        label,
    )


def load_authority(
    project_root: Path, plan_path: Path, manifest_path: Path
) -> Authority:
    """Rehash and validate the exact frozen authority and fixed chunk order."""

    root = project_root.expanduser().resolve()
    if not root.is_dir() or root.is_symlink():
        raise SupervisorError(f"project root is unavailable or unsafe: {root}")
    plan_path = _inside(root, str(plan_path), "generated plan", regular_file=True)
    manifest_path = _inside(
        root, str(manifest_path), "materialized manifest", regular_file=True
    )
    plan = _load_toml(plan_path, "generated C10 plan")
    manifest = _load_json(manifest_path, "materialized C10 manifest")
    if (
        plan.get("schema_version") != PLAN_SCHEMA
        or plan.get("state") != "approved-disarmed"
    ):
        raise SupervisorError("supervisor requires the approved-disarmed C10 v2 plan")
    if (
        plan.get("portable_signatures_only") is not True
        or plan.get("postgresql_materialization") is not False
    ):
        raise SupervisorError("C10 authority must remain portable-signatures-only")
    catalogue = _mapping(plan.get("catalogue"), "plan catalogue")
    if (
        catalogue.get("live_backend") != "disabled-portable-signatures-only"
        or catalogue.get("live_materialization_state") != "not-authorized"
    ):
        raise SupervisorError("live PostgreSQL BSim materialization is not disabled")
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise SupervisorError("unsupported C10 manifest schema")
    if manifest.get("state") != "materialized-disarmed":
        raise SupervisorError("C10 manifest is not materialized-disarmed")

    campaign_id = _string(plan.get("id"), "plan campaign ID")
    if manifest.get("campaign_id") != campaign_id:
        raise SupervisorError("plan and manifest campaign IDs differ")
    plan_sha = sha256_file(plan_path)
    manifest_sha = sha256_file(manifest_path)
    _reference(
        root,
        manifest.get("plan"),
        "manifest plan",
        expected_path=plan_path,
        expected_sha256=plan_sha,
    )

    selection = _mapping(plan.get("selection"), "plan selection")
    if (
        tuple(_list(selection.get("ordered_libraries"), "ordered libraries"))
        != EXPECTED_LIBRARY_ORDER
    ):
        raise SupervisorError("plan library order differs from the frozen C10 scope")
    if (
        selection.get("expected_libraries") != len(EXPECTED_LIBRARY_ORDER)
        or selection.get("expected_exact_cells") != EXPECTED_CELLS
        or selection.get("expected_cells_per_library") != EXPECTED_CELLS_PER_LIBRARY
    ):
        raise SupervisorError("plan does not bind the exact 2,220-cell C10 population")
    _validate_plan_file(
        root,
        selection,
        "source_authority",
        "source_authority_sha256",
        "C10 source authority",
    )
    source_population = _mapping(plan.get("source_population"), "source population")
    for path_key, digest_key, label in (
        ("authority", "authority_sha256", "C53 source-population authority"),
        ("safeguard_receipt", "safeguard_receipt_sha256", "C53 safeguard receipt"),
        ("ledger_snapshot", "ledger_snapshot_sha256", "C53 ledger snapshot"),
    ):
        _validate_plan_file(root, source_population, path_key, digest_key, label)

    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    dispatch_path, dispatch_sha = _validate_plan_file(
        root, dispatch, "path", "sha256", "workload dispatch"
    )
    _reference(
        root,
        manifest.get("dispatch"),
        "manifest dispatch",
        expected_path=dispatch_path,
        expected_sha256=dispatch_sha,
    )

    selected_sha = _digest(
        manifest.get("selected_population_sha256"), "selected-population digest"
    )
    manifest_selection = _mapping(manifest.get("selection"), "manifest selection")
    if manifest_selection.get("selected_population_sha256") != selected_sha:
        raise SupervisorError("manifest selected-population digests disagree")

    execution = _mapping(plan.get("execution"), "plan execution")
    raw_qualification_execution = plan.get("qualification_execution")
    supervisor_scope = (
        QUALIFICATION_ONLY_SCOPE
        if raw_qualification_execution is not None
        else LEGACY_CAMPAIGN_SCOPE
    )
    qualification_execution = (
        _mapping(raw_qualification_execution, "plan qualification execution")
        if raw_qualification_execution is not None
        else execution
    )
    if (
        qualification_execution.get("hard_max_workers") != 10
        or qualification_execution.get("production_workers") != 10
        or qualification_execution.get("max_active_chunks") != 1
        or qualification_execution.get("stop_on_first_failure") is not True
    ):
        raise SupervisorError("plan weakens the fixed C10 execution policy")
    outer_timeout = _positive_int(
        qualification_execution.get("outer_cell_timeout_seconds"),
        "outer-cell timeout",
    )
    resolver_timeout = _positive_int(
        qualification_execution.get("resolver_timeout_seconds"), "resolver timeout"
    )
    supervisor_timeout = _positive_int(
        qualification_execution.get("supervisor_chunk_timeout_seconds"),
        "supervisor chunk timeout",
    )
    termination_grace = _positive_int(
        qualification_execution.get("termination_grace_seconds"),
        "termination grace",
    )
    if resolver_timeout > MAX_RESOLVER_TIMEOUT_SECONDS:
        raise SupervisorError("resolver timeout exceeds the reviewed bound")
    if not (
        outer_timeout
        < supervisor_timeout
        <= outer_timeout + MAX_SUPERVISOR_OVERHEAD_SECONDS
    ):
        raise SupervisorError(
            "supervisor chunk timeout must exceed the outer-cell timeout "
            "by at most 300 seconds"
        )
    if termination_grace > MAX_TERMINATION_GRACE_SECONDS:
        raise SupervisorError("termination grace exceeds the reviewed bound")
    code_references: dict[str, tuple[Path, str]] = {}
    for key, value in qualification_execution.items():
        digest_key = f"{key}_sha256"
        if digest_key not in qualification_execution:
            continue
        path, digest = _reference(
            root,
            {"path": value, "sha256": qualification_execution[digest_key]},
            f"qualification execution {key}",
        )
        code_references[key] = (path, digest)
    for required in (
        "campaign_supervisor",
        "work_runner",
        "work_module",
        "work_ledger_schema",
        "hardware_worker_resolver",
        "hardware_worker_module",
        "preflight_runner",
        "preflight_module",
        "capture_driver",
    ):
        if required not in code_references:
            raise SupervisorError(f"plan does not bind required C10 code: {required}")
    expected_self = (root / "scripts/supervise_bsim_c10.py").resolve()
    if code_references["campaign_supervisor"][0] != expected_self:
        raise SupervisorError(
            "plan campaign_supervisor is not the exact scheduled script"
        )
    if (
        sha256_file(Path(__file__).resolve())
        != code_references["campaign_supervisor"][1]
    ):
        raise SupervisorError(
            "running supervisor differs from the generated-plan digest"
        )
    loaded_implementations = {
        "work_runner": Path(runner_processes.__file__).resolve(),
        "work_module": Path(work.__file__).resolve(),
        "hardware_worker_module": Path(resource_checks.__file__).resolve(),
        "preflight_module": Path(preflight_checks.__file__).resolve(),
    }
    for key, loaded_path in loaded_implementations.items():
        if sha256_file(loaded_path) != code_references[key][1]:
            raise SupervisorError(
                f"loaded {key} differs from the generated-plan digest"
            )
    expected_runner = (root / "scripts/bsim_c10_work.py").resolve()
    if code_references["work_runner"][0] != expected_runner:
        raise SupervisorError("plan work_runner is not the exact scheduled script")
    if (
        root == PROJECT_ROOT.resolve()
        and expected_runner != Path(runner_processes.__file__).resolve()
    ):
        raise SupervisorError("supervisor imported a different C10 runner module")
    runner = code_references["work_runner"][0]
    resolver = code_references["hardware_worker_resolver"][0]
    schema = code_references["work_ledger_schema"][0]
    historical_c53_ledger, _ = _reference(
        root,
        {
            "path": qualification_execution.get("historical_c53_work_ledger"),
            "sha256": qualification_execution.get("historical_c53_work_ledger_sha256"),
        },
        "historical C53 work ledger",
    )
    main_fid_ledger = _inside(
        root,
        qualification_execution.get("main_fid_work_ledger"),
        "main FID work ledger",
        regular_file=True,
    )
    historical_c53_expected = {
        "campaign_id": _string(
            qualification_execution.get("historical_c53_campaign_id"),
            "historical C53 campaign ID",
        ),
        "plan_sha256": _digest(
            qualification_execution.get("historical_c53_expected_plan_digest"),
            "historical C53 plan digest",
        ),
        "manifest_sha256": _digest(
            qualification_execution.get("historical_c53_expected_manifest_digest"),
            "historical C53 manifest digest",
        ),
        "source_population_sha256": _digest(
            qualification_execution.get(
                "historical_c53_expected_source_population_digest"
            ),
            "historical C53 source-population digest",
        ),
    }

    outputs = _mapping(plan.get("outputs"), "plan outputs")
    runtime_root = _inside(root, outputs.get("runtime_root"), "runtime root")
    ledger = _inside(root, outputs.get("work_ledger"), "work ledger")
    planned_manifest = _inside(
        root, outputs.get("materialized_manifest"), "materialized manifest output"
    )
    if planned_manifest != manifest_path:
        raise SupervisorError("requested manifest differs from plan outputs")
    report_root = _inside(root, outputs.get("report_root"), "report root")
    resolution_root = _inside(
        root, outputs.get("worker_resolution_root"), "worker-resolution root"
    )
    qualification_root = _inside(
        root, outputs.get("qualification_root"), "qualification root"
    )
    receipt_root = _inside(root, outputs.get("receipt_root"), "receipt root")
    production_root = _inside(root, outputs.get("production_root"), "production root")
    for candidate, label in (
        (ledger, "work ledger"),
        (resolution_root, "worker-resolution root"),
        (qualification_root, "qualification root"),
        (receipt_root, "receipt root"),
        (production_root, "production root"),
    ):
        try:
            candidate.relative_to(runtime_root)
        except ValueError as error:
            raise SupervisorError(f"{label} is outside the runtime root") from error
    runtime_base = (root / "var/fidb-bsim").resolve()
    for candidate, label in (
        (runtime_root, "runtime root"),
        (report_root, "report root"),
    ):
        try:
            candidate.relative_to(runtime_base)
        except ValueError as error:
            raise SupervisorError(f"{label} is outside var/fidb-bsim") from error
    frozen_snapshot = _inside(
        root, source_population.get("ledger_snapshot"), "historical C53 ledger"
    )
    if len({ledger, historical_c53_ledger, main_fid_ledger, frozen_snapshot}) != 4:
        raise SupervisorError("C10, C53, FID, and frozen ledgers are not separate")

    manifest_execution = _mapping(manifest.get("execution"), "manifest execution")
    for key, expected in (
        ("campaign_root", runtime_root),
        ("output_root", runtime_root),
        ("work_ledger", ledger),
    ):
        if (
            _inside(root, manifest_execution.get(key), f"manifest execution {key}")
            != expected
        ):
            raise SupervisorError(f"manifest execution {key} differs from the plan")

    libraries = _list(manifest.get("libraries"), "manifest libraries")
    library_ids = [
        _mapping(row, "manifest library").get("library_id") for row in libraries
    ]
    if tuple(library_ids) != EXPECTED_LIBRARY_ORDER or any(
        _mapping(row, "manifest library").get("cell_count")
        != EXPECTED_CELLS_PER_LIBRARY
        for row in libraries
    ):
        raise SupervisorError("manifest libraries differ from the frozen C10 scope")

    chunks_document = _mapping(manifest.get("chunks"), "manifest chunks")
    chunks: dict[str, dict[str, Any]] = {}
    canary_ids: list[str] = []
    production_ids: list[str] = []
    for kind, key, target in (
        ("canary", "canary_chunks", canary_ids),
        ("production", "production_chunks", production_ids),
    ):
        for raw in _list(chunks_document.get(key), f"manifest {key}"):
            row = dict(_mapping(raw, f"manifest {kind} chunk"))
            chunk_id = _string(row.get("chunk_id"), "chunk ID")
            if chunk_id in chunks or row.get("kind") != kind:
                raise SupervisorError(f"invalid or repeated manifest chunk: {chunk_id}")
            source_ids = _list(row.get("source_cell_ids"), "chunk source cells")
            if (
                not source_ids
                or len(source_ids) != len(set(source_ids))
                or row.get("cell_count") != len(source_ids)
                or row.get("library_id") not in EXPECTED_LIBRARY_ORDER
                or row.get("workload_stratum_id") != f"c10-{row.get('library_id')}"
            ):
                raise SupervisorError(f"invalid bounded chunk: {chunk_id}")
            if kind == "canary" and (
                len(source_ids) != 1 or row.get("requires_h2_round_trip") is not True
            ):
                raise SupervisorError(f"canary is not exactly one H2 cell: {chunk_id}")
            chunks[chunk_id] = row
            target.append(chunk_id)
    try:
        qualification_library_order = work.production_scope_library_order(
            manifest, EXPECTED_LIBRARY_ORDER, EXPECTED_CELLS_PER_LIBRARY
        )
    except ValueError as error:
        raise SupervisorError(str(error)) from error
    if (
        len(canary_ids) != len(qualification_library_order)
        or tuple(chunks[item]["library_id"] for item in canary_ids)
        != qualification_library_order
        or not production_ids
        or (
            manifest.get("production_scope") is not None
            and tuple(chunks[item]["library_id"] for item in production_ids)
            != qualification_library_order
        )
    ):
        raise SupervisorError(
            "manifest chunks differ from the ordered production library scope"
        )

    explicit_order = tuple(
        _list(manifest.get("explicit_chunk_order"), "explicit chunk order")
    )
    supervisor_order = tuple(
        _list(manifest.get("supervisor_order"), "supervisor order")
    )
    expected_order = tuple([*canary_ids, *production_ids])
    if (
        explicit_order != expected_order
        or supervisor_order != explicit_order
        or len(set(supervisor_order)) != len(supervisor_order)
        or set(supervisor_order) != set(chunks)
    ):
        raise SupervisorError("supervisor_order is not the exact explicit chunk list")

    work_items = _list(manifest.get("work_items"), "manifest work items")
    if len(work_items) != EXPECTED_CELLS:
        raise SupervisorError("manifest does not contain exactly 2,220 work items")
    work_by_id: dict[str, dict[str, Any]] = {}
    library_counts: Counter[str] = Counter()
    for raw in work_items:
        item = dict(_mapping(raw, "manifest work item"))
        source_id = _string(item.get("source_cell_id"), "source-cell ID")
        library_id = _string(item.get("library_id"), "work-item library")
        if source_id in work_by_id or library_id not in EXPECTED_LIBRARY_ORDER:
            raise SupervisorError("manifest repeats or broadens a work item")
        if item.get("workload_stratum_id") != f"c10-{library_id}":
            raise SupervisorError("work item has a stale workload stratum")
        work_by_id[source_id] = item
        library_counts[library_id] += 1
    if any(
        library_counts[library_id] != EXPECTED_CELLS_PER_LIBRARY
        for library_id in EXPECTED_LIBRARY_ORDER
    ):
        raise SupervisorError("manifest does not contain 222 cells per C10 library")
    try:
        continuation = manifest.get("continuation")
        if continuation is None:
            qualification_work_by_id = {
                source_id: item
                for source_id, item in work_by_id.items()
                if item["library_id"] in qualification_library_order
            }
            qualification_chunks = work.project_qualification_chunks(
                chunks, list(explicit_order), qualification_work_by_id
            )
            qualification_order = list(explicit_order)
        else:
            if manifest.get("production_scope") is not None:
                raise SupervisorError(
                    "continuation and production_scope cannot be combined"
                )
            qualification_chunks, qualification_order = (
                work.project_successor_qualification_chunks(
                    chunks,
                    list(explicit_order),
                    work_by_id,
                    _mapping(continuation, "manifest continuation"),
                )
            )
    except ValueError as error:
        raise SupervisorError(str(error)) from error
    partition = [
        source_id
        for chunk_id in qualification_order
        for chunk in [qualification_chunks[chunk_id]]
        for source_id in chunk["source_cell_ids"]
    ]
    qualification_pairs = {
        (chunk["library_id"], chunk["workload_stratum_id"])
        for chunk in qualification_chunks.values()
    }
    expected_qualification_population = {
        source_id
        for source_id, item in work_by_id.items()
        if (item["library_id"], item["workload_stratum_id"]) in qualification_pairs
    }
    if (
        len(partition) != len(set(partition))
        or set(partition) != expected_qualification_population
    ):
        raise SupervisorError("fixed chunks do not partition the exact C10 population")

    counts = _mapping(manifest.get("counts"), "manifest counts")
    if (
        counts.get("libraries") != len(EXPECTED_LIBRARY_ORDER)
        or counts.get("work_items") != EXPECTED_CELLS
        or counts.get("canary_chunks") != len(canary_ids)
        or counts.get("production_chunks") != len(production_ids)
        or counts.get("chunks") != len(canary_ids) + len(production_ids)
    ):
        raise SupervisorError("manifest count aliases differ from its fixed contents")

    return Authority(
        project_root=root,
        plan_path=plan_path,
        plan_sha256=plan_sha,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        dispatch_path=dispatch_path,
        dispatch_sha256=dispatch_sha,
        plan=plan,
        manifest=manifest,
        campaign_id=campaign_id,
        supervisor_scope=supervisor_scope,
        selected_population_sha256=selected_sha,
        runtime_root=runtime_root,
        ledger=ledger,
        schema=schema,
        report_root=report_root,
        resolution_root=resolution_root,
        qualification_root=qualification_root,
        receipt_root=receipt_root,
        production_root=production_root,
        historical_c53_ledger=historical_c53_ledger,
        main_fid_ledger=main_fid_ledger,
        historical_c53_expected=historical_c53_expected,
        runner=runner,
        resolver=resolver,
        resolver_timeout_seconds=resolver_timeout,
        outer_cell_timeout_seconds=outer_timeout,
        supervisor_chunk_timeout_seconds=supervisor_timeout,
        termination_grace_seconds=termination_grace,
        chunks=qualification_chunks,
        order=tuple(qualification_order),
        canary_order=tuple(
            chunk_id
            for chunk_id in qualification_order
            if qualification_chunks[chunk_id]["kind"] == "canary"
        ),
        production_order=tuple(
            chunk_id
            for chunk_id in qualification_order
            if qualification_chunks[chunk_id]["kind"] == "production"
        ),
        code_references=code_references,
    )


def write_bytes_create_only_atomic(path: Path, body: bytes) -> None:
    """Publish durable bytes atomically and never replace an existing path."""

    path.parent.mkdir(parents=True, exist_ok=True)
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
            raise SupervisorError(
                f"refusing to replace existing file: {path}"
            ) from error
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def write_json_create_only_atomic(path: Path, value: Mapping[str, Any]) -> None:
    body = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_bytes_create_only_atomic(path, body)


def _file_reference(path: Path, project_root: Path) -> dict[str, Any]:
    return {
        "path": _relative(path, project_root),
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


class CampaignRuntimeLock(AbstractContextManager["CampaignRuntimeLock"]):
    """Hold one nonblocking advisory lock for an entire mutating CLI command."""

    def __init__(self, authority: Authority):
        self.authority = authority
        self.path = authority.runtime_root / ".c10-supervisor.lock"
        self.descriptor: int | None = None

    def __enter__(self) -> "CampaignRuntimeLock":
        self.authority.runtime_root.mkdir(parents=True, exist_ok=True)
        if self.authority.runtime_root.is_symlink():
            raise SupervisorError("runtime root must not be a symlink")
        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError as error:
            raise SupervisorError(
                f"could not open the campaign runtime lock: {self.path}"
            ) from error
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise SupervisorError("campaign runtime lock is not a regular file")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SupervisorError(
                    "another C10 supervisor already holds the runtime lock"
                ) from error
        except BaseException:
            os.close(descriptor)
            raise
        self.descriptor = descriptor
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self.descriptor is not None:
            try:
                fcntl.flock(self.descriptor, fcntl.LOCK_UN)
            finally:
                os.close(self.descriptor)
                self.descriptor = None


class ProgressJournal:
    def __init__(self, authority: Authority, now: Callable[[], datetime]):
        self.authority = authority
        self.now = now
        self.root = authority.report_root / "supervisor-progress"

    def _next_sequence(self) -> int:
        if not self.root.exists():
            return 1
        sequences = []
        for path in self.root.iterdir():
            match = _PROGRESS_NAME.fullmatch(path.name)
            if match is not None:
                sequences.append(int(match.group(1)))
        return max(sequences, default=0) + 1

    def record(
        self,
        event: str,
        status: Mapping[str, Any] | None,
        detail: Mapping[str, Any],
    ) -> Path:
        if _SAFE_NAME.fullmatch(event) is None:
            raise SupervisorError("progress event has an unsafe name")
        sequence = self._next_sequence()
        path = self.root / f"{sequence:06d}-{event}.json"
        ledger_reference = None
        if self.authority.ledger.is_file():
            ledger_reference = {
                "path": _relative(self.authority.ledger, self.authority.project_root),
                "sha256": sha256_file(self.authority.ledger),
            }
        document = {
            "schema_version": PROGRESS_SCHEMA,
            "sequence": sequence,
            "created_at": self.now().astimezone(UTC).isoformat(),
            "event": event,
            "campaign_id": self.authority.campaign_id,
            "plan": {
                "path": _relative(
                    self.authority.plan_path, self.authority.project_root
                ),
                "sha256": self.authority.plan_sha256,
            },
            "manifest": {
                "path": _relative(
                    self.authority.manifest_path, self.authority.project_root
                ),
                "sha256": self.authority.manifest_sha256,
            },
            "dispatch": {
                "path": _relative(
                    self.authority.dispatch_path, self.authority.project_root
                ),
                "sha256": self.authority.dispatch_sha256,
            },
            "ledger": ledger_reference,
            "ledger_status": (
                {
                    "schema_version": status.get("schema_version"),
                    "canonical_sha256": canonical_document_sha256(status),
                    "snapshot": dict(status),
                }
                if status is not None
                else None
            ),
            "campaign_state": (
                _mapping(status.get("campaign"), "ledger campaign").get("state")
                if status is not None
                else None
            ),
            "next_chunk": status.get("next_chunk") if status is not None else None,
            "detail": dict(detail),
        }
        write_json_create_only_atomic(path, document)
        return path


class CampaignSupervisor:
    def __init__(
        self,
        authority: Authority,
        *,
        work_api: Any = work,
        process_runner: Callable[..., Any] | None = None,
        preflight_binding_reader: Callable[[Path], Mapping[str, Any]] | None = None,
        resolution_validator: Callable[..., dict[str, Any]] | None = None,
        now: Callable[[], datetime] | None = None,
        token: Callable[[], str] | None = None,
    ):
        self.authority = authority
        self.work = work_api
        self.process_runner = process_runner
        self.preflight_binding_reader = preflight_binding_reader
        self.resolution_validator = resolution_validator or validate_resolution_receipt
        self.now = now or (lambda: datetime.now(UTC))
        self.token = token or (lambda: secrets.token_hex(6))
        self.journal = ProgressJournal(authority, self.now)
        self._artifact_ordinal = 0

    def _require_execute(self, execute: bool) -> None:
        if not execute:
            raise SupervisorError("refusing mutation without explicit --execute")

    def _require_legacy_production_scope(self, operation: str) -> None:
        """Keep successor qualification state out of the production data path."""

        if self.authority.supervisor_scope == QUALIFICATION_ONLY_SCOPE:
            raise SupervisorError(
                "the bespoke C10 supervisor is scratch-canary qualification-only; "
                f"{operation} must use the supported fidb-poc bsim-queue "
                "coordinator lifecycle"
            )

    def _require_chunk_scope(self, chunk: Mapping[str, Any], operation: str) -> None:
        if chunk.get("kind") == "production":
            self._require_legacy_production_scope(operation)

    def _require_phase_scope(self, phase: str, operation: str) -> None:
        if phase == "production":
            self._require_legacy_production_scope(operation)

    def _status(self) -> dict[str, Any]:
        status = self.work.ledger_status(self.authority.ledger)
        if status.get("schema_version") != LEDGER_STATUS_SCHEMA:
            raise SupervisorError("unsupported C10 ledger status schema")
        campaign = _mapping(status.get("campaign"), "ledger campaign")
        qualification_pairs = {
            (chunk["library_id"], chunk["workload_stratum_id"])
            for chunk in self.authority.chunks.values()
        }
        expected = {
            "campaign_id": self.authority.campaign_id,
            "plan_path": str(self.authority.plan_path),
            "plan_sha256": self.authority.plan_sha256,
            "manifest_path": str(self.authority.manifest_path),
            "manifest_sha256": self.authority.manifest_sha256,
            "selected_population_sha256": self.authority.selected_population_sha256,
            "dispatch_path": str(self.authority.dispatch_path),
            "dispatch_sha256": self.authority.dispatch_sha256,
            "work_ledger_path": str(self.authority.ledger),
            "expected_libraries": len(qualification_pairs),
            "expected_jobs": sum(
                int(chunk["cell_count"]) for chunk in self.authority.chunks.values()
            ),
            "expected_canary_chunks": len(self.authority.canary_order),
            "expected_production_chunks": len(self.authority.production_order),
            "expected_chunks": len(self.authority.order),
        }
        mismatched = [
            key for key, value in expected.items() if campaign.get(key) != value
        ]
        if mismatched:
            raise SupervisorError(
                "ledger differs from the fixed authority: " + ", ".join(mismatched)
            )
        running = status.get("running_chunks")
        if not isinstance(running, list) or len(running) > 1:
            raise SupervisorError("ledger violates the one-active-chunk contract")
        return status

    def status(self) -> dict[str, Any]:
        if not self.authority.ledger.exists():
            return {
                "schema_version": "fidb-bsim-c10-supervisor-status/v1",
                "campaign_id": self.authority.campaign_id,
                "initialized": False,
                "ledger": _relative(self.authority.ledger, self.authority.project_root),
                "plan_sha256": self.authority.plan_sha256,
                "manifest_sha256": self.authority.manifest_sha256,
                "supervisor_order": list(self.authority.order),
            }
        return {
            "schema_version": "fidb-bsim-c10-supervisor-status/v1",
            "campaign_id": self.authority.campaign_id,
            "initialized": True,
            "supervisor_order": list(self.authority.order),
            "ledger_status": self._status(),
        }

    def init(self, *, execute: bool) -> dict[str, Any]:
        self._require_execute(execute)
        if self.authority.ledger.exists() or self.authority.ledger.is_symlink():
            raise SupervisorError(
                f"create-only C10 ledger already exists: {self.authority.ledger}"
            )
        self.work.initialize_ledger(
            self.authority.ledger,
            self.authority.schema,
            self.authority.manifest_path,
            self.authority.plan_path,
            self.authority.campaign_id,
        )
        status = self._status()
        progress = self.journal.record(
            "initialized",
            status,
            {
                "chunks": len(self.authority.order),
                "work_items": sum(
                    int(chunk["cell_count"]) for chunk in self.authority.chunks.values()
                ),
                "mutation_authorized": True,
            },
        )
        return {"status": status, "progress": str(progress)}

    def _next_chunk(self, status: Mapping[str, Any]) -> dict[str, Any] | None:
        value = status.get("next_chunk")
        if value is None:
            return None
        row = dict(_mapping(value, "ledger next chunk"))
        chunk_id = _string(row.get("chunk_id"), "next chunk ID")
        if chunk_id not in self.authority.chunks:
            raise SupervisorError("ledger next chunk is outside supervisor_order")
        if row.get("state") != "planned":
            raise SupervisorError("ledger next chunk is not planned")
        chunk_counts = _mapping(status.get("chunks"), "ledger chunk counts")
        completed = chunk_counts.get("complete", 0)
        if (
            not isinstance(completed, int)
            or isinstance(completed, bool)
            or completed < 0
            or completed >= len(self.authority.order)
            or self.authority.order[completed] != chunk_id
        ):
            raise SupervisorError("ledger attempted to skip the fixed chunk order")
        expected = self.authority.chunks[chunk_id]
        for key in ("kind", "library_id", "workload_stratum_id"):
            if row.get(key) != expected.get(key):
                raise SupervisorError(f"ledger next chunk differs from manifest: {key}")
        return row

    def _refresh_authority(self) -> None:
        refreshed = load_authority(
            self.authority.project_root,
            self.authority.plan_path,
            self.authority.manifest_path,
        )
        if (
            refreshed.plan_sha256 != self.authority.plan_sha256
            or refreshed.manifest_sha256 != self.authority.manifest_sha256
            or refreshed.dispatch_sha256 != self.authority.dispatch_sha256
            or refreshed.order != self.authority.order
        ):
            raise SupervisorError("C10 authority drifted during supervision")

    def _artifact_path(self, root: Path, prefix: str, suffix: str) -> Path:
        self._artifact_ordinal += 1
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", prefix).strip("-")
        if not safe:
            raise SupervisorError("artifact prefix is unsafe")
        timestamp = self.now().astimezone(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        return root / (
            f"{timestamp}-{self._artifact_ordinal:04d}-{safe}-{self.token()}{suffix}"
        )

    @staticmethod
    def _command_argument(command: list[str], option: str) -> str | None:
        indexes = [index for index, value in enumerate(command) if value == option]
        if not indexes:
            return None
        if len(indexes) != 1 or indexes[0] + 1 >= len(command):
            raise SupervisorError(f"subprocess command has an invalid {option}")
        return command[indexes[0] + 1]

    def _runner_registry_request(self, command: list[str]) -> tuple[Path, str] | None:
        spelling = self._command_argument(command, "--active-capture-registry")
        if spelling is None:
            return None
        if len(command) < 2 or Path(command[1]).resolve() != self.authority.runner:
            raise SupervisorError(
                "only the reviewed C10 runner may use a capture registry"
            )
        if self._command_argument(command, "--plan") != str(self.authority.plan_path):
            raise SupervisorError("runner command binds a different generated plan")
        if self._command_argument(command, "--manifest") != str(
            self.authority.manifest_path
        ):
            raise SupervisorError("runner command binds a different manifest")
        chunk_id = _string(
            self._command_argument(command, "--chunk-id"), "runner chunk ID"
        )
        if chunk_id not in self.authority.chunks:
            raise SupervisorError("runner capture registry names an unknown chunk")
        path = _inside(self.authority.project_root, spelling, "active-capture registry")
        expected_parent = self.authority.report_root / "active-capture-registries"
        if path.parent.resolve() != expected_parent.resolve():
            raise SupervisorError(
                "active-capture registry is outside its reviewed root"
            )
        if path.exists() or path.is_symlink():
            raise SupervisorError("active-capture registry path is not create-only")
        return path, chunk_id

    def _registry_binding(
        self,
        request: tuple[Path, str] | None,
        process: subprocess.Popen[str],
    ) -> RunnerRegistryBinding | None:
        if request is None:
            return None
        identity = runner_processes.process_identity(int(process.pid))
        if identity is None or not (
            identity["pid"]
            == identity["process_group_id"]
            == identity["session_id"]
            == int(process.pid)
        ):
            raise SupervisorError("runner did not enter its isolated process session")
        return RunnerRegistryBinding(
            path=request[0],
            chunk_id=request[1],
            runner_pid=int(process.pid),
            runner_start_ticks=int(identity["start_ticks"]),
        )

    def _discover_registry_binding(
        self,
        request: tuple[Path, str],
        runner_pid: int,
    ) -> RunnerRegistryBinding:
        """Bind a registry found after its runner was frozen or reaped."""

        try:
            document = runner_processes.load_capture_registry(
                request[0],
                expected_plan_sha256=self.authority.plan_sha256,
                expected_manifest_sha256=self.authority.manifest_sha256,
                expected_chunk_id=request[1],
                expected_runner_pid=runner_pid,
            )
        except Exception as error:
            raise SupervisorError(
                f"could not bind the runner's durable capture registry: {error}"
            ) from error
        runner = _mapping(document.get("runner"), "capture-registry runner")
        return RunnerRegistryBinding(
            path=request[0],
            chunk_id=request[1],
            runner_pid=runner_pid,
            runner_start_ticks=_positive_int(
                runner.get("start_ticks"), "capture-registry runner start time"
            ),
        )

    def _reconcile_registry(
        self,
        binding: RunnerRegistryBinding,
        *,
        signum: int | None,
        wait_seconds: float,
        close_if_clear: bool,
        reason: str,
    ) -> dict[str, Any]:
        try:
            return runner_processes.reconcile_registered_capture_groups(
                binding.path,
                expected_plan_sha256=self.authority.plan_sha256,
                expected_manifest_sha256=self.authority.manifest_sha256,
                expected_chunk_id=binding.chunk_id,
                expected_runner_pid=binding.runner_pid,
                expected_runner_start_ticks=binding.runner_start_ticks,
                signum=signum,
                wait_seconds=wait_seconds,
                close_if_clear=close_if_clear,
                closure_reason=reason,
            )
        except Exception as error:
            raise SupervisorError(
                f"registered capture cleanup could not be proved: {error}"
            ) from error

    def _wait_for_frozen_runner(
        self,
        process: subprocess.Popen[str],
        registry: RunnerRegistryBinding | None,
    ) -> bool:
        """Prove SIGSTOP took effect before any registry read or replacement."""

        deadline = time.monotonic() + self.authority.termination_grace_seconds
        while time.monotonic() < deadline:
            if process.poll() is not None:
                return False
            identity = runner_processes.process_identity(int(process.pid))
            if identity is None:
                return False
            if registry is not None and int(identity["start_ticks"]) != int(
                registry.runner_start_ticks
            ):
                raise SupervisorError("runner PID changed identity before freeze")
            if identity.get("state") in {"T", "t"}:
                return True
            time.sleep(0.01)
        return False

    def _signal_runner_group(
        self,
        process: subprocess.Popen[str],
        registry: RunnerRegistryBinding | None,
        signum: int,
    ) -> bool:
        """Validate the unreaped runner identity immediately before killpg."""

        if process.poll() is not None:
            return False
        identity = runner_processes.process_identity(int(process.pid))
        if identity is None:
            if process.poll() is not None:
                return False
            raise SupervisorError("live runner identity disappeared before signalling")
        if not (
            int(identity["pid"])
            == int(identity["process_group_id"])
            == int(identity["session_id"])
            == int(process.pid)
        ):
            raise SupervisorError("runner changed its isolated process-group identity")
        if registry is not None and int(identity["start_ticks"]) != int(
            registry.runner_start_ticks
        ):
            raise SupervisorError("runner PID changed identity before signalling")
        try:
            os.killpg(int(process.pid), signum)
        except ProcessLookupError:
            return False
        return True

    def _terminate_process_group(
        self,
        process: subprocess.Popen[str],
        registry: RunnerRegistryBinding | None = None,
        registry_request: tuple[Path, str] | None = None,
    ) -> dict[str, Any]:
        runner_pidfd: int | None = None
        try:
            if registry_request is not None and process.poll() is None:
                try:
                    runner_pidfd = os.pidfd_open(int(process.pid), 0)
                except (AttributeError, OSError):
                    runner_pidfd = None
            return self._terminate_process_group_with_pidfd(
                process,
                registry=registry,
                registry_request=registry_request,
                runner_pidfd=runner_pidfd,
            )
        finally:
            if runner_pidfd is not None:
                os.close(runner_pidfd)

    @staticmethod
    def _signal_runner_pidfd(runner_pidfd: int | None, signum: int) -> bool:
        if runner_pidfd is None:
            return False
        try:
            signal.pidfd_send_signal(runner_pidfd, signum)
        except (AttributeError, ProcessLookupError):
            return False
        return True

    def _terminate_process_group_with_pidfd(
        self,
        process: subprocess.Popen[str],
        *,
        registry: RunnerRegistryBinding | None,
        registry_request: tuple[Path, str] | None,
        runner_pidfd: int | None,
    ) -> dict[str, Any]:
        runner_hard_killed = False
        runner_term_sent = False
        registry_outcome: dict[str, Any] | None = None
        frozen_registry_error: BaseException | None = None
        force_hard_kill = False
        if process.poll() is None:
            try:
                runner_term_sent = self._signal_runner_group(
                    process, registry, signal.SIGTERM
                )
            except BaseException as error:
                frozen_registry_error = error
                force_hard_kill = True
            if not force_hard_kill:
                try:
                    process.wait(timeout=self.authority.termination_grace_seconds)
                except subprocess.TimeoutExpired:
                    force_hard_kill = True
            if force_hard_kill:
                # Freeze the unresponsive runner before reading or rewriting its
                # registry.  A launcher absent from this frozen durable snapshot
                # has not received its exec token and will exit on gate EOF when
                # the runner is killed.  This closes the spawn/register race.
                try:
                    try:
                        self._signal_runner_group(process, registry, signal.SIGSTOP)
                    except BaseException:
                        if not self._signal_runner_pidfd(runner_pidfd, signal.SIGSTOP):
                            raise
                    frozen = self._wait_for_frozen_runner(process, registry)
                    if process.poll() is None and not frozen:
                        raise SupervisorError(
                            "could not prove the runner frozen before registry cleanup"
                        )
                    if (
                        frozen
                        and registry is None
                        and registry_request is not None
                        and registry_request[0].is_file()
                    ):
                        registry = self._discover_registry_binding(
                            registry_request, int(process.pid)
                        )
                    if frozen and registry is not None and registry.path.is_file():
                        registry_outcome = self._reconcile_registry(
                            registry,
                            signum=signal.SIGKILL,
                            wait_seconds=self.authority.termination_grace_seconds,
                            close_if_clear=True,
                            reason="supervisor-runner-hard-timeout",
                        )
                except BaseException as error:
                    frozen_registry_error = error
                finally:
                    # Once the runner is frozen it cannot race a registry
                    # replacement.  Kill and reap it before the second read;
                    # launchers not in the frozen snapshot see gate EOF.
                    try:
                        try:
                            runner_hard_killed = self._signal_runner_group(
                                process, registry, signal.SIGKILL
                            )
                        except BaseException:
                            runner_hard_killed = self._signal_runner_pidfd(
                                runner_pidfd, signal.SIGKILL
                            )
                            if not runner_hard_killed:
                                raise
                    except BaseException as error:
                        if frozen_registry_error is None:
                            frozen_registry_error = error
                    try:
                        process.wait(timeout=self.authority.termination_grace_seconds)
                    except subprocess.TimeoutExpired as error:
                        raise SupervisorError(
                            "subprocess group did not exit after SIGKILL"
                        ) from error

        if (
            registry is None
            and registry_request is not None
            and registry_request[0].is_file()
        ):
            registry = self._discover_registry_binding(
                registry_request, int(process.pid)
            )

        if registry is not None and registry.path.is_file():
            observed = self._reconcile_registry(
                registry,
                signum=None,
                wait_seconds=0,
                close_if_clear=True,
                reason="supervisor-observed-runner-exit",
            )
            if observed["surviving_process_groups"]:
                observed = self._reconcile_registry(
                    registry,
                    signum=signal.SIGKILL,
                    wait_seconds=self.authority.termination_grace_seconds,
                    close_if_clear=True,
                    reason="supervisor-hard-killed-capture-descendants",
                )
            if observed["surviving_process_groups"]:
                raise SupervisorError(
                    "registered capture process groups survived SIGKILL"
                )
            registry_outcome = observed
        if frozen_registry_error is not None:
            raise frozen_registry_error
        return {
            "runner_term_sent": runner_term_sent,
            "runner_hard_killed": runner_hard_killed,
            "registry": registry_outcome,
        }

    def _run_process_group(
        self, command: list[str], timeout_seconds: int
    ) -> subprocess.CompletedProcess[str]:
        registry_request = self._runner_registry_request(command)
        process = subprocess.Popen(
            command,
            cwd=self.authority.project_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        registry: RunnerRegistryBinding | None = None
        try:
            registry = self._registry_binding(registry_request, process)
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as error:
            self._terminate_process_group(process, registry, registry_request)
            stdout, stderr = process.communicate()
            error.stdout = stdout
            error.stderr = stderr
            raise
        except BaseException:
            # A local interrupt or unexpected communicate failure must not
            # detach a runner that may still own capture subprocesses.  This
            # also covers failure while binding the just-spawned runner.
            self._terminate_process_group(process, registry, registry_request)
            try:
                process.communicate()
            except Exception:
                pass
            raise
        if registry is not None:
            if not registry.path.exists():
                if process.returncode == 0:
                    raise SupervisorError(
                        "passing runner did not create its capture registry"
                    )
            else:
                final = self._terminate_process_group(
                    process, registry, registry_request
                )
                registry_result = final.get("registry")
                if not isinstance(registry_result, dict):
                    raise SupervisorError("runner capture registry was not reconciled")
                document = _mapping(
                    registry_result.get("document"), "final capture registry"
                )
                if document.get("status") != "closed" or any(
                    row.get("state") != "stopped"
                    for row in _list(document.get("captures"), "registry captures")
                    if isinstance(row, dict)
                ):
                    raise SupervisorError("runner left its capture registry active")
        return subprocess.CompletedProcess(
            command, int(process.returncode), stdout, stderr
        )

    def _invoke(self, stage: str, command: list[str], timeout_seconds: int) -> Path:
        log = self._artifact_path(
            self.authority.report_root / "supervisor-logs", stage, ".log"
        )
        result: subprocess.CompletedProcess[str] | None = None
        caught: BaseException | None = None
        try:
            if self.process_runner is None:
                result = self._run_process_group(command, timeout_seconds)
            else:
                result = self.process_runner(
                    command,
                    cwd=self.authority.project_root,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    start_new_session=True,
                )
            output = (
                f"command={json.dumps(command)}\n"
                f"timeout_seconds={timeout_seconds}\n"
                f"returncode={result.returncode}\n"
                "stdout:\n"
                f"{result.stdout or ''}\n"
                "stderr:\n"
                f"{result.stderr or ''}\n"
            ).encode("utf-8", errors="replace")
        except BaseException as error:
            caught = error
            output = (
                f"command={json.dumps(command)}\n"
                f"timeout_seconds={timeout_seconds}\n"
                f"exception={type(error).__name__}: {error}\n"
                "stdout:\n"
                f"{getattr(error, 'stdout', '') or ''}\n"
                "stderr:\n"
                f"{getattr(error, 'stderr', '') or ''}\n"
            ).encode("utf-8", errors="replace")
        try:
            write_bytes_create_only_atomic(log, output)
        except BaseException as log_error:
            if caught is not None:
                raise SupervisorError(
                    f"{stage} subprocess and durable log publication both failed"
                ) from caught
            raise SupervisorError(
                f"{stage} durable subprocess log could not be published"
            ) from log_error
        if caught is not None:
            if isinstance(caught, subprocess.TimeoutExpired):
                raise ChildProcessTimeoutError(stage, timeout_seconds, log) from caught
            raise ChildProcessError(stage, -1, log) from caught
        assert result is not None
        if result.returncode != 0:
            raise ChildProcessError(stage, int(result.returncode), log)
        return log

    def _qualification_path(
        self, chunk: Mapping[str, Any], status: Mapping[str, Any]
    ) -> Path:
        stratum = _string(chunk.get("workload_stratum_id"), "workload stratum")
        if _SAFE_NAME.fullmatch(stratum) is None:
            raise SupervisorError("workload stratum has an unsafe identity")
        path = self.authority.qualification_root / f"{stratum}.json"
        if not path.is_file() or path.is_symlink():
            raise SupervisorError(f"qualification receipt is unavailable: {path}")
        qualifications = _list(status.get("qualifications"), "ledger qualifications")
        matches = [
            row
            for row in qualifications
            if isinstance(row, dict)
            and row.get("library_id") == chunk.get("library_id")
            and row.get("workload_stratum_id") == stratum
        ]
        if (
            len(matches) != 1
            or matches[0].get("state") != "qualified"
            or matches[0].get("receipt_sha256") != sha256_file(path)
        ):
            raise SupervisorError("qualification receipt differs from the ledger")
        return path

    def _validate_resolution(
        self,
        path: Path,
        chunk: Mapping[str, Any],
        qualification: Path | None,
    ) -> dict[str, Any]:
        self._require_chunk_scope(chunk, "production worker resolution")
        receipt = _load_json(path, "worker-resolution receipt")
        try:
            validation = self.resolution_validator(
                project_root=self.authority.project_root,
                receipt=receipt,
                plan_path=self.authority.plan_path,
                manifest_path=self.authority.manifest_path,
                chunk_id=str(chunk["chunk_id"]),
                qualification_path=qualification,
                now=self.now(),
            )
            receipt = dict(
                _mapping(validation.get("receipt"), "validated worker receipt")
            )
        except Exception as error:
            raise SupervisorError(
                f"strict worker-resolution validation failed: {error}"
            ) from error
        if (
            receipt.get("schema_version") != RESOLUTION_SCHEMA
            or receipt.get("status") != "pass"
            or receipt.get("blockers") != []
        ):
            raise SupervisorError("worker-resolution receipt is not an unblocked pass")
        _validate_freshness(receipt, self.now(), "worker-resolution receipt")
        for name, expected_path, expected_digest in (
            ("plan", self.authority.plan_path, self.authority.plan_sha256),
            ("manifest", self.authority.manifest_path, self.authority.manifest_sha256),
            ("dispatch", self.authority.dispatch_path, self.authority.dispatch_sha256),
        ):
            _reference(
                self.authority.project_root,
                receipt.get(name),
                f"worker-resolution {name}",
                expected_path=expected_path,
                expected_sha256=expected_digest,
            )
        bound = _mapping(receipt.get("chunk"), "worker-resolution chunk")
        expected = {
            "chunk_id": chunk.get("chunk_id"),
            "kind": chunk.get("kind"),
            "cell_count": chunk.get("cell_count"),
            "library_id": chunk.get("library_id"),
            "library_version": chunk.get("library_version"),
            "workload_stratum_id": chunk.get("workload_stratum_id"),
            "program_count_minimum": chunk.get("program_count_min"),
            "program_count_maximum": chunk.get("program_count_max"),
            "source_cell_ids": chunk.get("source_cell_ids"),
            "canonical_sha256": canonical_sha256(chunk),
            "source_cell_list_sha256": source_cell_list_sha256(
                chunk["source_cell_ids"]
            ),
        }
        for key, value in expected.items():
            if bound.get(key) != value:
                raise SupervisorError(f"worker-resolution chunk differs: {key}")
        workers = _positive_int(receipt.get("resolved_workers"), "resolved workers")
        if workers > 10 or workers > int(chunk["cell_count"]):
            raise SupervisorError("resolved workers exceed the C10/chunk ceiling")
        snapshot = _mapping(receipt.get("live_snapshot"), "live hardware snapshot")
        if snapshot.get("cpu_temperature_c") is None:
            raise SupervisorError("worker resolution lacks a live temperature gate")
        qualification_reference = receipt.get("qualification")
        if chunk.get("kind") == "canary":
            if (
                workers != 1
                or qualification_reference is not None
                or qualification is not None
            ):
                raise SupervisorError(
                    "canary resolution must use one unqualified worker"
                )
        else:
            if qualification is None:
                raise SupervisorError("production resolution lacks a qualification")
            _reference(
                self.authority.project_root,
                qualification_reference,
                "worker-resolution qualification",
                expected_path=qualification,
                expected_sha256=sha256_file(qualification),
            )
        return receipt

    def _resolve_chunk(
        self,
        chunk: Mapping[str, Any],
        status: Mapping[str, Any],
        artifacts: dict[str, Any],
    ) -> tuple[Path, Path, dict[str, Any]]:
        self._require_chunk_scope(chunk, "production chunk resolution")
        qualification = (
            self._qualification_path(chunk, status)
            if chunk.get("kind") == "production"
            else None
        )
        receipt_path = self._artifact_path(
            self.authority.resolution_root,
            f"{chunk['kind']}-{chunk['chunk_id']}",
            ".json",
        )
        command = [
            sys.executable,
            str(self.authority.resolver),
            "--project-root",
            str(self.authority.project_root),
            "--plan",
            str(self.authority.plan_path),
            "--manifest",
            str(self.authority.manifest_path),
            "--chunk-id",
            str(chunk["chunk_id"]),
        ]
        if qualification is not None:
            command.extend(["--qualification", str(qualification)])
        command.extend(["--output", str(receipt_path)])
        try:
            log = self._invoke(
                f"resolve-{chunk['chunk_id']}",
                command,
                self.authority.resolver_timeout_seconds,
            )
        except ChildProcessError as error:
            artifacts["resolver_log"] = _file_reference(
                error.log_path, self.authority.project_root
            )
            raise
        artifacts["resolver_log"] = _file_reference(log, self.authority.project_root)
        if not receipt_path.is_file() or receipt_path.is_symlink():
            raise SupervisorError("resolver did not create its declared receipt")
        validated = self._validate_resolution(receipt_path, chunk, qualification)
        artifacts["worker_resolution"] = _file_reference(
            receipt_path, self.authority.project_root
        )
        return receipt_path, log, validated

    def _runner_timeout_seconds(
        self,
        chunk: Mapping[str, Any],
        resolution: Mapping[str, Any],
    ) -> tuple[int, dict[str, int]]:
        """Bound the whole runner for every possible resolved worker wave."""

        cells = _positive_int(chunk.get("cell_count"), "chunk cell count")
        workers = _positive_int(resolution.get("resolved_workers"), "resolved workers")
        if cells > EXPECTED_CELLS_PER_LIBRARY:
            raise SupervisorError("chunk exceeds one frozen C10 library population")
        if workers > 10 or workers > cells:
            raise SupervisorError("resolved workers exceed the C10/chunk ceiling")
        waves = (cells + workers - 1) // workers
        if waves > MAX_CHUNK_WAVES:
            raise SupervisorError("runner wave count exceeds the reviewed C10 bound")
        overhead = (
            self.authority.supervisor_chunk_timeout_seconds
            - self.authority.outer_cell_timeout_seconds
        )
        if overhead <= 0 or overhead > MAX_SUPERVISOR_OVERHEAD_SECONDS:
            raise SupervisorError("supervisor timeout overhead is outside its bound")
        timeout = waves * self.authority.outer_cell_timeout_seconds + overhead
        hard_cap = (
            MAX_CHUNK_WAVES * self.authority.outer_cell_timeout_seconds
            + MAX_SUPERVISOR_OVERHEAD_SECONDS
        )
        if timeout > hard_cap:
            raise SupervisorError("derived runner timeout exceeds the hard C10 cap")
        return timeout, {
            "cell_count": cells,
            "resolved_workers": workers,
            "waves": waves,
            "outer_cell_timeout_seconds": self.authority.outer_cell_timeout_seconds,
            "reviewed_overhead_seconds": overhead,
            "timeout_seconds": timeout,
            "hard_cap_seconds": hard_cap,
        }

    def _run_chunk(
        self,
        chunk: Mapping[str, Any],
        status: Mapping[str, Any],
        artifacts: dict[str, Any],
    ) -> tuple[Path, Path, Path]:
        self._require_chunk_scope(chunk, "production chunk execution")
        resolution, resolution_log, resolution_document = self._resolve_chunk(
            chunk, status, artifacts
        )
        runner_timeout, timeout_evidence = self._runner_timeout_seconds(
            chunk, resolution_document
        )
        artifacts["runner_timeout"] = timeout_evidence
        registry_path = self._artifact_path(
            self.authority.report_root / "active-capture-registries",
            f"captures-{chunk['chunk_id']}",
            ".json",
        )
        command = [
            sys.executable,
            str(self.authority.runner),
            "--project-root",
            str(self.authority.project_root),
            "--plan",
            str(self.authority.plan_path),
            "--manifest",
            str(self.authority.manifest_path),
            "--ledger",
            str(self.authority.ledger),
            "--chunk-id",
            str(chunk["chunk_id"]),
            "--worker-resolution",
            str(resolution),
            "--active-capture-registry",
            str(registry_path),
            "--execute",
        ]
        try:
            runner_log = self._invoke(
                f"run-{chunk['chunk_id']}",
                command,
                runner_timeout,
            )
        except ChildProcessError as error:
            artifacts["runner_log"] = _file_reference(
                error.log_path, self.authority.project_root
            )
            if registry_path.is_file() and not registry_path.is_symlink():
                artifacts["active_capture_registry"] = _file_reference(
                    registry_path, self.authority.project_root
                )
            raise
        artifacts["runner_log"] = _file_reference(
            runner_log, self.authority.project_root
        )
        if not registry_path.is_file() or registry_path.is_symlink():
            raise SupervisorError("runner did not preserve its capture registry")
        artifacts["active_capture_registry"] = _file_reference(
            registry_path, self.authority.project_root
        )
        return resolution, resolution_log, runner_log

    def _prove_capture_cleanup(
        self,
        chunk: Mapping[str, Any],
        artifacts: Mapping[str, Any],
    ) -> dict[str, Any]:
        reference = artifacts.get("active_capture_registry")
        path, digest = _reference(
            self.authority.project_root,
            reference,
            "active-capture registry",
        )
        try:
            document = runner_processes.load_capture_registry(
                path,
                expected_plan_sha256=self.authority.plan_sha256,
                expected_manifest_sha256=self.authority.manifest_sha256,
                expected_chunk_id=_string(chunk.get("chunk_id"), "chunk ID"),
            )
            if document.get("status") != "closed" or any(
                row.get("state") != "stopped"
                for row in _list(document.get("captures"), "registry captures")
                if isinstance(row, dict)
            ):
                raise SupervisorError("capture registry is not durably closed")
            for entry in document["captures"]:
                if runner_processes._capture_group_members(entry):
                    raise SupervisorError(
                        "a registered capture session remains after cleanup"
                    )
        except SupervisorError:
            raise
        except Exception as error:
            raise SupervisorError(
                f"capture descendant cleanup cannot be proved: {error}"
            ) from error
        return {
            "registry": {
                "path": _relative(path, self.authority.project_root),
                "sha256": digest,
                "bytes": path.stat().st_size,
            },
            "status": "closed",
            "closed_by": document.get("closed_by"),
            "closure_reason": document.get("closure_reason"),
            "registered_captures": len(document["captures"]),
            "surviving_capture_sessions": 0,
        }

    def _validate_running_chunk_receipt(
        self,
        chunk: Mapping[str, Any],
        artifacts: Mapping[str, Any],
    ) -> tuple[Path, str, dict[str, Any]]:
        self._require_chunk_scope(chunk, "production receipt reconciliation")
        chunk_id = _string(chunk.get("chunk_id"), "chunk ID")
        path = self.authority.receipt_root / "chunks" / f"{chunk_id}.json"
        if not path.is_file() or path.is_symlink():
            raise SupervisorError("durable chunk receipt is unavailable or unsafe")
        document = _load_json(path, "durable chunk receipt")
        expected_keys = {
            "schema_version",
            "status",
            "plan",
            "manifest",
            "dispatch",
            "worker_resolution",
            "chunk",
            "resolved_workers",
            "results",
            "unclaimed_source_cell_ids",
        }
        if set(document) != expected_keys:
            raise SupervisorError("passing chunk receipt has an unexpected schema")
        if (
            document.get("schema_version") != runner_processes.CHUNK_RECEIPT_SCHEMA
            or document.get("status") != "pass"
            or document.get("unclaimed_source_cell_ids") != []
        ):
            raise SupervisorError("durable chunk receipt is not an exact pass")
        _reference(
            self.authority.project_root,
            document.get("plan"),
            "chunk-receipt plan",
            expected_path=self.authority.plan_path,
            expected_sha256=self.authority.plan_sha256,
        )
        _reference(
            self.authority.project_root,
            document.get("manifest"),
            "chunk-receipt manifest",
            expected_path=self.authority.manifest_path,
            expected_sha256=self.authority.manifest_sha256,
        )
        _reference(
            self.authority.project_root,
            document.get("dispatch"),
            "chunk-receipt dispatch",
            expected_path=self.authority.dispatch_path,
            expected_sha256=self.authority.dispatch_sha256,
        )
        resolution_path, resolution_sha = _reference(
            self.authority.project_root,
            document.get("worker_resolution"),
            "chunk-receipt worker resolution",
        )
        recorded_resolution = artifacts.get("worker_resolution")
        if recorded_resolution is not None:
            recorded_path, recorded_sha = _reference(
                self.authority.project_root,
                recorded_resolution,
                "supervisor worker resolution",
            )
            if (resolution_path, resolution_sha) != (recorded_path, recorded_sha):
                raise SupervisorError(
                    "chunk receipt used a different worker-resolution receipt"
                )
        resolution = _load_json(resolution_path, "worker-resolution receipt")
        if (
            resolution.get("schema_version") != RESOLUTION_SCHEMA
            or resolution.get("status") != "pass"
            or resolution.get("blockers") != []
        ):
            raise SupervisorError("chunk worker-resolution receipt is not a pass")
        for name, authority_path, authority_sha in (
            ("plan", self.authority.plan_path, self.authority.plan_sha256),
            ("manifest", self.authority.manifest_path, self.authority.manifest_sha256),
            ("dispatch", self.authority.dispatch_path, self.authority.dispatch_sha256),
        ):
            _reference(
                self.authority.project_root,
                resolution.get(name),
                f"worker-resolution {name}",
                expected_path=authority_path,
                expected_sha256=authority_sha,
            )

        receipt_chunk = _mapping(document.get("chunk"), "receipt chunk")
        expected_chunk = {
            "chunk_id": chunk_id,
            "kind": chunk.get("kind"),
            "library_id": chunk.get("library_id"),
            "library_version": chunk.get("library_version"),
            "workload_stratum_id": chunk.get("workload_stratum_id"),
            "cell_count": chunk.get("cell_count"),
            "canonical_sha256": canonical_sha256(chunk),
            "source_cell_list_sha256": source_cell_list_sha256(
                chunk.get("source_cell_ids")
            ),
        }
        if receipt_chunk != expected_chunk:
            raise SupervisorError("durable chunk receipt has a different chunk binding")
        resolution_chunk = _mapping(resolution.get("chunk"), "worker-resolution chunk")
        for key, expected in (
            ("chunk_id", chunk_id),
            ("kind", chunk.get("kind")),
            ("library_id", chunk.get("library_id")),
            ("library_version", chunk.get("library_version")),
            ("workload_stratum_id", chunk.get("workload_stratum_id")),
            ("cell_count", chunk.get("cell_count")),
            ("canonical_sha256", canonical_sha256(chunk)),
            (
                "source_cell_list_sha256",
                source_cell_list_sha256(chunk.get("source_cell_ids")),
            ),
        ):
            if resolution_chunk.get(key) != expected:
                raise SupervisorError(
                    f"worker resolution has a different chunk binding: {key}"
                )
        workers = _positive_int(document.get("resolved_workers"), "resolved workers")
        if (
            resolution.get("resolved_workers") != workers
            or workers > 10
            or workers > int(chunk["cell_count"])
            or (chunk.get("kind") == "canary" and workers != 1)
        ):
            raise SupervisorError("chunk receipt has an invalid worker count")

        results = _list(document.get("results"), "chunk results")
        source_ids = _list(chunk.get("source_cell_ids"), "chunk source-cell IDs")
        if len(results) != len(source_ids):
            raise SupervisorError("passing chunk receipt omits a source cell")
        for source_id, raw in zip(source_ids, results, strict=True):
            result = _mapping(raw, "chunk result")
            required = {
                "source_cell_id",
                "status",
                "output_path",
                "capture_result",
                "semantic_sha256",
                "bundle_sha256",
                "vector_index",
                "supervisor_log",
                "h2_round_trip",
            }
            if set(result) != required:
                raise SupervisorError("passing chunk result has an unexpected schema")
            if (
                result.get("source_cell_id") != source_id
                or result.get("status") != "pass"
            ):
                raise SupervisorError(
                    "passing chunk result has a different source cell"
                )
            _digest(result.get("semantic_sha256"), "result semantic digest")
            _digest(result.get("bundle_sha256"), "result bundle digest")
            capture_path, _ = _reference(
                self.authority.project_root,
                result.get("capture_result"),
                "capture result",
            )
            _reference(
                self.authority.project_root,
                result.get("supervisor_log"),
                "capture supervisor log",
            )
            vector = _mapping(result.get("vector_index"), "capture vector index")
            _reference(
                self.authority.project_root,
                vector,
                "capture vector index",
            )
            count = vector.get("record_count")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise SupervisorError("capture vector count is invalid")
            capture = _load_json(capture_path, "capture result")
            source = _mapping(capture.get("source_cell"), "capture source cell")
            if (
                capture.get("status") != "pass"
                or source.get("source_cell_id") != source_id
                or source.get("library_id") != chunk.get("library_id")
                or source.get("library_version") != chunk.get("library_version")
            ):
                raise SupervisorError(
                    "capture result differs from its exact source cell"
                )
            normalized = _mapping(
                capture.get("normalized"), "capture normalized result"
            )
            if normalized.get("semantic_sha256") != result.get("semantic_sha256"):
                raise SupervisorError(
                    "capture semantic digest differs from its receipt"
                )
            if chunk.get("kind") == "canary":
                h2 = _mapping(result.get("h2_round_trip"), "canary H2 result")
                if h2.get("status") != "pass" or h2.get(
                    "semantic_sha256"
                ) != result.get("semantic_sha256"):
                    raise SupervisorError("canary result lacks an exact H2 pass")
            elif result.get("h2_round_trip") is not None:
                raise SupervisorError(
                    "production result unexpectedly contains H2 evidence"
                )
        try:
            archived = runner_processes.validate_archived_chunk_receipt(
                project_root=self.authority.project_root,
                plan_path=self.authority.plan_path,
                manifest_path=self.authority.manifest_path,
                chunk_id=chunk_id,
                receipt_path=path,
                resolution_validator=self.resolution_validator,
            )
        except Exception as error:
            raise SupervisorError(
                f"archived chunk evidence failed exact revalidation: {error}"
            ) from error
        if archived != document:
            raise SupervisorError("archived chunk receipt changed during validation")
        return path, sha256_file(path), document

    def _validate_canary_reconciliation_evidence(
        self,
        chunk: Mapping[str, Any],
        receipt_path: Path,
        receipt_sha: str,
        receipt: Mapping[str, Any],
    ) -> tuple[Path, str]:
        stratum = _string(chunk.get("workload_stratum_id"), "workload stratum")
        h2_path = self.authority.qualification_root / f"{stratum}-h2-canary-result.json"
        qualification_path = self.authority.qualification_root / f"{stratum}.json"
        if (
            not h2_path.is_file()
            or h2_path.is_symlink()
            or not qualification_path.is_file()
            or qualification_path.is_symlink()
        ):
            raise SupervisorError("canary reconciliation evidence is unavailable")
        h2 = _load_json(h2_path, "H2 canary result")
        qualification = _load_json(qualification_path, "stratum qualification")
        result = _mapping(
            _list(receipt.get("results"), "canary results")[0], "canary result"
        )
        expected_common = {
            "library_id": chunk.get("library_id"),
            "library_version": chunk.get("library_version"),
            "workload_stratum_id": stratum,
        }
        for document, label in ((h2, "H2 canary"), (qualification, "qualification")):
            for key, expected in expected_common.items():
                if document.get(key) != expected:
                    raise SupervisorError(f"{label} differs from the chunk: {key}")
            _reference(
                self.authority.project_root,
                document.get("plan"),
                f"{label} plan",
                expected_path=self.authority.plan_path,
                expected_sha256=self.authority.plan_sha256,
            )
            _reference(
                self.authority.project_root,
                document.get("manifest"),
                f"{label} manifest",
                expected_path=self.authority.manifest_path,
                expected_sha256=self.authority.manifest_sha256,
            )
            _reference(
                self.authority.project_root,
                document.get("dispatch"),
                f"{label} dispatch",
                expected_path=self.authority.dispatch_path,
                expected_sha256=self.authority.dispatch_sha256,
            )
            document_chunk = _mapping(document.get("chunk"), f"{label} chunk")
            if (
                document_chunk.get("chunk_id") != chunk.get("chunk_id")
                or document_chunk.get("canonical_sha256") != canonical_sha256(chunk)
                or document_chunk.get("source_cell_list_sha256")
                != source_cell_list_sha256(chunk.get("source_cell_ids"))
            ):
                raise SupervisorError(f"{label} has a different chunk binding")
            _reference(
                self.authority.project_root,
                document_chunk.get("receipt"),
                f"{label} chunk receipt",
                expected_path=receipt_path,
                expected_sha256=receipt_sha,
            )
            capture_path, capture_sha = _reference(
                self.authority.project_root,
                document.get("capture"),
                f"{label} capture",
            )
            expected_capture_path, expected_capture_sha = _reference(
                self.authority.project_root,
                result.get("capture_result"),
                "canary receipt capture",
            )
            if (capture_path, capture_sha) != (
                expected_capture_path,
                expected_capture_sha,
            ):
                raise SupervisorError(f"{label} refers to a different capture")
            worker_path, worker_sha = _reference(
                self.authority.project_root,
                document.get("worker_resolution"),
                f"{label} worker resolution",
            )
            expected_worker_path, expected_worker_sha = _reference(
                self.authority.project_root,
                receipt.get("worker_resolution"),
                "canary receipt worker resolution",
            )
            if (worker_path, worker_sha) != (expected_worker_path, expected_worker_sha):
                raise SupervisorError(
                    f"{label} refers to a different worker resolution"
                )
        if (
            h2.get("schema_version") != runner_processes.H2_RESULT_SCHEMA
            or h2.get("status") != "pass"
            or h2.get("completed") is not True
            or h2.get("h2_round_trip") is not True
            or h2.get("semantic_sha256") != result.get("semantic_sha256")
            or h2.get("h2_evidence") != result.get("h2_round_trip")
        ):
            raise SupervisorError("H2 canary evidence is not an exact pass")
        h2_sha = sha256_file(h2_path)
        if (
            qualification.get("schema_version") != runner_processes.QUALIFICATION_SCHEMA
            or qualification.get("status") != "pass"
        ):
            raise SupervisorError("qualification evidence is not an exact pass")
        canary_result = _mapping(
            qualification.get("canary_result"), "qualification canary result"
        )
        _reference(
            self.authority.project_root,
            canary_result,
            "qualification H2 result",
            expected_path=h2_path,
            expected_sha256=h2_sha,
        )
        if {
            "status": canary_result.get("status"),
            "completed": canary_result.get("completed"),
            "h2_round_trip": canary_result.get("h2_round_trip"),
        } != {"status": "pass", "completed": True, "h2_round_trip": True}:
            raise SupervisorError("qualification does not admit an exact H2 pass")
        return qualification_path, sha256_file(qualification_path)

    def _reconcile_running_completion(
        self,
        chunk: Mapping[str, Any],
        artifacts: Mapping[str, Any],
    ) -> dict[str, Any]:
        self._require_chunk_scope(chunk, "production completion reconciliation")
        chunk_id = _string(chunk.get("chunk_id"), "chunk ID")
        observed = self.work.chunk_status(self.authority.ledger, chunk_id)
        if observed.get("schema_version") != CHUNK_STATUS_SCHEMA:
            raise SupervisorError("unsupported C10 chunk-status schema")
        row = _mapping(observed.get("chunk"), "running ledger chunk")
        if row.get("state") != "running":
            raise SupervisorError("chunk is not in the running reconciliation state")
        for key in (
            "chunk_id",
            "kind",
            "library_id",
            "workload_stratum_id",
            "cell_count",
        ):
            if row.get(key) != chunk.get(key):
                raise SupervisorError(f"running chunk identity differs: {key}")
        jobs = _mapping(observed.get("jobs"), "running chunk job counts")
        if jobs != {"complete": int(chunk["cell_count"])}:
            raise SupervisorError(
                "running chunk does not have every exact job complete"
            )
        receipt_path, receipt_sha, receipt = self._validate_running_chunk_receipt(
            chunk, artifacts
        )
        job_records = _list(
            observed.get("job_records"), "running chunk ordered job records"
        )
        results = _list(receipt.get("results"), "revalidated chunk results")
        source_ids = _list(chunk.get("source_cell_ids"), "chunk source-cell IDs")
        if len(job_records) != len(source_ids):
            raise SupervisorError("ledger omits an exact chunk job record")
        work_items = {
            row["source_cell_id"]: row
            for row in _list(
                self.authority.manifest.get("work_items"), "manifest work items"
            )
            if isinstance(row, dict) and "source_cell_id" in row
        }
        for ordinal, (source_id, raw_job, raw_result) in enumerate(
            zip(source_ids, job_records, results, strict=True), start=1
        ):
            job = _mapping(raw_job, "ledger job record")
            result = _mapping(raw_result, "revalidated chunk result")
            item = _mapping(work_items.get(source_id), "manifest work item")
            vector = _mapping(result.get("vector_index"), "result vector index")
            expected = {
                "source_cell_id": source_id,
                "chunk_id": chunk_id,
                "ordinal": ordinal,
                "exact_identity": item.get("exact_identity"),
                "library_id": chunk.get("library_id"),
                "workload_stratum_id": chunk.get("workload_stratum_id"),
                "state": "complete",
                "attempt_count": 1,
                "output_path": result.get("output_path"),
                "result_sha256": _mapping(
                    result.get("capture_result"), "result capture reference"
                ).get("sha256"),
                "semantic_sha256": result.get("semantic_sha256"),
                "bundle_sha256": result.get("bundle_sha256"),
                "vector_index_path": vector.get("path"),
                "vector_index_sha256": vector.get("sha256"),
                "vector_index_count": vector.get("record_count"),
                "error": None,
            }
            for key, expected_value in expected.items():
                if job.get(key) != expected_value:
                    raise SupervisorError(
                        f"ledger job differs from archived receipt: {source_id}: {key}"
                    )
            for key in ("started_at", "completed_at", "vector_index_admitted_at"):
                if not isinstance(job.get(key), str) or not job[key]:
                    raise SupervisorError(
                        f"ledger job lacks its durable timestamp: {source_id}: {key}"
                    )
        qualification_row = _mapping(
            observed.get("qualification"), "running chunk qualification"
        )
        if qualification_row.get("library_id") != chunk.get(
            "library_id"
        ) or qualification_row.get("workload_stratum_id") != chunk.get(
            "workload_stratum_id"
        ):
            raise SupervisorError("ledger qualification has a different identity")
        if chunk.get("kind") == "canary":
            if (
                qualification_row.get("state") != "pending"
                or qualification_row.get("receipt_sha256") is not None
            ):
                raise SupervisorError(
                    "canary crash window has stale qualification state"
                )
            qualification_path, qualification_sha = (
                self._validate_canary_reconciliation_evidence(
                    chunk, receipt_path, receipt_sha, receipt
                )
            )
            state = self.work.finish_canary_and_record_qualification(
                self.authority.ledger,
                chunk_id,
                chunk["library_id"],
                chunk["workload_stratum_id"],
                receipt_sha,
                qualification_sha,
            )
            if state != "complete":
                raise SupervisorError("canary reconciliation did not complete")
            return {
                "receipt": _file_reference(receipt_path, self.authority.project_root),
                "qualification": _file_reference(
                    qualification_path, self.authority.project_root
                ),
            }
        qualification_path = self.authority.qualification_root / (
            f"{chunk['workload_stratum_id']}.json"
        )
        if (
            not qualification_path.is_file()
            or qualification_path.is_symlink()
            or qualification_row.get("state") != "qualified"
            or qualification_row.get("receipt_sha256")
            != sha256_file(qualification_path)
        ):
            raise SupervisorError(
                "production ledger qualification digest differs from evidence"
            )
        resolution_path, _ = _reference(
            self.authority.project_root,
            receipt.get("worker_resolution"),
            "production receipt worker resolution",
        )
        resolution = _load_json(resolution_path, "production worker resolution")
        _reference(
            self.authority.project_root,
            resolution.get("qualification"),
            "production worker-resolution qualification",
            expected_path=qualification_path,
            expected_sha256=qualification_row["receipt_sha256"],
        )
        state = self.work.finish_chunk(self.authority.ledger, chunk_id, receipt_sha)
        if state != "complete":
            raise SupervisorError("production reconciliation did not complete")
        return {"receipt": _file_reference(receipt_path, self.authority.project_root)}

    def _publish_supervisor_abort(
        self,
        phase: str,
        reason: str,
        chunk: Mapping[str, Any],
        status: Mapping[str, Any],
        artifacts: Mapping[str, Any],
        cleanup: Mapping[str, Any],
        reconciliation_error: str,
    ) -> tuple[Path, str]:
        self._require_phase_scope(phase, "production abort publication")
        self._require_chunk_scope(chunk, "production abort publication")
        path = self._artifact_path(
            self.authority.report_root / "supervisor-aborts",
            f"abort-{chunk['chunk_id']}",
            ".json",
        )
        document = {
            "schema_version": SUPERVISOR_ABORT_SCHEMA,
            "status": "failed",
            "created_at": self.now().astimezone(UTC).isoformat(),
            "campaign_id": self.authority.campaign_id,
            "phase": phase,
            "reason": reason,
            "reconciliation_error": reconciliation_error,
            "plan": {
                "path": _relative(
                    self.authority.plan_path, self.authority.project_root
                ),
                "sha256": self.authority.plan_sha256,
            },
            "manifest": {
                "path": _relative(
                    self.authority.manifest_path, self.authority.project_root
                ),
                "sha256": self.authority.manifest_sha256,
            },
            "dispatch": {
                "path": _relative(
                    self.authority.dispatch_path, self.authority.project_root
                ),
                "sha256": self.authority.dispatch_sha256,
            },
            "selected_population_sha256": self.authority.selected_population_sha256,
            "chunk": dict(chunk),
            "ledger_before_abort": {
                "path": _relative(self.authority.ledger, self.authority.project_root),
                "sha256": sha256_file(self.authority.ledger),
                "status_sha256": canonical_document_sha256(status),
                "snapshot": dict(status),
            },
            "descendant_cleanup": dict(cleanup),
            "artifacts": dict(artifacts),
        }
        write_json_create_only_atomic(path, document)
        return path, sha256_file(path)

    def _transition_after_failure(
        self,
        phase: str,
        reason: str,
        *,
        owned_chunk_id: str | None,
        chunk: Mapping[str, Any] | None = None,
        artifacts: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_phase_scope(phase, "production failure transition")
        if chunk is not None:
            self._require_chunk_scope(chunk, "production failure transition")
        status = self._status()
        campaign = _mapping(status.get("campaign"), "ledger campaign")
        running = _list(status.get("running_chunks"), "running chunks")
        if running:
            if len(running) != 1:
                raise SupervisorError("multiple chunks are running after a failure")
            if owned_chunk_id is None or running[0] != owned_chunk_id:
                raise SupervisorError(
                    "refusing to abort a running chunk not owned by this invocation"
                )
            if chunk is None or chunk.get("chunk_id") != owned_chunk_id:
                raise SupervisorError("owned running chunk authority is unavailable")
            artifact_rows = dict(artifacts or {})
            cleanup = self._prove_capture_cleanup(chunk, artifact_rows)
            reconciliation_error = ""
            try:
                self._reconcile_running_completion(chunk, artifact_rows)
                return self._status()
            except Exception as error:
                reconciliation_error = f"{type(error).__name__}: {error}"
            _, abort_sha = self._publish_supervisor_abort(
                phase,
                reason,
                chunk,
                status,
                artifact_rows,
                cleanup,
                reconciliation_error,
            )
            result = self.work.abort_chunk(
                self.authority.ledger,
                running[0],
                reason,
                receipt_sha256=abort_sha,
            )
            if not isinstance(result, Mapping) or result.get("state") != "failed":
                raise SupervisorError("supported abort did not fail the exact chunk")
        elif campaign.get("state") in {"armed", "disarmed"}:
            self.work.mark_blocked(self.authority.ledger, reason)
        return self._status()

    def _committed_chunk_evidence(
        self, chunk: Mapping[str, Any], status: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        self._require_chunk_scope(chunk, "production completion evidence")
        chunk_id = _string(chunk.get("chunk_id"), "chunk ID")
        observed = self.work.chunk_status(self.authority.ledger, chunk_id)
        if observed.get("schema_version") != CHUNK_STATUS_SCHEMA:
            raise SupervisorError("unsupported C10 chunk-status schema")
        row = _mapping(observed.get("chunk"), "ledger chunk status")
        for key in (
            "chunk_id",
            "kind",
            "library_id",
            "workload_stratum_id",
            "cell_count",
        ):
            if row.get(key) != chunk.get(key):
                raise SupervisorError(f"committed chunk identity differs: {key}")
        if row.get("state") != "complete":
            return None
        receipt_sha = _digest(row.get("receipt_sha256"), "chunk receipt digest")
        jobs = _mapping(observed.get("jobs"), "chunk job counts")
        if jobs != {"complete": int(chunk["cell_count"])}:
            raise SupervisorError("complete chunk has non-complete jobs")
        receipt_path = self.authority.receipt_root / "chunks" / f"{chunk_id}.json"
        if not receipt_path.is_file() or receipt_path.is_symlink():
            raise SupervisorError("committed chunk receipt is unavailable")
        if sha256_file(receipt_path) != receipt_sha:
            raise SupervisorError("committed chunk receipt differs from the ledger")
        qualification = _mapping(observed.get("qualification"), "chunk qualification")
        if (
            qualification.get("library_id") != chunk.get("library_id")
            or qualification.get("workload_stratum_id")
            != chunk.get("workload_stratum_id")
            or qualification.get("state") != "qualified"
        ):
            raise SupervisorError("committed chunk lacks its exact qualification")
        qualification_path = self._qualification_path(chunk, status)
        return {
            "chunk": dict(row),
            "jobs": dict(jobs),
            "receipt": _file_reference(receipt_path, self.authority.project_root),
            "qualification": _file_reference(
                qualification_path, self.authority.project_root
            ),
        }

    def _advance_kind(self, kind: str) -> list[str]:
        if kind not in {"canary", "production"}:
            raise SupervisorError(f"unsupported supervisor chunk kind: {kind}")
        self._require_phase_scope(kind, "production chunk advancement")
        completed: list[str] = []
        while True:
            chunk_id = "before-next-chunk"
            chunk: Mapping[str, Any] | None = None
            owned_chunk_id: str | None = None
            artifacts: dict[str, Any] = {}
            try:
                self._refresh_authority()
                status = self._status()
                campaign = _mapping(status.get("campaign"), "ledger campaign")
                required_state = "disarmed" if kind == "canary" else "armed"
                if campaign.get("state") != required_state:
                    raise SupervisorError(
                        f"{kind} supervision requires a {required_state} campaign"
                    )
                running = _list(status.get("running_chunks"), "running chunks")
                if running:
                    raise SupervisorError(
                        "campaign has a preexisting running chunk; recovery is required"
                    )
                next_chunk = self._next_chunk(status)
                if next_chunk is None or next_chunk.get("kind") != kind:
                    return completed
                chunk_id = str(next_chunk["chunk_id"])
                chunk = self.authority.chunks[chunk_id]
                owned_chunk_id = chunk_id
                self._run_chunk(chunk, status, artifacts)
                after = self._status()
                after_next = self._next_chunk(after)
                if after_next is not None and after_next.get("chunk_id") == chunk_id:
                    raise SupervisorError("runner did not advance the exact chunk")
                if kind == "canary":
                    self._qualification_path(chunk, after)
                progress = self.journal.record(
                    f"{kind}-chunk-complete",
                    after,
                    {
                        "chunk_id": chunk_id,
                        **artifacts,
                    },
                )
                completed.append(chunk_id)
                if not progress.is_file():
                    raise SupervisorError("durable progress receipt was not published")
            except BaseException as error:
                reason = f"{kind} supervisor stopped: {type(error).__name__}: {error}"
                committed = None
                after = self._status()
                if chunk is not None:
                    try:
                        committed = self._committed_chunk_evidence(chunk, after)
                        if committed is not None:
                            committed["descendant_cleanup"] = (
                                self._prove_capture_cleanup(chunk, artifacts)
                            )
                    except SupervisorError as evidence_error:
                        reason = (
                            f"{reason}; committed evidence rejected: {evidence_error}"
                        )
                        committed = None
                if committed is None:
                    try:
                        after = self._transition_after_failure(
                            kind,
                            reason,
                            owned_chunk_id=owned_chunk_id,
                            chunk=chunk,
                            artifacts=artifacts,
                        )
                        if chunk is not None:
                            committed = self._committed_chunk_evidence(chunk, after)
                            if committed is not None:
                                committed["descendant_cleanup"] = (
                                    self._prove_capture_cleanup(chunk, artifacts)
                                )
                    except SupervisorError as transition_error:
                        self.journal.record(
                            f"{kind}-unowned-running-blocker",
                            after,
                            {
                                "chunk_id": chunk_id,
                                "reason": reason,
                                "transition_error": str(transition_error),
                                **artifacts,
                            },
                        )
                        raise transition_error from error
                self.journal.record(
                    (
                        f"{kind}-committed-supervisor-stopped"
                        if committed is not None
                        else f"{kind}-stopped"
                    ),
                    after,
                    {
                        "chunk_id": chunk_id,
                        "reason": reason,
                        "committed": committed,
                        **artifacts,
                    },
                )
                raise

    def canaries(self, *, execute: bool) -> dict[str, Any]:
        self._require_execute(execute)
        status = self._status()
        if (
            _mapping(status.get("campaign"), "ledger campaign").get("state")
            != "disarmed"
        ):
            raise SupervisorError("canaries require a disarmed campaign")
        completed = self._advance_kind("canary")
        try:
            status = self._status()
            next_chunk = self._next_chunk(status)
            if next_chunk is None or next_chunk.get("kind") != "production":
                raise SupervisorError(
                    "canary phase did not reach the first production chunk"
                )
            qualifications = _list(
                status.get("qualifications"), "ledger qualifications"
            )
            if len(qualifications) != len(self.authority.canary_order) or any(
                not isinstance(row, dict) or row.get("state") != "qualified"
                for row in qualifications
            ):
                raise SupervisorError("not every exact workload stratum is qualified")
            progress = self.journal.record(
                "canaries-complete",
                status,
                {
                    "completed_this_invocation": completed,
                    "qualified_strata": len(qualifications),
                },
            )
        except BaseException as error:
            reason = f"canary admission stopped: {type(error).__name__}: {error}"
            after = self._transition_after_failure(
                "canary", reason, owned_chunk_id=None
            )
            self.journal.record(
                "canary-stopped",
                after,
                {"chunk_id": "post-canary-admission", "reason": reason},
            )
            raise
        return {"completed": completed, "status": status, "progress": str(progress)}

    def _read_live_preflight_bindings(self, receipt_path: Path) -> dict[str, Any]:
        self._require_legacy_production_scope("production prearm validation")
        if self.preflight_binding_reader is not None:
            return dict(self.preflight_binding_reader(receipt_path))
        root = self.authority.project_root
        plan = self.authority.plan
        manifest = self.authority.manifest
        generation = _mapping(plan.get("generation"), "plan generation")
        intent_path, _ = _reference(
            root,
            {
                "path": generation.get("intent"),
                "sha256": generation.get("intent_sha256"),
            },
            "standard C10 intent",
        )
        try:
            if self.authority.plan_path.read_text(
                encoding="utf-8"
            ) != preflight_checks.build_authority(intent_path):
                raise SupervisorError("generated C10 plan is not deterministic")
            if self.authority.manifest_path.read_text(
                encoding="utf-8"
            ) != preflight_checks.render_manifest(
                preflight_checks.build_manifest(root, self.authority.plan_path)
            ):
                raise SupervisorError("materialized C10 manifest is not deterministic")
            historical = preflight_checks.verify_historical_ledger(
                root, self.authority.historical_c53_ledger, plan
            )
            historical_campaign = _mapping(
                historical.get("campaign"), "historical C53 campaign"
            )
            mismatched_historical = [
                key
                for key, expected in self.authority.historical_c53_expected.items()
                if historical_campaign.get(key) != expected
            ]
            if mismatched_historical:
                raise SupervisorError(
                    "historical C53 identity differs from the plan: "
                    + ", ".join(mismatched_historical)
                )
            return {
                "plan": _file_reference(self.authority.plan_path, root),
                "intent": _file_reference(intent_path, root),
                "runtime_paths": preflight_checks.verify_runtime_paths(
                    root, plan, receipt_path
                ),
                "manifest": _file_reference(self.authority.manifest_path, root),
                "selected_population": {
                    "sha256": self.authority.selected_population_sha256,
                    "libraries": len(EXPECTED_LIBRARY_ORDER),
                    "cells": EXPECTED_CELLS,
                },
                "dispatch": _file_reference(self.authority.dispatch_path, root),
                "plan_pins": preflight_checks.verify_plan_pins(root, plan),
                "runtime_tree": preflight_checks.verify_runtime_tree(root, plan),
                "source_cache": preflight_checks.verify_source_cache(root, plan),
                "c10_ledger": preflight_checks.verify_c10_ledger(
                    root,
                    plan,
                    manifest,
                    self.authority.ledger,
                    self.authority.plan_path,
                    self.authority.manifest_path,
                ),
                "historical_c53_ledger": historical,
                "fid_queue": preflight_checks.verify_fid_queue(
                    root, self.authority.main_fid_ledger, plan
                ),
            }
        except SupervisorError:
            raise
        except Exception as error:
            raise SupervisorError(
                f"live preflight binding validation failed: {error}"
            ) from error

    def _validate_preflight(
        self, path: Path
    ) -> tuple[dict[str, Any], Path, str, str, dict[str, Any]]:
        self._require_legacy_production_scope("production prearm validation")
        path = _inside(
            self.authority.project_root,
            str(path),
            "preflight receipt",
            regular_file=True,
        )
        try:
            path.relative_to(self.authority.report_root)
        except ValueError as error:
            raise SupervisorError(
                "preflight receipt is outside the reviewed report root"
            ) from error
        receipt = _load_json(path, "C10 preflight receipt")
        if (
            receipt.get("schema_version") != PREFLIGHT_SCHEMA
            or receipt.get("status") != "pass"
            or receipt.get("blockers") != []
            or receipt.get("portable_signatures_only") is not True
            or receipt.get("postgresql_materialization") is not False
        ):
            raise SupervisorError(
                "preflight receipt is not a passing portable-only gate"
            )
        created, valid_until = _validate_freshness(
            receipt, self.now(), "preflight receipt"
        )
        if receipt.get("validity_seconds") != int(
            (valid_until - created).total_seconds()
        ):
            raise SupervisorError("preflight validity_seconds is inconsistent")
        checks = _list(receipt.get("checks"), "preflight checks")
        gate_states: dict[str, str] = {}
        for raw in checks:
            row = _mapping(raw, "preflight check")
            gate = _string(row.get("gate"), "preflight gate")
            if gate in gate_states:
                raise SupervisorError(f"preflight repeats gate: {gate}")
            gate_states[gate] = _string(row.get("status"), "preflight gate status")
        if set(gate_states) != REQUIRED_PREFLIGHT_GATES or any(
            state != "pass" for state in gate_states.values()
        ):
            raise SupervisorError("preflight did not pass every mandatory gate")

        bindings = _mapping(receipt.get("bindings"), "preflight bindings")
        if set(bindings) != REQUIRED_PREFLIGHT_BINDINGS:
            raise SupervisorError("preflight binding set is incomplete or broadened")
        live_bindings = self._read_live_preflight_bindings(path)
        expected_live_keys = REQUIRED_PREFLIGHT_BINDINGS - {"worker_resolution"}
        if set(live_bindings) != expected_live_keys:
            raise SupervisorError(
                "live preflight validator returned an invalid binding set"
            )
        for name in sorted(expected_live_keys):
            if bindings.get(name) != live_bindings[name]:
                raise SupervisorError(
                    f"preflight {name} binding differs from live state"
                )
        for name, expected_path, expected_sha in (
            ("plan", self.authority.plan_path, self.authority.plan_sha256),
            ("manifest", self.authority.manifest_path, self.authority.manifest_sha256),
            ("dispatch", self.authority.dispatch_path, self.authority.dispatch_sha256),
        ):
            _reference(
                self.authority.project_root,
                bindings.get(name),
                f"preflight {name}",
                expected_path=expected_path,
                expected_sha256=expected_sha,
            )
        selected = _mapping(bindings.get("selected_population"), "selected population")
        if (
            selected.get("sha256") != self.authority.selected_population_sha256
            or selected.get("libraries") != len(EXPECTED_LIBRARY_ORDER)
            or selected.get("cells") != EXPECTED_CELLS
        ):
            raise SupervisorError("preflight selected-population binding differs")
        ledger_binding = _mapping(bindings.get("c10_ledger"), "preflight C10 ledger")
        ledger_path = _inside(
            self.authority.project_root,
            ledger_binding.get("path"),
            "preflight C10 ledger path",
            regular_file=True,
        )
        if ledger_path != self.authority.ledger:
            raise SupervisorError("preflight binds a different C10 ledger")
        ledger_sha = _digest(ledger_binding.get("sha256"), "preflight ledger digest")
        if sha256_file(self.authority.ledger) != ledger_sha:
            raise SupervisorError("C10 ledger changed after preflight")
        campaign = _mapping(ledger_binding.get("campaign"), "preflight ledger campaign")
        if (
            campaign.get("campaign_id") != self.authority.campaign_id
            or campaign.get("state") != "disarmed"
        ):
            raise SupervisorError("preflight ledger campaign binding differs")
        status_sha = _digest(
            ledger_binding.get("status_sha256"),
            "preflight C10 semantic-status digest",
        )
        if canonical_document_sha256(self._status()) != status_sha:
            raise SupervisorError("C10 semantic ledger status changed after preflight")

        plan_pins = _mapping(bindings.get("plan_pins"), "preflight plan pins")
        pin_rows = _list(plan_pins.get("bindings"), "preflight plan-pin bindings")
        if plan_pins.get("binding_count") != len(pin_rows):
            raise SupervisorError("preflight plan-pin count is inconsistent")
        by_name: dict[str, dict[str, Any]] = {}
        for raw in pin_rows:
            row = dict(_mapping(raw, "preflight plan pin"))
            name = _string(row.get("name"), "preflight plan-pin name")
            if name in by_name:
                raise SupervisorError(f"preflight repeats plan pin: {name}")
            by_name[name] = row
        for key, (
            expected_path,
            expected_sha,
        ) in self.authority.code_references.items():
            name = f"execution.{key}_sha256"
            if name not in by_name:
                raise SupervisorError(f"preflight omits code binding: {name}")
            _reference(
                self.authority.project_root,
                by_name[name],
                f"preflight code {key}",
                expected_path=expected_path,
                expected_sha256=expected_sha,
            )

        worker = _mapping(
            bindings.get("worker_resolution"), "preflight worker resolution"
        )
        if worker.get("status") != "pass":
            raise SupervisorError("preflight worker resolution is not passing")
        resolution_path, _ = _reference(
            self.authority.project_root,
            worker.get("receipt"),
            "preflight worker-resolution receipt",
        )
        first_chunk = self.authority.chunks[self.authority.production_order[0]]
        if (
            worker.get("chunk_id") != first_chunk["chunk_id"]
            or worker.get("workload_stratum_id") != first_chunk["workload_stratum_id"]
        ):
            raise SupervisorError("preflight resolved a different production chunk")
        status = self._status()
        qualification = self._qualification_path(first_chunk, status)
        self._validate_resolution(resolution_path, first_chunk, qualification)
        if worker.get("created_at") != _load_json(
            resolution_path, "worker-resolution receipt"
        ).get("created_at") or worker.get("valid_until") != _load_json(
            resolution_path, "worker-resolution receipt"
        ).get(
            "valid_until"
        ):
            raise SupervisorError("preflight worker-resolution timestamps differ")
        return receipt, resolution_path, sha256_file(path), status_sha, live_bindings

    def arm(self, preflight: Path, *, execute: bool) -> dict[str, Any]:
        self._require_execute(execute)
        self._require_legacy_production_scope("arming")
        preflight = _inside(
            self.authority.project_root,
            str(preflight),
            "preflight receipt",
            regular_file=True,
        )
        status = self._status()
        campaign = _mapping(status.get("campaign"), "ledger campaign")
        if campaign.get("state") != "disarmed":
            raise SupervisorError("arming requires a disarmed campaign")
        next_chunk = self._next_chunk(status)
        if (
            next_chunk is None
            or next_chunk.get("chunk_id") != self.authority.production_order[0]
        ):
            raise SupervisorError(
                "arming requires the exact first production chunk next"
            )
        try:
            (
                _,
                resolution_path,
                preflight_sha,
                status_sha,
                _,
            ) = self._validate_preflight(preflight)
            # Recompute every live binding again immediately before the atomic
            # compare-and-arm transition.  The work API compares status_sha
            # inside its BEGIN IMMEDIATE transaction.
            self._refresh_authority()
            (
                _,
                second_resolution,
                second_preflight_sha,
                second_status_sha,
                _,
            ) = self._validate_preflight(preflight)
            if (
                second_resolution != resolution_path
                or second_preflight_sha != preflight_sha
                or second_status_sha != status_sha
            ):
                raise SupervisorError("preflight bindings changed during arming")
            if (
                self.authority.production_root.exists()
                or self.authority.production_root.is_symlink()
            ):
                raise SupervisorError(
                    "production root appeared after the final preflight check"
                )
            self.work.arm_campaign(
                self.authority.ledger,
                expected_plan_sha256=self.authority.plan_sha256,
                expected_manifest_sha256=self.authority.manifest_sha256,
                expected_selected_population_sha256=self.authority.selected_population_sha256,
                expected_dispatch_sha256=self.authority.dispatch_sha256,
                expected_library_count=len(EXPECTED_LIBRARY_ORDER),
                expected_job_count=EXPECTED_CELLS,
                expected_chunk_count=len(self.authority.order),
                preflight_receipt_sha256=preflight_sha,
                expected_status_sha256=status_sha,
            )
        except BaseException as error:
            current = self._status()
            self.journal.record(
                "arm-rejected",
                current,
                {"reason": f"{type(error).__name__}: {error}"},
            )
            raise
        status = self._status()
        progress = self.journal.record(
            "armed",
            status,
            {
                "preflight": {
                    "path": _relative(preflight, self.authority.project_root),
                    "sha256": preflight_sha,
                },
                "first_production_worker_resolution": _file_reference(
                    resolution_path, self.authority.project_root
                ),
                "pre_arm_ledger_status_sha256": status_sha,
            },
        )
        return {"status": status, "progress": str(progress)}

    def production(self, *, execute: bool) -> dict[str, Any]:
        self._require_execute(execute)
        self._require_legacy_production_scope("production execution")
        status = self._status()
        if _mapping(status.get("campaign"), "ledger campaign").get("state") != "armed":
            raise SupervisorError("production requires an armed campaign")
        completed = self._advance_kind("production")
        try:
            status = self._status()
            if self._next_chunk(status) is not None:
                raise SupervisorError(
                    "production stopped before the fixed list was exhausted"
                )
            self.work.complete_campaign(self.authority.ledger)
            status = self._status()
            progress = self.journal.record(
                "campaign-complete",
                status,
                {
                    "completed_this_invocation": completed,
                    "total_cells": EXPECTED_CELLS,
                },
            )
        except BaseException as error:
            reason = f"production completion stopped: {type(error).__name__}: {error}"
            after = self._transition_after_failure(
                "production", reason, owned_chunk_id=None
            )
            self.journal.record(
                "production-stopped",
                after,
                {"chunk_id": "campaign-completion", "reason": reason},
            )
            raise
        return {"completed": completed, "status": status, "progress": str(progress)}

    def disarm(self, reason: str, *, execute: bool) -> dict[str, Any]:
        self._require_execute(execute)
        reason = _string(reason, "disarm reason")
        self.work.disarm_campaign(self.authority.ledger, reason)
        status = self._status()
        progress = self.journal.record(
            "disarmed", status, {"reason": reason, "mutation_authorized": True}
        )
        return {"status": status, "progress": str(progress)}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="read authority-bound ledger status")
    for name in ("init", "canaries", "production"):
        command = commands.add_parser(name)
        command.add_argument("--execute", action="store_true")
    arm = commands.add_parser("arm")
    arm.add_argument("--preflight", type=Path, required=True)
    arm.add_argument("--execute", action="store_true")
    disarm = commands.add_parser("disarm")
    disarm.add_argument("--reason", required=True)
    disarm.add_argument("--execute", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        authority = load_authority(
            arguments.project_root, arguments.plan, arguments.manifest
        )
        supervisor = CampaignSupervisor(authority)
        if arguments.command in {"arm", "production"}:
            # Reject before taking the runtime lock or opening mutable state.
            supervisor._require_legacy_production_scope(arguments.command)
        if arguments.command == "status":
            result = supervisor.status()
        else:
            if not arguments.execute:
                raise SupervisorError("refusing mutation without explicit --execute")
            with CampaignRuntimeLock(authority):
                if arguments.command == "init":
                    result = supervisor.init(execute=True)
                elif arguments.command == "canaries":
                    result = supervisor.canaries(execute=True)
                elif arguments.command == "arm":
                    result = supervisor.arm(arguments.preflight, execute=True)
                elif arguments.command == "production":
                    result = supervisor.production(execute=True)
                elif arguments.command == "disarm":
                    result = supervisor.disarm(arguments.reason, execute=True)
                else:  # pragma: no cover - argparse owns the command set.
                    raise SupervisorError(f"unsupported command: {arguments.command}")
    except (OSError, SupervisorError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
