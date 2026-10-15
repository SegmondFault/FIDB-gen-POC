"""Durable coordinator CLI for fresh-from-sealed-object BSim capture.

This is deliberately a workload sibling of :mod:`fidb_poc.queue_cli`, not a
second state machine.  It reuses ``QueueConfig`` and ``Coordinator`` while
keeping the execution boundary different: a BSim lease invokes only the
digest-pinned fresh capture driver, validates its output independently, and
publishes a portable evidence set.  In particular, this worker never invokes
the ordinary FID cell runner and never admits or chains a successor batch.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any, Iterator, Mapping, Sequence

from .bsim_admission import (
    BSimAdmissionError,
    assert_no_chain,
    build_arm_receipt,
    build_library_admission,
    ensure_arm_receipt,
    ensure_allocation_generation,
    ensure_library_admission,
    load_json as load_admission_json,
    validate_arm_receipt,
    validate_library_admission,
)
from .bsim_c10_preflight import validate_preflight_receipt
from .bsim_c10_resources import RECEIPT_SCHEMA, validate_resolution_receipt
from .bsim_capture_contract import (
    FreshWorkRetentionError,
    require_fresh_work_retention,
)
from .bsim_capture_verify import verify_capture_output
from .bsim_collision_index import BSimCollisionIndex
from .bsim_evidence import project_tree_snapshot, sha256_file
from .bsim_queue import (
    BSimPreflightAuthority,
    CELL_KIND,
    EXECUTOR,
    BSimQueueError,
    load_bsim_manifest,
    preflight_bsim_cell,
    prepare_bsim_preflight_authority,
    resolve_bsim_plan,
    validate_bsim_campaign_identity,
)
from .coordinator import Coordinator, CoordinatorError, LeaseConflictError
from .coordinator_config import QueueConfig
from .queue_cli import (
    QueueCliError,
    _Heartbeat,
    _events,
    _existing_state,
    _fsync_directory_chains,
    _fsync_regular_file,
    _inside_project,
    _pause,
    _preflight,
    _print_json,
    _project_root,
    _reconfigure_runtime,
    _requeue_failed,
    _requeue_interrupted,
    _requeue_interrupted_set,
    _resume,
    _status,
)

DEFAULT_QUEUE = Path("bsim/backfill-c10-fresh-v11.queue.toml")
DEFAULT_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v11/coordinator.sqlite3"
)
CELL_SEAL_SCHEMA = "fidb-bsim-cell-seal/v1"
CATALOGUE_ENTRY_SCHEMA = "fidb-bsim-portable-catalogue-entry/v1"
JOB_RESULT_SCHEMA = "fidb-bsim-coordinator-job-result/v1"
INDEPENDENT_VERIFICATION_SCHEMA = "fidb-bsim-independent-capture-verification/v1"
CAPTURE_RESULT_SCHEMA = "fidb-bsim-project-capture-result/v1"
CAPTURE_METHOD = "fresh-sealed-object-import/v1"
MAX_BSIM_WORKERS = 10
PRODUCTION_EXECUTION_ENABLED = True
PRODUCTION_EXECUTION_BLOCKER = None
RECOVERY_MUTATIONS_ENABLED = False
RECOVERY_MUTATIONS_BLOCKER = (
    "BSim recovery mutations require a fresh reviewed recovery admission; pause, "
    "status, events, doctor, disarm-for-recovery and atomic expired-lease stop "
    "remain available"
)
_PRODUCTION_FORWARD_COMMANDS = frozenset(
    {
        "resume",
        "reconfigure-runtime",
        "requeue-failed",
        "requeue-interrupted",
        "requeue-interrupted-set",
    }
)
_WORKER_CODE_PATHS = {
    "coordinator_module": "src/fidb_poc/coordinator.py",
    "coordinator_config_module": "src/fidb_poc/coordinator_config.py",
    "plan_request_module": "src/fidb_poc/plan_request.py",
    "bsim_queue_module": "src/fidb_poc/bsim_queue.py",
    "bsim_queue_cli_module": "src/fidb_poc/bsim_queue_cli.py",
    "bsim_admission_module": "src/fidb_poc/bsim_admission.py",
    "bsim_preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
    "evidence_module": "src/fidb_poc/bsim_evidence.py",
    "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
    "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
    "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
    "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
    "queue_service_module": "src/fidb_poc/queue_cli.py",
    "operations_policy_module": "src/fidb_poc/operations_policy.py",
    "pipeline_module": "src/fidb_poc/pipeline.py",
    "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
}
_LOWER_HEX = frozenset("0123456789abcdef")


class BSimQueueCliError(QueueCliError):
    """A BSim queue operation could not satisfy its evidence gates."""


class BSimCaptureProcessError(BSimQueueCliError):
    """The isolated capture process failed or exceeded its outer timeout."""


@dataclass(frozen=True)
class WorkerAllocation:
    receipt_path: Path
    receipt_sha256: str
    receipt: dict[str, Any]
    resolved_workers: int
    worker_ordinal: int
    chunk: dict[str, Any]
    batch_id: str
    queue_path: Path
    queue_sha256: str
    manifest_path: Path
    manifest_sha256: str
    plan_path: Path
    plan_sha256: str
    plan: dict[str, Any]
    queued_cells: tuple[dict[str, Any], ...]
    executor_code_identity: dict[str, dict[str, object]]
    capture_driver: Path
    capture_driver_sha256: str
    capture_timeout_seconds: int
    outer_timeout_seconds: int
    termination_grace_seconds: int
    runtime_root: Path
    production_root: Path
    prune_work_after_pass: bool
    admission_id: str = ""
    admission_receipt_path: Path | None = None
    allocation_generation_id: str = ""
    allocation_generation_path: Path | None = None


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _canonical_sha256(value: object) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _portable_catalogue_entry(core: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministic, separately addressable portable-bundle entry."""

    document = dict(core)
    if "entry_sha256" in document:
        raise BSimQueueCliError("catalogue core cannot supply its own digest")
    return {
        **document,
        "entry_sha256": hashlib.sha256(
            b"fidb-bsim-portable-catalogue-entry\x00v1\x00" + _canonical_bytes(document)
        ).hexdigest(),
    }


def _sha(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _LOWER_HEX for character in value)
    ):
        raise BSimQueueCliError(f"{label} must be a lowercase SHA-256")
    return value


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise BSimQueueCliError(f"{label} must be a positive integer")
    return value


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BSimQueueCliError(f"{label} must be an object")
    return dict(value)


def _capture_work_retention(
    capture: Mapping[str, Any], capture_output: Path
) -> dict[str, Any]:
    """Apply the shared fresh-work retention gate at publication boundaries."""

    try:
        return require_fresh_work_retention(capture.get("work_cleanup"), capture_output)
    except FreshWorkRetentionError as error:
        raise BSimQueueCliError(str(error)) from error


def _load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise BSimQueueCliError(f"{label} is unavailable or unsafe: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimQueueCliError(f"{label} is unreadable: {path}") from error
    return _mapping(value, label)


def _load_plan(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise BSimQueueCliError(f"generated BSim plan is unavailable: {path}")
    try:
        plan = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BSimQueueCliError(f"generated BSim plan is unreadable: {path}") from error
    if (
        plan.get("schema_version") != "fidb-bsim-backfill-plan/v2"
        or plan.get("state") != "approved-disarmed"
        or plan.get("portable_signatures_only") is not True
        or plan.get("postgresql_materialization") is not False
    ):
        raise BSimQueueCliError(
            "worker requires an approved-disarmed portable-only BSim v2 plan"
        )
    sealed = _mapping(plan.get("sealed_inputs"), "plan sealed_inputs")
    if sealed.get("mode") != "fresh-sealed-object-import":
        raise BSimQueueCliError("plan does not require fresh sealed-object import")
    return plan


def _safe_project_path(
    root: Path,
    value: object,
    label: str,
    *,
    file: bool = False,
) -> Path:
    if not isinstance(value, str) or not value:
        raise BSimQueueCliError(f"{label} must be a non-empty path")
    fragment = Path(value)
    if fragment.is_absolute() or ".." in fragment.parts:
        raise BSimQueueCliError(f"{label} must be project-relative")
    candidate = root / fragment
    path = candidate.resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise BSimQueueCliError(f"{label} escapes the project root") from error
    if candidate.is_symlink() or (file and (not path.is_file() or path.is_symlink())):
        raise BSimQueueCliError(f"{label} is unavailable or unsafe: {candidate}")
    return path


def _validate_executor_code_identity(
    root: Path, execution: Mapping[str, Any]
) -> dict[str, dict[str, object]]:
    """Rehash every Python module in the coordinator-worker trust boundary."""

    identities: dict[str, dict[str, object]] = {}
    for key, expected_relative in _WORKER_CODE_PATHS.items():
        path = _safe_project_path(
            root, execution.get(key), f"{key} execution module", file=True
        )
        expected_path = (root / expected_relative).resolve()
        if path != expected_path:
            raise BSimQueueCliError(
                f"{key} does not select the supported BSim execution module"
            )
        expected_sha256 = _sha(
            execution.get(f"{key}_sha256"), f"{key} execution digest"
        )
        observed_sha256 = sha256_file(path)
        if observed_sha256 != expected_sha256:
            raise BSimQueueCliError(f"{key} differs from generated authority")
        identities[key] = {
            "path": expected_relative,
            "bytes": path.stat().st_size,
            "sha256": observed_sha256,
        }
    return identities


def _relative_identity(path: Path, root: Path) -> dict[str, object]:
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as error:
        raise BSimQueueCliError(
            f"evidence path escapes the project root: {path}"
        ) from error
    if not resolved.is_file() or resolved.is_symlink():
        raise BSimQueueCliError(f"evidence file is unavailable or unsafe: {path}")
    return {
        "path": relative.as_posix(),
        "bytes": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def _referenced_file(
    reference: object,
    root: Path,
    label: str,
    *,
    expected: Path | None = None,
) -> Path:
    value = _mapping(reference, label)
    spelling = value.get("path")
    if not isinstance(spelling, str) or not spelling:
        raise BSimQueueCliError(f"{label} lacks a path")
    candidate = Path(spelling)
    path = (candidate if candidate.is_absolute() else root / candidate).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise BSimQueueCliError(f"{label} escapes the project root") from error
    if expected is not None and path != expected.resolve():
        raise BSimQueueCliError(f"{label} differs from its expected path")
    if not path.is_file() or path.is_symlink():
        raise BSimQueueCliError(f"{label} is unavailable or unsafe: {path}")
    digest = _sha(value.get("sha256"), f"{label} SHA-256")
    size = value.get("bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise BSimQueueCliError(f"{label} has an invalid byte count")
    if path.stat().st_size != size or sha256_file(path) != digest:
        raise BSimQueueCliError(f"{label} file identity changed")
    return path


def _common_parser(*, queue: bool) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    if queue:
        parser.add_argument("--queue", type=Path, default=DEFAULT_QUEUE)
    return parser


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        prog="fidb-poc bsim-queue",
        description=(
            "Coordinate fresh sealed-object BSim capture without using retained "
            "projects as generation authority."
        ),
    )
    commands = result.add_subparsers(dest="command", required=True)

    sync = commands.add_parser("sync", parents=[_common_parser(queue=True)])
    sync.add_argument("--full", action="store_true")

    arm = commands.add_parser("arm", parents=[_common_parser(queue=True)])
    arm.add_argument("--expected-sync-generation", required=True, type=int)
    arm.add_argument("--expected-active-jobs", required=True, type=int)
    arm.add_argument("--expected-queue-sha256", required=True)
    arm.add_argument("--expected-manifest-sha256", required=True)
    arm.add_argument("--predecessor-queue", required=True, type=Path)
    arm.add_argument("--expected-predecessor-queue-sha256", required=True)
    arm.add_argument("--prearm-receipt", required=True, type=Path)
    arm.add_argument(
        "--arm-receipt",
        type=Path,
        help=(
            "optional exact output path; when omitted the content-addressed "
            "arm path under the materialized runtime root is used"
        ),
    )

    status = commands.add_parser("status", parents=[_common_parser(queue=False)])
    status.add_argument("--full", action="store_true")
    events = commands.add_parser("events", parents=[_common_parser(queue=False)])
    events.add_argument("--after", type=int, default=0)
    pause = commands.add_parser("pause", parents=[_common_parser(queue=False)])
    pause.add_argument("--reason", default="operator request")
    commands.add_parser("resume", parents=[_common_parser(queue=False)])

    reconfigure = commands.add_parser(
        "reconfigure-runtime", parents=[_common_parser(queue=True)]
    )
    reconfigure.add_argument("--expected-sync-generation", required=True, type=int)
    reconfigure.add_argument("--expected-active-jobs", required=True, type=int)
    reconfigure.add_argument("--reason", required=True)
    disarm = commands.add_parser(
        "disarm-for-recovery", parents=[_common_parser(queue=True)]
    )
    disarm.add_argument("--expected-queue-sha256", required=True)
    disarm.add_argument("--predecessor-queue", required=True, type=Path)
    disarm.add_argument("--expected-predecessor-queue-sha256", required=True)
    disarm.add_argument("--expected-sync-generation", required=True, type=int)
    disarm.add_argument("--expected-active-jobs", required=True, type=int)
    disarm.add_argument("--expected-live-jobs", required=True, type=int)
    disarm.add_argument("--reason", required=True)

    failed = commands.add_parser(
        "requeue-failed", parents=[_common_parser(queue=False)]
    )
    failed.add_argument("--batch", required=True)
    failed.add_argument("--expected-count", required=True, type=int)
    failed.add_argument("--reason", required=True)
    interrupted = commands.add_parser(
        "requeue-interrupted", parents=[_common_parser(queue=False)]
    )
    interrupted.add_argument("--batch", required=True)
    interrupted.add_argument("--expected-count", required=True, type=int)
    interrupted.add_argument("--reason", required=True)
    interrupted_set = commands.add_parser(
        "requeue-interrupted-set", parents=[_common_parser(queue=False)]
    )
    interrupted_set.add_argument("--scope", action="append", required=True)
    interrupted_set.add_argument("--reason", required=True)
    recover = commands.add_parser(
        "recover-expired", parents=[_common_parser(queue=False)]
    )
    recover.add_argument("--expected-count", required=True, type=int)
    recover.add_argument("--reason", required=True)

    commands.add_parser("preflight", parents=[_common_parser(queue=True)])
    resolution = commands.add_parser(
        "resolve-preflight", parents=[_common_parser(queue=False)]
    )
    resolution.add_argument("--batch", action="append", dest="batches")
    doctor = commands.add_parser("doctor", parents=[_common_parser(queue=False)])
    doctor.add_argument("--batch", action="append", dest="batches")
    doctor.add_argument("--include-inactive", action="store_true")
    doctor.add_argument("--history-limit", type=int, default=20)
    doctor.add_argument("--services", action="store_true")

    start = commands.add_parser("start-block", parents=[_common_parser(queue=True)])
    start.add_argument("--batch", required=True)
    start.add_argument("--expected-sync-generation", required=True, type=int)
    start.add_argument("--expected-active-jobs", required=True, type=int)
    start.add_argument("--arm-receipt", required=True, type=Path)
    start.add_argument(
        "--admission-receipt",
        type=Path,
        help=(
            "optional exact output path; when omitted the content-addressed "
            "admission path under the materialized runtime root is used"
        ),
    )

    worker = commands.add_parser("run", parents=[_common_parser(queue=True)])
    worker.add_argument("--worker-id", required=True)
    worker.add_argument("--worker-ordinal", required=True, type=int)
    worker.add_argument("--worker-allocation", required=True, type=Path)
    worker.add_argument("--chunk-id", required=True)
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--use-synced-queue", action="store_true")
    worker.add_argument(
        "--java-home", type=Path, default=Path("/usr/lib/jvm/java-21-openjdk")
    )
    worker.add_argument(
        "--java-tool-options",
        default="-Xms256m -Xmx4g -XX:ActiveProcessorCount=4",
    )
    worker.add_argument("--vm-arg", action="append", default=[])
    return result


def _paths(
    arguments: argparse.Namespace, *, require_queue: bool
) -> tuple[Path, Path, Path | None]:
    root = _project_root(arguments.project_root)
    state = _inside_project(arguments.state, root, "BSim coordinator state")
    queue_path = None
    if require_queue:
        queue_path = _inside_project(arguments.queue, root, "BSim queue authority")
        if not queue_path.is_file() or queue_path.is_symlink():
            raise BSimQueueCliError(
                f"BSim queue authority is unavailable or unsafe: {queue_path}"
            )
    return root, state, queue_path


def _active_jobs(status: Mapping[str, Any]) -> int:
    counts = _mapping(status.get("counts"), "coordinator counts")
    if any(
        isinstance(value, bool) or not isinstance(value, int)
        for value in counts.values()
    ):
        raise BSimQueueCliError("coordinator returned invalid state counts")
    return sum(int(value) for value in counts.values())


def _assert_synced(
    status: Mapping[str, Any],
    config: QueueConfig,
    *,
    expected_generation: int,
    expected_jobs: int,
) -> None:
    if expected_generation < 1 or expected_jobs < 1:
        raise BSimQueueCliError("synchronization expectations must be positive")
    mismatches = []
    if status.get("sync_generation") != expected_generation:
        mismatches.append(
            f"generation {status.get('sync_generation')} != {expected_generation}"
        )
    actual_jobs = _active_jobs(status)
    if actual_jobs != expected_jobs:
        mismatches.append(f"active jobs {actual_jobs} != {expected_jobs}")
    if status.get("config_name") != config.name:
        mismatches.append("queue name differs from synchronized authority")
    configured_path = status.get("config_path")
    if (
        not isinstance(configured_path, str)
        or Path(configured_path).resolve() != config.source_path
    ):
        mismatches.append("queue path differs from synchronized authority")
    if mismatches:
        raise BSimQueueCliError(
            "synchronized queue guard failed: " + "; ".join(mismatches)
        )


def _queue_contract(config: QueueConfig) -> dict[str, Any]:
    """Return the immutable queue contract, excluding arm state and path."""

    return {
        "name": config.name,
        "batch_order": list(config.batch_order),
        "max_workers": config.max_workers,
        "poll_seconds": config.poll_seconds,
        "lease_seconds": config.lease_seconds,
        "max_attempts": config.max_attempts,
        "retry_backoff_seconds": config.retry_backoff_seconds,
        "retry_backoff_max_seconds": config.retry_backoff_max_seconds,
        "authority_failure_threshold": config.authority_failure_threshold,
        "operations": config.operations.document(),
        "batches": [
            {
                "id": batch.id,
                "name": batch.name,
                "plan_path": batch.plan_path,
                "matrices": list(batch.matrices) if batch.matrices else None,
                "plan_sha256": batch.plan_sha256,
                "queue_digest": batch.queue_digest,
                "executions": batch.executions,
            }
            for batch in config.batches
        ],
    }


def _config_authority(
    root: Path,
    config: QueueConfig,
    *,
    state: Path | None = None,
) -> tuple[Path, dict[str, Any], Path, dict[str, Any], Path]:
    """Resolve the one closed manifest/plan/runtime shared by every batch."""

    assert_no_chain(config)
    manifest_paths = {batch.plan.resolve() for batch in config.batches}
    if len(manifest_paths) != 1:
        raise BSimQueueCliError("C10 queue does not bind one materialized manifest")
    manifest_path = next(iter(manifest_paths))
    manifest = load_bsim_manifest(manifest_path, root)
    plan_reference = _mapping(manifest.get("plan"), "manifest plan")
    plan_path = _safe_project_path(
        root, plan_reference.get("path"), "generated plan", file=True
    )
    if sha256_file(plan_path) != _sha(
        plan_reference.get("sha256"), "generated plan digest"
    ):
        raise BSimQueueCliError("generated plan changed")
    plan = _load_plan(plan_path)
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    _campaign_id, runtime_root = validate_bsim_campaign_identity(
        manifest, plan, root, queue_name=config.name
    )
    expected_manifest = _safe_project_path(
        root,
        outputs.get("materialized_manifest"),
        "declared materialized manifest",
        file=True,
    )
    if manifest_path != expected_manifest:
        raise BSimQueueCliError("queue manifest path differs from the generated plan")
    queue_key = "armed_queue_authority" if config.armed else "queue_authority"
    expected_queue = _safe_project_path(
        root, outputs.get(queue_key), f"plan {queue_key}", file=True
    )
    if config.source_path != expected_queue:
        raise BSimQueueCliError("queue path differs from the generated plan authority")
    if state is not None:
        expected_state = _safe_project_path(
            root, outputs.get("coordinator_database"), "plan coordinator database"
        )
        if state.resolve() != expected_state:
            raise BSimQueueCliError(
                "coordinator state path differs from the generated plan"
            )
    return manifest_path, manifest, plan_path, plan, runtime_root


def _preflight_ledger_paths(
    root: Path, plan: Mapping[str, Any]
) -> tuple[Path, Path, Path]:
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    execution = _mapping(plan.get("execution"), "plan execution")
    return (
        _safe_project_path(
            root, outputs.get("work_ledger"), "qualification ledger", file=True
        ),
        _safe_project_path(
            root,
            execution.get("historical_c53_work_ledger"),
            "historical C53 ledger",
            file=True,
        ),
        _safe_project_path(
            root, execution.get("main_fid_work_ledger"), "main FID ledger", file=True
        ),
    )


def _disarmed_queue_for_plan(root: Path, plan: Mapping[str, Any]) -> Path:
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    return _safe_project_path(
        root,
        outputs.get("queue_authority"),
        "disarmed predecessor queue",
        file=True,
    )


def _production_chunk_for_batch(
    manifest: Mapping[str, Any], batch_id: str
) -> dict[str, Any]:
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    rows = chunks.get("production_chunks")
    if not isinstance(rows, list):
        raise BSimQueueCliError("manifest lacks production chunks")
    matches = [
        dict(row)
        for row in rows
        if isinstance(row, dict) and f"c10-{row.get('library_id')}" == batch_id
    ]
    if len(matches) != 1 or matches[0].get("cell_count") != 222:
        raise BSimQueueCliError("batch does not map to one exact 222-cell chunk")
    return matches[0]


def _sync(arguments: argparse.Namespace) -> int:
    root, state, queue_path = _paths(arguments, require_queue=True)
    assert queue_path is not None
    config = QueueConfig.load(queue_path, root)
    if config.armed:
        raise BSimQueueCliError(
            "armed BSim authority requires the guarded 'arm' command"
        )
    _config_authority(root, config, state=state)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        snapshot = coordinator.sync_queue(
            config, actor="operator:bsim-sync", plan_resolver=resolve_bsim_plan
        )
        _print_json(snapshot if arguments.full else coordinator.status())
    return 0


def _require_production_execution_enabled() -> None:
    if not PRODUCTION_EXECUTION_ENABLED:
        raise BSimQueueCliError(str(PRODUCTION_EXECUTION_BLOCKER))


def _require_recovery_mutations_enabled() -> None:
    if not RECOVERY_MUTATIONS_ENABLED:
        raise BSimQueueCliError(RECOVERY_MUTATIONS_BLOCKER)


def _bsim_disarm_for_recovery(arguments: argparse.Namespace) -> int:
    """Bind the disarmed predecessor to the armed queue's durable path.

    BSim arm uses a separate ``armed.queue.toml`` authority, so the generic
    recovery transition cannot directly load the disarmed predecessor: its
    source path differs from the path recorded by the armed sync.  Verify both
    immutable queue files and their identical contract, then present the
    disarmed predecessor under the already-synchronized path for the one
    guarded coordinator transition.
    """

    root, state, queue_path = _paths(arguments, require_queue=True)
    assert queue_path is not None
    _existing_state(state)
    armed = QueueConfig.load(queue_path, root)
    if not armed.armed:
        raise BSimQueueCliError("recovery disarm requires the armed BSim queue")
    assert_no_chain(armed)
    expected_queue = _sha(
        arguments.expected_queue_sha256, "expected armed queue digest"
    )
    if sha256_file(queue_path) != expected_queue:
        raise BSimQueueCliError("armed BSim queue digest changed")

    predecessor_path = _inside_project(
        arguments.predecessor_queue, root, "disarmed predecessor queue"
    )
    if not predecessor_path.is_file() or predecessor_path.is_symlink():
        raise BSimQueueCliError("disarmed predecessor queue is unavailable")
    predecessor = QueueConfig.load(predecessor_path, root)
    if predecessor.armed or _queue_contract(predecessor) != _queue_contract(armed):
        raise BSimQueueCliError(
            "disarmed predecessor is not the exact contract of the armed queue"
        )
    expected_predecessor = _sha(
        arguments.expected_predecessor_queue_sha256,
        "expected predecessor queue digest",
    )
    if sha256_file(predecessor_path) != expected_predecessor:
        raise BSimQueueCliError("disarmed predecessor queue digest changed")

    _config_authority(root, armed, state=state)
    _config_authority(root, predecessor, state=state)
    recovery_config = replace(predecessor, source_path=armed.source_path)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        document = coordinator.disarm_for_recovery(
            recovery_config,
            expected_sync_generation=arguments.expected_sync_generation,
            expected_active_jobs=arguments.expected_active_jobs,
            expected_live_jobs=arguments.expected_live_jobs,
            reason=arguments.reason,
            actor="operator:bsim-recovery",
        )
        _print_json(document)
    return 0


def _validate_arm_transition_receipt(
    *,
    root: Path,
    receipt_path: Path,
    state: Path,
    queue: Path,
    predecessor_queue: Path,
    plan: Path,
    manifest: Path,
    preflight: Path,
    config: QueueConfig,
    status: Mapping[str, Any],
    source_sync_generation: int,
) -> dict[str, Any]:
    """Validate an arm receipt against both durable and requested transition state."""

    receipt = validate_arm_receipt(
        root=root,
        receipt_path=receipt_path,
        state=state,
        queue=queue,
        predecessor_queue=predecessor_queue,
        plan=plan,
        manifest=manifest,
        config=config,
        status=status,
    )
    if (
        receipt.get("preflight") != _relative_identity(preflight, root)
        or receipt.get("source_sync_generation") != source_sync_generation
        or receipt.get("armed_sync_generation") != source_sync_generation + 1
    ):
        raise BSimQueueCliError(
            "arm receipt differs from the requested guarded transition"
        )
    return receipt


def _arm(arguments: argparse.Namespace) -> int:
    _require_production_execution_enabled()
    root, state, queue_path = _paths(arguments, require_queue=True)
    assert queue_path is not None
    _existing_state(state)
    config = QueueConfig.load(queue_path, root)
    if not config.armed:
        raise BSimQueueCliError("reviewed BSim queue authority is not armed=true")
    assert_no_chain(config)
    predecessor_path = _inside_project(
        arguments.predecessor_queue, root, "disarmed predecessor queue"
    )
    if not predecessor_path.is_file() or predecessor_path.is_symlink():
        raise BSimQueueCliError("disarmed predecessor queue is unavailable")
    predecessor = QueueConfig.load(predecessor_path, root)
    if predecessor.armed or _queue_contract(predecessor) != _queue_contract(config):
        raise BSimQueueCliError(
            "armed queue is not the exact successor of its disarmed predecessor"
        )
    expected_predecessor = _sha(
        arguments.expected_predecessor_queue_sha256,
        "expected predecessor queue digest",
    )
    if sha256_file(predecessor_path) != expected_predecessor:
        raise BSimQueueCliError("disarmed predecessor queue digest changed")
    expected_queue = _sha(arguments.expected_queue_sha256, "expected queue digest")
    if sha256_file(queue_path) != expected_queue:
        raise BSimQueueCliError("reviewed BSim queue digest changed")
    expected_manifest = _sha(
        arguments.expected_manifest_sha256, "expected manifest digest"
    )
    if any(sha256_file(batch.plan) != expected_manifest for batch in config.batches):
        raise BSimQueueCliError(
            "BSim queue batches do not all bind the expected materialized manifest"
        )
    _config_authority(root, predecessor, state=state)
    manifest_path, _manifest, plan_path, plan, runtime_root = _config_authority(
        root, config, state=state
    )
    if sha256_file(manifest_path) != expected_manifest:
        raise BSimQueueCliError("materialized manifest digest changed")
    prearm_path = _inside_project(arguments.prearm_receipt, root, "prearm receipt")
    arm_receipt = build_arm_receipt(
        root=root,
        state=state,
        queue=queue_path,
        predecessor_queue=predecessor_path,
        plan=plan_path,
        manifest=manifest_path,
        preflight=prearm_path,
        config=config,
        source_sync_generation=arguments.expected_sync_generation,
        armed_sync_generation=arguments.expected_sync_generation + 1,
        expected_active_jobs=arguments.expected_active_jobs,
    )
    expected_arm_path = runtime_root / "admissions" / f"{arm_receipt['arm_id']}.json"
    arm_path = (
        expected_arm_path
        if arguments.arm_receipt is None
        else _inside_project(arguments.arm_receipt, root, "arm receipt")
    )
    if arm_path != expected_arm_path:
        raise BSimQueueCliError(f"arm receipt must use {expected_arm_path}")
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        before = coordinator.status()
        if before.get("armed") is True:
            _assert_synced(
                before,
                config,
                expected_generation=arguments.expected_sync_generation + 1,
                expected_jobs=arguments.expected_active_jobs,
            )
            receipt = _validate_arm_transition_receipt(
                root=root,
                receipt_path=arm_path,
                state=state,
                queue=queue_path,
                predecessor_queue=predecessor_path,
                plan=plan_path,
                manifest=manifest_path,
                preflight=prearm_path,
                config=config,
                status=before,
                source_sync_generation=arguments.expected_sync_generation,
            )
            if receipt != arm_receipt:
                raise BSimQueueCliError(
                    "arm receipt differs from the deterministic transition"
                )
            _print_json(
                {
                    "queue": before,
                    "arm_receipt": _relative_identity(arm_path, root),
                    "transition_reused": True,
                }
            )
            return 0
        _assert_synced(
            before,
            predecessor,
            expected_generation=arguments.expected_sync_generation,
            expected_jobs=arguments.expected_active_jobs,
        )
        c10_ledger, c53_ledger, fid_ledger = _preflight_ledger_paths(root, plan)
        validate_preflight_receipt(
            project_root=root,
            receipt_path=prearm_path,
            plan_path=plan_path,
            manifest_path=manifest_path,
            c10_ledger=c10_ledger,
            c53_ledger=c53_ledger,
            fid_ledger=fid_ledger,
        )
        intended_status = {
            "armed": True,
            "sync_generation": arguments.expected_sync_generation + 1,
            "counts": {"queued": arguments.expected_active_jobs},
        }
        receipt_reused = arm_path.exists() or arm_path.is_symlink()
        ensure_arm_receipt(arm_path, arm_receipt)
        _validate_arm_transition_receipt(
            root=root,
            receipt_path=arm_path,
            state=state,
            queue=queue_path,
            predecessor_queue=predecessor_path,
            plan=plan_path,
            manifest=manifest_path,
            preflight=prearm_path,
            config=config,
            status=intended_status,
            source_sync_generation=arguments.expected_sync_generation,
        )
        snapshot = coordinator.sync_queue(
            config,
            actor="operator:bsim-arm",
            plan_resolver=resolve_bsim_plan,
            expected_current_sync_generation=arguments.expected_sync_generation,
            expected_current_config_path=predecessor.source_path,
            expected_current_armed=False,
        )
        _validate_arm_transition_receipt(
            root=root,
            receipt_path=arm_path,
            state=state,
            queue=queue_path,
            predecessor_queue=predecessor_path,
            plan=plan_path,
            manifest=manifest_path,
            preflight=prearm_path,
            config=config,
            status=snapshot,
            source_sync_generation=arguments.expected_sync_generation,
        )
        _print_json(
            {
                "queue": snapshot,
                "arm_receipt": _relative_identity(arm_path, root),
                "transition_reused": False,
                "receipt_reused": receipt_reused,
            }
        )
    return 0


def _start_block(arguments: argparse.Namespace) -> int:
    _require_production_execution_enabled()
    root, state, queue_path = _paths(arguments, require_queue=True)
    assert queue_path is not None
    _existing_state(state)
    config = QueueConfig.load(queue_path, root)
    if not config.armed:
        raise BSimQueueCliError("reviewed BSim queue authority is not armed")
    assert_no_chain(config)
    manifest_path, manifest, plan_path, plan, runtime_root = _config_authority(
        root, config, state=state
    )
    predecessor_path = _disarmed_queue_for_plan(root, plan)
    arm_path = _inside_project(arguments.arm_receipt, root, "arm receipt")
    chunk = _production_chunk_for_batch(manifest, arguments.batch)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        status = coordinator.status()
        _assert_synced(
            status,
            config,
            expected_generation=arguments.expected_sync_generation,
            expected_jobs=arguments.expected_active_jobs,
        )
        if not status.get("armed"):
            raise BSimQueueCliError("coordinator has not been armed by guarded sync")
        validate_arm_receipt(
            root=root,
            receipt_path=arm_path,
            state=state,
            queue=queue_path,
            predecessor_queue=predecessor_path,
            plan=plan_path,
            manifest=manifest_path,
            config=config,
            status=status,
        )
        coordinator.finish_active_block_if_drained(
            actor="operator:bsim-start", expected_complete=222
        )
        admission = build_library_admission(
            root=root,
            arm_receipt=arm_path,
            batch_id=arguments.batch,
            chunk_id=str(chunk["chunk_id"]),
            sync_generation=arguments.expected_sync_generation,
            expected_batch_jobs=222,
        )
        expected_admission_path = (
            runtime_root / "admissions" / f"{admission['admission_id']}.json"
        )
        admission_path = (
            _inside_project(
                arguments.admission_receipt, root, "library admission receipt"
            )
            if arguments.admission_receipt is not None
            else expected_admission_path
        )
        if admission_path != expected_admission_path:
            raise BSimQueueCliError(
                f"library admission receipt must use {expected_admission_path}"
            )
        ensure_library_admission(admission_path, admission)
        block = coordinator.start_next_block(
            str(admission["admission_id"]),
            scheduled=False,
            expected_batch_id=arguments.batch,
            actor="operator:bsim-start",
        )
        if block is None or not block.get("active"):
            raise BSimQueueCliError("no exact BSim library block was admitted")
        if block.get("batch_id") != arguments.batch:
            raise BSimQueueCliError("coordinator admitted a different BSim library")
        if block.get("lookahead", {}).get("active"):  # type: ignore[union-attr]
            raise BSimQueueCliError("BSim admission unexpectedly has look-ahead work")
        validate_library_admission(
            root=root,
            receipt_path=admission_path,
            arm_receipt=arm_path,
            block=block,
            status=coordinator.status(),
            expected_chunk_id=str(chunk["chunk_id"]),
            expected_batch_jobs=222,
        )
        _print_json(
            {
                "block": block,
                "admission_receipt": _relative_identity(admission_path, root),
            }
        )
    return 0


def _resolution_preflight(arguments: argparse.Namespace) -> int:
    root, state, _ = _paths(arguments, require_queue=False)
    _existing_state(state)
    selected = tuple(arguments.batches) if arguments.batches else None
    with Coordinator(
        state, root, initialize_schema=False, expected_workload="bsim"
    ) as coordinator:
        rows = coordinator.resolution_inputs(selected)
    if not rows:
        raise BSimQueueCliError("resolution preflight selected no active jobs")
    try:
        authority = prepare_bsim_preflight_authority(
            tuple(row["cell"] for row in rows), root
        )
    except Exception as error:
        document = {
            "schema_version": "fidb-bsim-resolution-preflight/v1",
            "project_root": str(root),
            "selected_batches": list(selected) if selected else None,
            "summary": {
                "active_jobs": len(rows),
                "passed": 0,
                "failed": len(rows),
                "ready": False,
            },
            "batches": {},
            "failure_examples": [{"error": f"{type(error).__name__}: {error}"}],
        }
        _print_json(document)
        return 1
    passed = 0
    failures: list[dict[str, object]] = []
    by_batch: dict[str, dict[str, int]] = {}
    for row in rows:
        batch_id = str(row["batch_id"])
        summary = by_batch.setdefault(batch_id, {"total": 0, "passed": 0, "failed": 0})
        summary["total"] += 1
        try:
            preflight_bsim_cell(row["cell"], root, authority=authority)
        except Exception as error:
            summary["failed"] += 1
            if len(failures) < 20:
                failures.append(
                    {
                        "job_id": row["job_id"],
                        "batch_id": batch_id,
                        "cell_id": row["cell"].get("id"),
                        "error": f"{type(error).__name__}: {error}",
                    }
                )
        else:
            summary["passed"] += 1
            passed += 1
    document = {
        "schema_version": "fidb-bsim-resolution-preflight/v1",
        "project_root": str(root),
        "selected_batches": list(selected) if selected else None,
        "summary": {
            "active_jobs": len(rows),
            "passed": passed,
            "failed": len(rows) - passed,
            "ready": passed == len(rows),
        },
        "batches": by_batch,
        "failure_examples": failures,
    }
    _print_json(document)
    return 0 if passed == len(rows) else 1


def _recover_expired(arguments: argparse.Namespace) -> int:
    root, state, _ = _paths(arguments, require_queue=False)
    _existing_state(state)
    if arguments.expected_count < 0:
        raise BSimQueueCliError("expected recovery count cannot be negative")
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        # The coordinator transition is the only supported stale-lease mutation;
        # it fences generations and preserves every attempt/event row.
        recovered = coordinator.recover_expired(
            actor="operator:bsim-recovery",
            expected_count=arguments.expected_count,
            pause_reason=(
                f"BSim dispatch stopped while recovering expired leases: "
                f"{arguments.reason}"
            ),
        )
        _print_json(
            {
                "schema_version": "fidb-bsim-expired-recovery/v1",
                "recovered": recovered,
                "reason": arguments.reason,
                "queue": coordinator.status(),
            }
        )
    return 0


def _bsim_doctor(arguments: argparse.Namespace) -> int:
    if arguments.services:
        raise BSimQueueCliError(
            "BSim doctor does not infer service instances; use the documented "
            "read-only systemctl commands for fidb-bsim-worker@.service"
        )
    root, state, _ = _paths(arguments, require_queue=False)
    _existing_state(state)
    from .incident_report import compile_incident_report

    document = compile_incident_report(
        root,
        state,
        batches=tuple(arguments.batches) if arguments.batches else None,
        include_inactive=arguments.include_inactive,
        history_limit=arguments.history_limit,
        services=False,
        expected_workload="bsim",
    )
    document["schema_version"] = "fidb-bsim-queue-incident-report/v1"
    document["workload"] = "fresh-sealed-object-bsim"
    document["production_execution"] = {
        "enabled": PRODUCTION_EXECUTION_ENABLED,
        "blocker": (
            None if PRODUCTION_EXECUTION_ENABLED else PRODUCTION_EXECUTION_BLOCKER
        ),
    }
    repository_unit = root / "operations/fidb-bsim-worker@.service"
    installed_unit = Path.home() / ".config/systemd/user/fidb-bsim-worker@.service"

    def identity(path: Path) -> dict[str, object]:
        exists = path.is_file() and not path.is_symlink()
        return {
            "path": str(path),
            "exists": exists,
            "bytes": path.stat().st_size if exists else None,
            "sha256": sha256_file(path) if exists else None,
        }

    repository_identity = identity(repository_unit)
    installed_identity = identity(installed_unit)
    document["worker_unit"] = {
        "repository": repository_identity,
        "installed": installed_identity,
        "matches_repository": bool(
            repository_identity["sha256"] is not None
            and repository_identity["sha256"] == installed_identity["sha256"]
        ),
        "live_inspection_performed": False,
        "read_only_commands": {
            "status": "systemctl --user status 'fidb-bsim-worker@*.service'",
            "properties": (
                "systemctl --user show 'fidb-bsim-worker@*.service' "
                "--property=Id,ActiveState,SubState,TasksCurrent,TasksMax,"
                "MemoryCurrent,MemoryPeak"
            ),
            "journal": "journalctl --user -u 'fidb-bsim-worker@*.service' -n 200",
        },
    }
    state_argument = state.relative_to(root).as_posix()
    queue_document = _mapping(document.get("queue"), "incident queue")
    config_path = queue_document.get("config_path")
    if not isinstance(config_path, str) or not config_path:
        raise BSimQueueCliError("incident report lacks a synchronized queue path")
    synchronized_queue = _inside_project(
        Path(config_path), root, "synchronized BSim queue"
    )
    queue_argument = shlex.quote(synchronized_queue.relative_to(root).as_posix())
    state_argument = shlex.quote(state_argument)
    recovery = _mapping(document.get("recovery"), "incident recovery")
    for candidate in recovery.get("candidates", []):
        if isinstance(candidate, dict):
            candidate["command"] = (
                ".venv/bin/fidb-poc bsim-queue requeue-failed --project-root . "
                f"--state {state_argument} --batch {candidate['batch_id']} "
                f"--expected-count {candidate['failed_jobs']} "
                '--reason "REVIEWED_REPAIR_AND_CANARY"'
            )
    recovery["commands"] = {
        "status": (
            ".venv/bin/fidb-poc bsim-queue status --project-root . "
            f"--state {state_argument} --full"
        ),
        "authority": (
            ".venv/bin/fidb-poc bsim-queue resolve-preflight --project-root . "
            f"--state {state_argument}"
        ),
        "operations": (
            ".venv/bin/fidb-poc bsim-queue preflight --project-root . "
            f"--queue {queue_argument} --state {state_argument}"
        ),
        "pause": (
            ".venv/bin/fidb-poc bsim-queue pause --project-root . "
            f'--state {state_argument} --reason "incident review"'
        ),
        "events": (
            ".venv/bin/fidb-poc bsim-queue events --project-root . "
            f"--state {state_argument}"
        ),
    }
    document["recovery"] = recovery
    _print_json(document)
    return 0


def _production_chunk(manifest: Mapping[str, Any], chunk_id: str) -> dict[str, Any]:
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    rows = chunks.get("production_chunks")
    if not isinstance(rows, list):
        raise BSimQueueCliError("manifest lacks production chunks")
    matches = [
        dict(row)
        for row in rows
        if isinstance(row, dict) and row.get("chunk_id") == chunk_id
    ]
    if len(matches) != 1 or matches[0].get("kind") != "production":
        raise BSimQueueCliError(
            "worker allocation does not select one production chunk"
        )
    return matches[0]


def _validate_worker_allocation(
    *,
    root: Path,
    config: QueueConfig,
    config_authority: tuple[Path, dict[str, Any], Path, dict[str, Any], Path],
    coordinator: Coordinator,
    block: Mapping[str, Any],
    receipt_path: Path,
    chunk_id: str,
    worker_ordinal: int,
) -> WorkerAllocation:
    """Validate the short-lived receipt immediately before the claim session."""

    if config.max_workers > MAX_BSIM_WORKERS:
        raise BSimQueueCliError("BSim queue exceeds the conservative ten-worker cap")
    if worker_ordinal < 1:
        raise BSimQueueCliError("worker ordinal must be positive")
    if not block.get("active") or not isinstance(block.get("batch_id"), str):
        raise BSimQueueCliError("run requires one explicitly admitted library block")
    batch_id = str(block["batch_id"])
    lookahead = block.get("lookahead")
    if isinstance(lookahead, dict) and lookahead.get("active"):
        raise BSimQueueCliError("BSim worker refuses a look-ahead admission")
    if block.get("tails") not in (None, []):
        raise BSimQueueCliError("BSim worker refuses a multi-batch draining frontier")
    if block.get("claim_batch_ids") != [batch_id]:
        raise BSimQueueCliError("BSim claim frontier is not exactly one library")

    rows = coordinator.resolution_inputs((batch_id,))
    if not rows:
        raise BSimQueueCliError("admitted BSim library contains no active cells")
    queued_cells = tuple(_mapping(row.get("cell"), "queued BSim cell") for row in rows)
    bsim_authorities = [
        _mapping(cell.get("bsim"), "queued cell BSim authority")
        for cell in queued_cells
    ]
    manifest_paths = {
        _safe_project_path(
            root, authority.get("manifest_path"), "queued cell manifest", file=True
        )
        for authority in bsim_authorities
    }
    manifest_digests = {
        _sha(authority.get("manifest_sha256"), "queued cell manifest digest")
        for authority in bsim_authorities
    }
    libraries = {
        str(_mapping(cell.get("library"), "queued cell library").get("id"))
        for cell in queued_cells
    }
    strata = {
        str(
            _mapping(cell.get("library"), "queued cell library").get(
                "workload_stratum_id"
            )
        )
        for cell in queued_cells
    }
    if len(manifest_paths) != 1 or len(manifest_digests) != 1:
        raise BSimQueueCliError("admitted library mixes BSim authorities")
    if len(libraries) != 1 or len(strata) != 1:
        raise BSimQueueCliError("admitted library mixes workload strata")
    manifest_path = next(iter(manifest_paths))
    expected_manifest_sha256 = next(iter(manifest_digests))
    (
        authority_manifest_path,
        manifest,
        plan_path,
        plan,
        _runtime_root,
    ) = config_authority
    if manifest_path != authority_manifest_path:
        raise BSimQueueCliError(
            "admitted library manifest differs from the queue authority"
        )
    if sha256_file(manifest_path) != expected_manifest_sha256:
        raise BSimQueueCliError("admitted BSim manifest changed")
    plan_reference = _mapping(manifest.get("plan"), "manifest plan")
    current_plan_path = _safe_project_path(
        root, plan_reference.get("path"), "generated BSim plan", file=True
    )
    if current_plan_path != plan_path:
        raise BSimQueueCliError(
            "admitted library plan differs from the queue authority"
        )
    if sha256_file(plan_path) != _sha(
        plan_reference.get("sha256"), "generated BSim plan digest"
    ):
        raise BSimQueueCliError("generated BSim plan changed")
    chunk = _production_chunk(manifest, chunk_id)
    source_ids = chunk.get("source_cell_ids")
    queued_ids = [str(cell.get("id")) for cell in queued_cells]
    if not isinstance(source_ids, list) or source_ids != queued_ids:
        raise BSimQueueCliError(
            "admitted cells do not exactly reproduce the production chunk order"
        )
    library_id = next(iter(libraries))
    stratum_id = next(iter(strata))
    if (
        chunk.get("library_id") != library_id
        or chunk.get("workload_stratum_id") != stratum_id
    ):
        raise BSimQueueCliError(
            "production chunk library/stratum differs from admission"
        )

    outputs = _mapping(plan.get("outputs"), "plan outputs")
    qualification_root = _safe_project_path(
        root, outputs.get("qualification_root"), "qualification root"
    )
    qualification_path = qualification_root / f"{stratum_id}.json"
    receipt_path = _inside_project(receipt_path, root, "worker-allocation receipt")
    receipt = _load_json(receipt_path, "worker-allocation receipt")
    if (
        receipt.get("schema_version") != RECEIPT_SCHEMA
        or receipt.get("status") != "pass"
        or receipt.get("blockers") != []
    ):
        raise BSimQueueCliError("worker-allocation receipt is not an unblocked pass")
    validated = validate_resolution_receipt(
        project_root=root,
        receipt=receipt,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
        now=datetime.now(UTC),
    )
    normalized_chunk = _mapping(validated.get("chunk"), "validated allocation chunk")
    if (
        normalized_chunk.get("kind") != "production"
        or normalized_chunk.get("chunk_id") != chunk_id
        or normalized_chunk.get("library_id") != library_id
        or normalized_chunk.get("workload_stratum_id") != stratum_id
        or normalized_chunk.get("source_cell_ids") != source_ids
    ):
        raise BSimQueueCliError(
            "worker allocation differs from the exact production chunk"
        )
    resolved_workers = _positive(
        validated.get("resolved_workers"), "resolved worker count"
    )
    if resolved_workers > MAX_BSIM_WORKERS or resolved_workers > config.max_workers:
        raise BSimQueueCliError("resolved workers exceed the BSim/queue ceiling")
    if worker_ordinal > resolved_workers:
        raise BSimQueueCliError("worker ordinal exceeds the resolved allocation")

    execution = _mapping(plan.get("execution"), "plan execution")
    executor_code_identity = _validate_executor_code_identity(root, execution)
    if (
        _positive(execution.get("hard_max_workers"), "plan hard worker cap")
        > MAX_BSIM_WORKERS
    ):
        raise BSimQueueCliError("generated plan exceeds the ten-worker safety cap")
    capture_timeout = _positive(
        execution.get("capture_stage_timeout_seconds"), "capture timeout"
    )
    outer_timeout = _positive(
        execution.get("outer_cell_timeout_seconds"), "outer cell timeout"
    )
    grace = _positive(execution.get("termination_grace_seconds"), "termination grace")
    if outer_timeout <= capture_timeout:
        raise BSimQueueCliError("outer cell timeout must exceed capture timeout")
    capture_driver = _safe_project_path(
        root, execution.get("capture_driver"), "fresh capture driver", file=True
    )
    expected_capture_driver = (root / "scripts/capture_bsim_objects.py").resolve()
    if capture_driver != expected_capture_driver:
        raise BSimQueueCliError("plan does not select the fresh sealed-object driver")
    capture_driver_sha = _sha(
        execution.get("capture_driver_sha256"), "capture-driver digest"
    )
    if sha256_file(capture_driver) != capture_driver_sha:
        raise BSimQueueCliError("fresh capture driver differs from generated authority")
    runtime_root = _safe_project_path(root, outputs.get("runtime_root"), "runtime root")
    production_root = _safe_project_path(
        root, outputs.get("production_root"), "production root"
    )
    try:
        production_root.relative_to(runtime_root)
    except ValueError as error:
        raise BSimQueueCliError("production output escapes the runtime root") from error
    retention = _mapping(plan.get("retention"), "plan retention")
    prune = retention.get("prune_disposable_copied_work_after_durable_pass_receipt")
    if not isinstance(prune, bool):
        raise BSimQueueCliError("plan lacks an exact capture retention decision")

    return WorkerAllocation(
        receipt_path=receipt_path,
        receipt_sha256=sha256_file(receipt_path),
        receipt=receipt,
        resolved_workers=resolved_workers,
        worker_ordinal=worker_ordinal,
        chunk=normalized_chunk,
        batch_id=batch_id,
        queue_path=config.source_path,
        queue_sha256=sha256_file(config.source_path),
        manifest_path=manifest_path,
        manifest_sha256=sha256_file(manifest_path),
        plan_path=plan_path,
        plan_sha256=sha256_file(plan_path),
        plan=plan,
        queued_cells=queued_cells,
        executor_code_identity=executor_code_identity,
        capture_driver=capture_driver,
        capture_driver_sha256=capture_driver_sha,
        capture_timeout_seconds=capture_timeout,
        outer_timeout_seconds=outer_timeout,
        termination_grace_seconds=grace,
        runtime_root=runtime_root,
        production_root=production_root,
        prune_work_after_pass=prune,
    )


def _bind_worker_admission(
    *,
    root: Path,
    state: Path,
    config: QueueConfig,
    coordinator: Coordinator,
    block: Mapping[str, Any],
    allocation: WorkerAllocation,
) -> WorkerAllocation:
    """Bind one worker to the durable arm, library and allocation generation."""

    status = coordinator.status()
    admission_id = block.get("admission_id")
    if not isinstance(admission_id, str) or not admission_id:
        raise BSimQueueCliError("active BSim block lacks a durable admission ID")
    admission_path = allocation.runtime_root / "admissions" / f"{admission_id}.json"
    admission_document = load_admission_json(
        admission_path, "library-admission receipt"
    )
    arm_reference = _mapping(
        admission_document.get("arm_receipt"), "library admission arm receipt"
    )
    arm_spelling = arm_reference.get("path")
    if not isinstance(arm_spelling, str) or not arm_spelling:
        raise BSimQueueCliError("library admission lacks an arm receipt path")
    arm_path = _safe_project_path(root, arm_spelling, "arm receipt", file=True)
    predecessor_path = _disarmed_queue_for_plan(root, allocation.plan)
    validate_arm_receipt(
        root=root,
        receipt_path=arm_path,
        state=state,
        queue=allocation.queue_path,
        predecessor_queue=predecessor_path,
        plan=allocation.plan_path,
        manifest=allocation.manifest_path,
        config=config,
        status=status,
    )
    admission = validate_library_admission(
        root=root,
        receipt_path=admission_path,
        arm_receipt=arm_path,
        block=block,
        status=status,
        expected_chunk_id=str(allocation.chunk["chunk_id"]),
        expected_batch_jobs=int(allocation.chunk["cell_count"]),
    )
    generation_id, generation_path = ensure_allocation_generation(
        root=root,
        runtime_root=allocation.runtime_root,
        admission=admission,
        queue_sha256=allocation.queue_sha256,
        plan_sha256=allocation.plan_sha256,
        manifest_sha256=allocation.manifest_sha256,
        resolved_workers=allocation.resolved_workers,
    )
    return replace(
        allocation,
        admission_id=admission_id,
        admission_receipt_path=admission_path,
        allocation_generation_id=generation_id,
        allocation_generation_path=generation_path,
    )


@contextmanager
def _worker_slot_lock(root: Path, allocation: WorkerAllocation) -> Iterator[None]:
    if not allocation.allocation_generation_id:
        raise BSimQueueCliError("worker lacks a global allocation generation")
    lock_root = (
        root
        / "var/fidb-bsim/coordinator-worker-slots"
        / (allocation.allocation_generation_id)
    )
    if lock_root.is_symlink():
        raise BSimQueueCliError("worker-slot lock root cannot be a symlink")
    lock_root.mkdir(parents=True, exist_ok=True)
    lock_path = lock_root / f"worker-{allocation.worker_ordinal:02d}.lock"
    descriptor = os.open(
        lock_path,
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BSimQueueCliError(
                "worker ordinal is already active for this allocation receipt"
            ) from error
        os.ftruncate(descriptor, 0)
        os.write(
            descriptor,
            _canonical_bytes(
                {
                    "receipt_sha256": allocation.receipt_sha256,
                    "allocation_generation_id": allocation.allocation_generation_id,
                    "admission_id": allocation.admission_id,
                    "worker_ordinal": allocation.worker_ordinal,
                    "pid": os.getpid(),
                }
            ),
        )
        os.fsync(descriptor)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _record_stage(
    coordinator: Coordinator,
    lease: Mapping[str, Any],
    stage: str,
    status: str,
    *,
    duration_ns: int | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    coordinator.record_stage(
        str(lease["job_id"]),
        str(lease["lease_token"]),
        int(lease["lease_generation"]),
        stage,
        status=status,
        duration_ns=duration_ns,
        details=dict(details or {}),
    )


@contextmanager
def _stage(
    coordinator: Coordinator,
    heartbeat: _Heartbeat,
    lease: Mapping[str, Any],
    stage: str,
) -> Iterator[dict[str, Any]]:
    started = time.monotonic_ns()
    _record_stage(coordinator, lease, stage, "started")
    details: dict[str, Any] = {}
    try:
        yield details
        heartbeat.check()
    except BaseException as error:
        elapsed = max(0, time.monotonic_ns() - started)
        _record_stage(
            coordinator,
            lease,
            stage,
            "failed",
            duration_ns=elapsed,
            details={"error": f"{type(error).__name__}: {error}", **details},
        )
        raise
    else:
        elapsed = max(0, time.monotonic_ns() - started)
        _record_stage(
            coordinator,
            lease,
            stage,
            "completed",
            duration_ns=elapsed,
            details=details,
        )


def _attempt_paths(
    root: Path, allocation: WorkerAllocation, lease: Mapping[str, Any]
) -> tuple[Path, Path, Path]:
    job_id = str(lease["job_id"])
    generation = _positive(lease["lease_generation"], "lease generation")
    if not job_id.startswith("job-") or len(job_id) != 68:
        raise BSimQueueCliError("coordinator returned an invalid job identity")
    evidence_parent = allocation.runtime_root / "coordinator-evidence" / job_id
    if evidence_parent.is_symlink():
        raise BSimQueueCliError("capture evidence parent cannot be a symlink")
    evidence_parent.mkdir(parents=True, exist_ok=True)
    attempt_root = evidence_parent / f"attempt-{generation}"
    if attempt_root.exists() or attempt_root.is_symlink():
        raise BSimQueueCliError(f"capture attempt already exists: {attempt_root}")
    attempt_root.mkdir()
    capture_output = attempt_root / "capture"

    publication_parent = (
        allocation.production_root
        / str(allocation.chunk["chunk_id"])
        / "coordinator-cells"
        / job_id
    )
    if publication_parent.is_symlink():
        raise BSimQueueCliError("publication parent cannot be a symlink")
    publication_parent.mkdir(parents=True, exist_ok=True)
    final = publication_parent / f"attempt-{generation}"
    if final.exists() or final.is_symlink():
        raise BSimQueueCliError(f"cell publication already exists: {final}")
    staging_parent = allocation.runtime_root / "coordinator-publication-staging"
    if staging_parent.is_symlink():
        raise BSimQueueCliError("publication staging root cannot be a symlink")
    staging_parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f"{job_id}-g{generation}-", dir=staging_parent)
    ).resolve()
    for path in (attempt_root, capture_output, staging, final):
        try:
            path.resolve().relative_to(root)
        except ValueError as error:
            raise BSimQueueCliError("attempt path escapes the project root") from error
    return attempt_root, capture_output, staging


def _capture_command(
    *,
    root: Path,
    allocation: WorkerAllocation,
    lease: Mapping[str, Any],
    checked: Mapping[str, Any],
    capture_output: Path,
    java_home: Path,
    java_tool_options: str,
    vm_arguments: Sequence[str],
) -> list[str]:
    inventory = _mapping(checked.get("object_inventory"), "sealed object inventory")
    command = [
        sys.executable,
        str(allocation.capture_driver),
        str(checked["cell_seal"]),
        str(capture_output),
        "--plan",
        str(allocation.plan_path),
        "--timeout-seconds",
        str(allocation.capture_timeout_seconds),
        "--expected-inventory-sha256",
        _sha(inventory.get("inventory_sha256"), "inventory digest"),
        "--expected-object-count",
        str(_positive(inventory.get("object_count"), "object count")),
        "--expected-object-bytes",
        str(_positive(inventory.get("object_bytes"), "object bytes")),
        "--project-name",
        f"fresh_{str(lease['job_id'])[4:20]}_g{lease['lease_generation']}",
        "--java-home",
        str(java_home),
        "--java-tool-options",
        java_tool_options,
        "--h2-round-trip",
    ]
    for argument in vm_arguments:
        command.append(f"--vm-arg={argument}")
    # Deliberately retain capture work.  BSim publication is not the FID
    # retention gate, and cleanup belongs to the reviewed retention workflow.
    comparison = checked.get("comparison_project")
    if isinstance(comparison, dict) and comparison.get("available") is True:
        parent = _safe_project_path(
            root,
            comparison.get("source_project_parent"),
            "retained comparison project parent",
        )
        name = comparison.get("project_name")
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise BSimQueueCliError("retained comparison project name is unsafe")
        pinned_snapshot = _mapping(
            comparison.get("project_tree_snapshot"),
            "retained comparison project-tree snapshot",
        )
        pinned_sha256 = _sha(
            comparison.get("project_tree_sha256"),
            "retained comparison project-tree digest",
        )
        if pinned_snapshot.get("sha256") != pinned_sha256:
            raise BSimQueueCliError(
                "retained comparison snapshot has conflicting digest bindings"
            )
        snapshot = project_tree_snapshot(parent, name)
        if snapshot != pinned_snapshot:
            raise BSimQueueCliError(
                "retained comparison project changed since plan materialization"
            )
        command.extend(
            [
                "--retained-project-parent",
                str(parent),
                "--retained-project-name",
                name,
                "--expected-retained-project-tree-sha256",
                pinned_sha256,
            ]
        )
    return command


def _run_capture_process(
    command: Sequence[str],
    *,
    attempt_root: Path,
    timeout_seconds: int,
    termination_grace_seconds: int,
) -> dict[str, object]:
    stdout_path = attempt_root / "capture-driver.stdout.log"
    stderr_path = attempt_root / "capture-driver.stderr.log"
    started = time.monotonic_ns()
    with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        timed_out = False
        try:
            returncode = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                returncode = process.wait(timeout=termination_grace_seconds)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                returncode = process.wait()
    result = {
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_ns": max(0, time.monotonic_ns() - started),
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
    }
    if timed_out:
        raise BSimCaptureProcessError(
            f"fresh BSim capture exceeded {timeout_seconds} seconds"
        )
    if returncode != 0:
        raise BSimCaptureProcessError(
            f"fresh BSim capture exited with status {returncode}"
        )
    return result


def _copy_verified(source: Path, staging: Path, relative: str) -> Path:
    destination = staging / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    if sha256_file(destination) != sha256_file(source):
        raise BSimQueueCliError(f"published copy changed content: {relative}")
    return destination


def _publication_final(allocation: WorkerAllocation, lease: Mapping[str, Any]) -> Path:
    return (
        allocation.production_root
        / str(allocation.chunk["chunk_id"])
        / "coordinator-cells"
        / str(lease["job_id"])
        / f"attempt-{lease['lease_generation']}"
    )


def _write_json_exclusive(path: Path, document: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    with path.open("x", encoding="utf-8") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())


def _publish_cell(
    *,
    root: Path,
    allocation: WorkerAllocation,
    lease: Mapping[str, Any],
    checked: Mapping[str, Any],
    capture_output: Path,
    capture: Mapping[str, Any],
    verification: Mapping[str, Any],
    vector_admission: Mapping[str, Any],
    staging: Path,
) -> tuple[Path, dict[str, Any]]:
    final = _publication_final(allocation, lease)
    if final.exists() or final.is_symlink():
        raise BSimQueueCliError(f"cell publication already exists: {final}")

    bundle = _mapping(capture.get("bundle"), "capture bundle")
    source_files = {
        "bundle": _referenced_file(bundle.get("bundle"), root, "capture bundle"),
        "provenance_receipt": _referenced_file(
            capture.get("provenance_receipt"), root, "capture provenance receipt"
        ),
        "capture_result": capture_output / "capture-result.json",
        "content_manifest": _referenced_file(
            bundle.get("content_manifest"), root, "bundle content manifest"
        ),
        "semantic_summary": _referenced_file(
            _mapping(capture.get("normalized"), "capture normalized").get("evidence"),
            root,
            "semantic summary",
        ),
        "vector_index": _referenced_file(
            capture.get("vector_index"), root, "vector index"
        ),
        "reconciliation": _referenced_file(
            _mapping(capture.get("reconciliation"), "capture reconciliation").get(
                "evidence"
            ),
            root,
            "structured reconciliation",
        ),
        "program_mapping": _referenced_file(
            _mapping(capture.get("program_mapping"), "capture program mapping").get(
                "evidence"
            ),
            root,
            "fresh Program mapping",
        ),
        "fresh_import_receipt": _referenced_file(
            _mapping(capture.get("fresh_import"), "capture fresh import").get(
                "receipt"
            ),
            root,
            "fresh import receipt",
        ),
        "program_inventory": _referenced_file(
            capture.get("program_inventory"), root, "Program inventory"
        ),
        "sealed_object_inventory": _referenced_file(
            _mapping(capture.get("sealed_objects"), "capture sealed objects").get(
                "inventory"
            ),
            root,
            "sealed-object inventory evidence",
        ),
        "staged_object_inventory": _referenced_file(
            _mapping(capture.get("sealed_objects"), "capture sealed objects").get(
                "staged_inventory"
            ),
            root,
            "staged-object inventory evidence",
        ),
        "logs_manifest": _referenced_file(
            _mapping(capture.get("logs_manifest"), "capture logs manifest").get(
                "manifest"
            ),
            root,
            "capture logs manifest",
        ),
    }
    relative_outputs = {
        "bundle": "objects/bsim-signatures.tar.zst",
        "provenance_receipt": "provenance/capture-pass-before-cleanup.json",
        "capture_result": "evidence/capture-result.json",
        "content_manifest": "evidence/bundle-content-manifest.json",
        "semantic_summary": "evidence/semantic-summary.json",
        "vector_index": "evidence/vector-index.bin",
        "reconciliation": "evidence/reconciliation.json",
        "program_mapping": "evidence/fresh-program-mapping.json",
        "fresh_import_receipt": "evidence/fresh-import-receipt.json",
        "program_inventory": "evidence/program-inventory.json",
        "sealed_object_inventory": "evidence/sealed-object-inventory.json",
        "staged_object_inventory": "evidence/staged-object-inventory.json",
        "logs_manifest": "evidence/logs.manifest",
    }
    staged_files = {
        key: _copy_verified(source, staging, relative_outputs[key])
        for key, source in source_files.items()
    }
    verification_path = staging / "evidence/independent-verification.json"
    _write_json_exclusive(verification_path, verification)
    staged_files["independent_verification"] = verification_path
    vector_admission_path = staging / "evidence/corpus-vector-admission.json"
    _write_json_exclusive(vector_admission_path, vector_admission)
    staged_files["vector_corpus_admission"] = vector_admission_path

    final_outputs = {
        key: {
            "path": (final / path.relative_to(staging)).relative_to(root).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for key, path in staged_files.items()
    }
    normalized = _mapping(capture.get("normalized"), "capture normalized evidence")
    reconciliation = _mapping(capture.get("reconciliation"), "capture reconciliation")
    program_mapping = _mapping(capture.get("program_mapping"), "program mapping")
    h2 = _mapping(capture.get("h2_round_trip"), "H2 round trip")
    if h2.get("status") != "pass":
        raise BSimQueueCliError("capture lacks a passing mandatory H2 round trip")
    if normalized.get("vector_hash_collision_count") != 0:
        raise BSimQueueCliError("capture reports a 64-bit/full-vector collision")
    if reconciliation.get("status") != "pass":
        raise BSimQueueCliError("capture reconciliation is not a pass")
    work_retention = _capture_work_retention(capture, capture_output)

    source_cell = _mapping(capture.get("source_cell"), "capture source cell")
    profile_validation = _mapping(
        capture.get("profile_validation"), "capture profile validation"
    )
    catalogue_core = {
        "schema_version": CATALOGUE_ENTRY_SCHEMA,
        "status": "pass",
        "source_cell_id": source_cell.get("source_cell_id"),
        "exact_identity": source_cell.get("exact_identity"),
        "profile_id": profile_validation.get("profile_id"),
        "bundle": {
            "relative_path": relative_outputs["bundle"],
            "bytes": staged_files["bundle"].stat().st_size,
            "sha256": sha256_file(staged_files["bundle"]),
            "content_sha256": bundle.get("content_sha256"),
        },
        "provenance_receipt": {
            "relative_path": relative_outputs["provenance_receipt"],
            "bytes": staged_files["provenance_receipt"].stat().st_size,
            "sha256": sha256_file(staged_files["provenance_receipt"]),
        },
        "semantic_sha256": normalized.get("semantic_sha256"),
        "program_count": normalized.get("program_count"),
        "signature_count": normalized.get("signature_count"),
        "vector_index_sha256": sha256_file(staged_files["vector_index"]),
        "sealed_object_inventory_sha256": _mapping(
            capture.get("sealed_objects"), "capture sealed objects"
        ).get("inventory_sha256"),
    }
    catalogue_entry = _portable_catalogue_entry(catalogue_core)
    catalogue_path = staging / "catalogue-entry.json"
    _write_json_exclusive(catalogue_path, catalogue_entry)
    staged_files["catalogue_entry"] = catalogue_path
    final_outputs["catalogue_entry"] = {
        "path": (final / catalogue_path.relative_to(staging))
        .relative_to(root)
        .as_posix(),
        "bytes": catalogue_path.stat().st_size,
        "sha256": sha256_file(catalogue_path),
    }

    if (
        allocation.admission_receipt_path is None
        or allocation.allocation_generation_path is None
    ):
        raise BSimQueueCliError("publication lacks durable admission evidence")
    authority = {
        "queue": _relative_identity(allocation.queue_path, root),
        "materialized_manifest": _relative_identity(allocation.manifest_path, root),
        "generated_plan": _relative_identity(allocation.plan_path, root),
        "source_cell_seal": _relative_identity(Path(checked["cell_seal"]), root),
        "sealed_object_inventory": dict(checked["object_inventory"]),
        "worker_allocation": {
            **_relative_identity(allocation.receipt_path, root),
            "schema_version": RECEIPT_SCHEMA,
            "resolved_workers": allocation.resolved_workers,
            "worker_ordinal": allocation.worker_ordinal,
            "chunk_id": allocation.chunk["chunk_id"],
            "library_id": allocation.chunk["library_id"],
            "workload_stratum_id": allocation.chunk["workload_stratum_id"],
        },
        "library_admission": _relative_identity(
            allocation.admission_receipt_path, root
        ),
        "allocation_generation": _relative_identity(
            allocation.allocation_generation_path, root
        ),
        "worker_execution_code": allocation.executor_code_identity,
    }
    seal = {
        "schema_version": CELL_SEAL_SCHEMA,
        "status": "pass",
        "created_at": datetime.now(UTC).isoformat(),
        "job": {
            "job_id": lease["job_id"],
            "batch_id": lease["batch_id"],
            "base_cell": lease["base_cell"],
            "attempt_number": lease["attempt_number"],
            "lease_generation": lease["lease_generation"],
            "plan_digest": lease["plan_digest"],
        },
        "authority": authority,
        "capture": {
            "method": CAPTURE_METHOD,
            "output": capture_output.relative_to(root).as_posix(),
            "source_cell_id": source_cell.get("source_cell_id"),
            "exact_identity": source_cell.get("exact_identity"),
            "capture_result_sha256": sha256_file(
                capture_output / "capture-result.json"
            ),
        },
        "publication": {
            "state": "atomically-published",
            "method": "same-filesystem-directory-rename",
            "final_directory": final.relative_to(root).as_posix(),
            "outputs_sha256": _canonical_sha256(final_outputs),
            "capture_attempt_work": "retained",
            "capture_work_pruned": False,
            "capture_work_retention": work_retention,
            "global_catalogue_aggregation": "downstream-validation-required",
        },
        "outputs": final_outputs,
        "relationships": {
            "bundle_content_sha256": bundle.get("content_sha256"),
            "semantic_sha256": normalized.get("semantic_sha256"),
            "program_count": normalized.get("program_count"),
            "signature_count": normalized.get("signature_count"),
            "unique_vector_count": normalized.get("unique_vector_count"),
            "vector_hash_collision_count": normalized.get(
                "vector_hash_collision_count"
            ),
            "reconciliation_sha256": reconciliation.get("sha256"),
            "program_mapping_sha256": program_mapping.get("mapping_sha256"),
            "h2_round_trip_sha256": _canonical_sha256(h2),
            "h2_round_trip_status": h2.get("status"),
            "independent_verification_sha256": _canonical_sha256(verification),
            "vector_corpus_admission_sha256": _canonical_sha256(vector_admission),
            "catalogue_entry_sha256": catalogue_entry["entry_sha256"],
            "full_vectors_retained_in_content_bundle": True,
            "cryptographic_vector_index_retained": True,
        },
    }
    seal_path = staging / "cell-seal.json"
    _write_json_exclusive(seal_path, seal)

    for path in [*staged_files.values(), seal_path]:
        _fsync_regular_file(path)
    _fsync_directory_chains(
        [
            staging,
            staging.parent,
            final.parent,
            *(path.parent for path in staged_files.values()),
        ],
        root,
    )
    os.replace(staging, final)
    _fsync_directory_chains(
        [
            final,
            final.parent,
            staging.parent,
            *(path.parent for path in final.rglob("*") if path.is_file()),
        ],
        root,
    )
    return final, seal


def _verify_published_cell(
    *,
    root: Path,
    final: Path,
    allocation: WorkerAllocation,
    capture_output: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    seal = _load_json(final / "cell-seal.json", "published BSim cell seal")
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
    }:
        raise BSimQueueCliError("published BSim cell seal has unexpected fields")
    if seal.get("schema_version") != CELL_SEAL_SCHEMA or seal.get("status") != "pass":
        raise BSimQueueCliError("published BSim cell seal is not a pass")
    outputs = _mapping(seal.get("outputs"), "cell-seal outputs")
    required = {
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
    if set(outputs) != required:
        raise BSimQueueCliError("published BSim cell seal is relationship-incomplete")
    for label, reference in outputs.items():
        path = _referenced_file(reference, root, f"published {label}")
        try:
            path.relative_to(final)
        except ValueError as error:
            raise BSimQueueCliError(
                f"published {label} escapes its cell directory"
            ) from error
    authority = _mapping(seal.get("authority"), "cell-seal authority")
    allocation_reference = _mapping(
        authority.get("worker_allocation"), "cell-seal worker allocation"
    )
    if (
        allocation_reference.get("sha256") != allocation.receipt_sha256
        or allocation_reference.get("worker_ordinal") != allocation.worker_ordinal
        or allocation_reference.get("chunk_id") != allocation.chunk["chunk_id"]
    ):
        raise BSimQueueCliError("cell seal does not bind the worker allocation")
    if (
        allocation.admission_receipt_path is None
        or allocation.allocation_generation_path is None
    ):
        raise BSimQueueCliError("worker lacks durable admission evidence")
    if authority.get("library_admission") != _relative_identity(
        allocation.admission_receipt_path, root
    ) or authority.get("allocation_generation") != _relative_identity(
        allocation.allocation_generation_path, root
    ):
        raise BSimQueueCliError("cell seal does not bind durable admission evidence")
    if authority.get("worker_execution_code") != allocation.executor_code_identity:
        raise BSimQueueCliError(
            "cell seal does not bind the verified worker code chain"
        )
    capture = _load_json(capture_output / "capture-result.json", "capture result")
    work_retention = _capture_work_retention(capture, capture_output)
    publication = _mapping(seal.get("publication"), "cell-seal publication")
    if publication != {
        "state": "atomically-published",
        "method": "same-filesystem-directory-rename",
        "final_directory": final.relative_to(root).as_posix(),
        "outputs_sha256": _canonical_sha256(outputs),
        "capture_attempt_work": "retained",
        "capture_work_pruned": False,
        "capture_work_retention": work_retention,
        "global_catalogue_aggregation": "downstream-validation-required",
    }:
        raise BSimQueueCliError("cell seal publication state is invalid")
    verification = verify_capture_output(
        project_root=root,
        output=capture_output,
        capture=capture,
        plan=allocation.plan,
    )
    retained_verification = _load_json(
        _referenced_file(
            outputs["independent_verification"], root, "published verification"
        ),
        "published independent verification",
    )
    if verification != retained_verification:
        raise BSimQueueCliError("published independent verification does not reproduce")
    relationships = _mapping(seal.get("relationships"), "cell-seal relationships")
    if (
        relationships.get("independent_verification_sha256")
        != _canonical_sha256(verification)
        or relationships.get("bundle_content_sha256")
        != verification.get("content_sha256")
        or relationships.get("semantic_sha256") != verification.get("semantic_sha256")
        or relationships.get("vector_hash_collision_count") != 0
        or relationships.get("h2_round_trip_status") != "pass"
    ):
        raise BSimQueueCliError(
            "published relationships differ from verified semantics"
        )
    admission = _load_json(
        _referenced_file(
            outputs["vector_corpus_admission"],
            root,
            "published vector corpus admission",
        ),
        "published vector corpus admission",
    )
    if relationships.get("vector_corpus_admission_sha256") != _canonical_sha256(
        admission
    ):
        raise BSimQueueCliError("cell seal does not bind vector corpus admission")
    admitted_vector = _mapping(
        admission.get("vector_index"), "vector corpus admission index"
    )
    capture_vector = _mapping(capture.get("vector_index"), "capture vector index")
    published_vector = _mapping(outputs.get("vector_index"), "published vector index")
    if (
        admitted_vector.get("sha256") != capture_vector.get("sha256")
        or admitted_vector.get("sha256") != published_vector.get("sha256")
        or admitted_vector.get("record_count") != capture_vector.get("record_count")
        or admitted_vector.get("record_count")
        != verification.get("unique_vector_count")
    ):
        raise BSimQueueCliError(
            "vector corpus admission differs from current capture/publication"
        )
    catalogue_entry = _load_json(
        _referenced_file(outputs["catalogue_entry"], root, "published catalogue entry"),
        "published catalogue entry",
    )
    catalogue_core = {
        key: catalogue_entry[key] for key in catalogue_entry if key != "entry_sha256"
    }
    expected_catalogue = _portable_catalogue_entry(catalogue_core)
    expected_catalogue_sha = expected_catalogue["entry_sha256"]
    if (
        catalogue_entry.get("schema_version") != CATALOGUE_ENTRY_SCHEMA
        or catalogue_entry.get("status") != "pass"
        or catalogue_entry != expected_catalogue
        or relationships.get("catalogue_entry_sha256") != expected_catalogue_sha
        or catalogue_entry.get("bundle", {}).get("sha256")
        != outputs["bundle"].get("sha256")
        or catalogue_entry.get("provenance_receipt", {}).get("sha256")
        != outputs["provenance_receipt"].get("sha256")
    ):
        raise BSimQueueCliError("portable catalogue entry is invalid")
    with BSimCollisionIndex(
        allocation.runtime_root / "coordinator-vector-index.sqlite3",
        root,
        plan_sha256=allocation.plan_sha256,
        manifest_sha256=allocation.manifest_sha256,
    ) as collision_index:
        collision_index.verify_admission(admission)
    return seal, verification


def _write_failure_evidence(
    attempt_root: Path | None, lease: Mapping[str, Any], error: BaseException
) -> None:
    if attempt_root is None or not attempt_root.is_dir():
        return
    path = attempt_root / "worker-failure.json"
    if path.exists() or path.is_symlink():
        return
    _write_json_exclusive(
        path,
        {
            "schema_version": "fidb-bsim-worker-failure/v1",
            "status": "failed",
            "created_at": datetime.now(UTC).isoformat(),
            "job_id": lease.get("job_id"),
            "batch_id": lease.get("batch_id"),
            "lease_generation": lease.get("lease_generation"),
            "error": {"type": type(error).__name__, "message": str(error)},
        },
    )


def _execute_claim(
    *,
    coordinator: Coordinator,
    state: Path,
    root: Path,
    config: QueueConfig,
    allocation: WorkerAllocation,
    preflight_authority: BSimPreflightAuthority,
    lease: dict[str, Any],
    java_home: Path,
    java_tool_options: str,
    vm_arguments: Sequence[str],
) -> bool:
    token = str(lease["lease_token"])
    generation = int(lease["lease_generation"])
    job_id = str(lease["job_id"])
    heartbeat = _Heartbeat(state, root, lease, config.lease_seconds, workload="bsim")
    attempt_root: Path | None = None
    staging: Path | None = None
    heartbeat.start()
    try:
        with _stage(coordinator, heartbeat, lease, "authority-preflight") as details:
            checked = preflight_bsim_cell(
                lease["cell"], root, authority=preflight_authority
            )
            if (
                checked["library_id"] != allocation.chunk["library_id"]
                or checked["workload_stratum_id"]
                != allocation.chunk["workload_stratum_id"]
                or lease["base_cell"] not in allocation.chunk["source_cell_ids"]
            ):
                raise BSimQueueCliError(
                    "claimed cell differs from the allocated production stratum"
                )
            if lease["batch_id"] != allocation.batch_id:
                raise BSimQueueCliError("claim escaped the explicitly admitted library")
            details.update(
                {
                    "manifest_sha256": allocation.manifest_sha256,
                    "plan_sha256": allocation.plan_sha256,
                    "worker_allocation_sha256": allocation.receipt_sha256,
                }
            )

        attempt_root, capture_output, staging = _attempt_paths(root, allocation, lease)
        command = _capture_command(
            root=root,
            allocation=allocation,
            lease=lease,
            checked=checked,
            capture_output=capture_output,
            java_home=java_home,
            java_tool_options=java_tool_options,
            vm_arguments=vm_arguments,
        )
        with _stage(coordinator, heartbeat, lease, "fresh-bsim-capture") as details:
            run = _run_capture_process(
                command,
                attempt_root=attempt_root,
                timeout_seconds=allocation.outer_timeout_seconds,
                termination_grace_seconds=allocation.termination_grace_seconds,
            )
            details.update(run)
        capture = _load_json(capture_output / "capture-result.json", "capture result")
        if (
            capture.get("schema_version") != CAPTURE_RESULT_SCHEMA
            or capture.get("capture_method") != CAPTURE_METHOD
            or capture.get("status") != "pass"
        ):
            raise BSimQueueCliError("fresh capture result is not a supported pass")

        with _stage(
            coordinator, heartbeat, lease, "independent-bsim-verification"
        ) as details:
            verification = verify_capture_output(
                project_root=root,
                output=capture_output,
                capture=capture,
                plan=allocation.plan,
            )
            if (
                verification.get("schema_version") != INDEPENDENT_VERIFICATION_SCHEMA
                or verification.get("status") != "pass"
            ):
                raise BSimQueueCliError("independent capture verification did not pass")
            details.update(
                {
                    "semantic_sha256": verification["semantic_sha256"],
                    "content_sha256": verification["content_sha256"],
                    "signature_count": verification["signature_count"],
                }
            )

        with _stage(
            coordinator, heartbeat, lease, "corpus-vector-admission"
        ) as details:
            vector_reference = _mapping(
                capture.get("vector_index"), "capture vector index"
            )
            vector_path = _referenced_file(
                vector_reference, root, "capture vector index"
            )
            with BSimCollisionIndex(
                allocation.runtime_root / "coordinator-vector-index.sqlite3",
                root,
                plan_sha256=allocation.plan_sha256,
                manifest_sha256=allocation.manifest_sha256,
            ) as collision_index:
                vector_admission = collision_index.admit(
                    source_cell_id=str(lease["base_cell"]),
                    vector_index=vector_path,
                    expected_sha256=_sha(
                        vector_reference.get("sha256"), "vector-index digest"
                    ),
                    expected_count=int(vector_reference.get("record_count", -1)),
                )
            details.update(
                {
                    "admission_id": vector_admission["admission_id"],
                    "record_count": vector_admission["vector_index"]["record_count"],
                }
            )

        with _stage(
            coordinator, heartbeat, lease, "atomic-bsim-publication"
        ) as details:
            final, _ = _publish_cell(
                root=root,
                allocation=allocation,
                lease=lease,
                checked=checked,
                capture_output=capture_output,
                capture=capture,
                verification=verification,
                vector_admission=vector_admission,
                staging=staging,
            )
            staging = None
            seal, verification = _verify_published_cell(
                root=root,
                final=final,
                allocation=allocation,
                capture_output=capture_output,
            )
            details.update(
                {
                    "publication": final.relative_to(root).as_posix(),
                    "cell_seal_sha256": sha256_file(final / "cell-seal.json"),
                }
            )

        result = {
            "schema_version": JOB_RESULT_SCHEMA,
            "status": "pass",
            "cell_seal": _relative_identity(final / "cell-seal.json", root),
            "bundle": seal["outputs"]["bundle"],
            "provenance_receipt": seal["outputs"]["provenance_receipt"],
            "independent_verification": seal["outputs"]["independent_verification"],
            "capture_evidence": capture_output.relative_to(root).as_posix(),
            "worker_allocation_sha256": allocation.receipt_sha256,
            "content_sha256": verification["content_sha256"],
            "semantic_sha256": verification["semantic_sha256"],
        }
        heartbeat.check()
        coordinator.complete(job_id, token, generation, result=result)
        print(f"{job_id}: complete: {result['cell_seal']['path']}", flush=True)
        return True
    except KeyboardInterrupt:
        error = BSimCaptureProcessError("worker interrupted")
        _write_failure_evidence(attempt_root, lease, error)
        try:
            coordinator.fail(
                job_id,
                token,
                generation,
                str(error),
                retryable=True,
                failure_class="worker:interrupted",
                pause_reason=f"BSim dispatch stopped on first failure: {job_id}",
            )
        except LeaseConflictError:
            pass
        raise
    except Exception as error:
        _write_failure_evidence(attempt_root, lease, error)
        retryable = isinstance(error, (BSimCaptureProcessError, OSError))
        try:
            coordinator.fail(
                job_id,
                token,
                generation,
                f"{type(error).__name__}: {error}",
                retryable=retryable,
                failure_class=f"bsim:{type(error).__name__}",
                pause_reason=(
                    f"BSim dispatch stopped on first failure: {job_id}: "
                    f"{type(error).__name__}"
                ),
            )
        except LeaseConflictError:
            pass
        print(f"error: {job_id}: {error}", file=sys.stderr, flush=True)
        return False
    finally:
        heartbeat.stop()
        # Do not delete failed capture or publication staging: both are evidence.
        if staging is not None:
            print(f"preserved BSim publication staging: {staging}", file=sys.stderr)


def _run_worker(arguments: argparse.Namespace) -> int:
    _require_production_execution_enabled()
    root, state, queue_path = _paths(arguments, require_queue=True)
    assert queue_path is not None
    _existing_state(state)
    config = QueueConfig.load(queue_path, root)
    if not config.armed:
        raise BSimQueueCliError("BSim worker refuses a disarmed queue authority")
    config_authority = _config_authority(root, config, state=state)
    java_home = arguments.java_home.expanduser().resolve()
    if not (java_home / "bin/java").is_file():
        raise BSimQueueCliError(f"JAVA_HOME lacks bin/java: {java_home}")

    with Coordinator(
        state,
        root,
        initialize_schema=False,
        expected_workload="bsim",
        require_durable_workload_identity=True,
    ) as coordinator:
        if arguments.use_synced_queue:
            status = coordinator.status()
            if (
                status.get("config_name") != config.name
                or Path(str(status.get("config_path"))).resolve() != config.source_path
                or not status.get("armed")
            ):
                raise BSimQueueCliError(
                    "worker startup differs from synchronized authority"
                )
        else:
            raise BSimQueueCliError(
                "BSim workers require --use-synced-queue; workers never resynchronize authority"
            )
        block = coordinator.execution_block()
        allocation = _validate_worker_allocation(
            root=root,
            config=config,
            config_authority=config_authority,
            coordinator=coordinator,
            block=block,
            receipt_path=arguments.worker_allocation,
            chunk_id=arguments.chunk_id,
            worker_ordinal=arguments.worker_ordinal,
        )
        allocation = _bind_worker_admission(
            root=root,
            state=state,
            config=config,
            coordinator=coordinator,
            block=block,
            allocation=allocation,
        )
        # The short-lived allocation is validated before the one-time manifest
        # resolution. Each later claim rehashes only its own sealed objects.
        preflight_authority = prepare_bsim_preflight_authority(
            allocation.queued_cells, root
        )
        with _worker_slot_lock(root, allocation):
            while True:
                current = coordinator.execution_block()
                if not current.get("active"):
                    _print_json(
                        {
                            "schema_version": "fidb-bsim-worker-stop/v1",
                            "reason": "admission-inactive",
                            "batch_id": allocation.batch_id,
                            "next_batch_started": False,
                            "queue": coordinator.status(),
                        }
                    )
                    return 0
                if current.get("batch_id") != allocation.batch_id or current.get(
                    "claim_batch_ids"
                ) != [allocation.batch_id]:
                    raise BSimQueueCliError(
                        "explicit BSim library admission changed; worker will not chain"
                    )
                lease = coordinator.claim(
                    arguments.worker_id,
                    pool=EXECUTOR,
                    workload="bsim",
                    batch_id=allocation.batch_id,
                )
                if lease is None:
                    if coordinator.finish_active_block_if_drained(
                        actor=arguments.worker_id,
                        expected_complete=int(allocation.chunk["cell_count"]),
                    ):
                        _print_json(
                            {
                                "schema_version": "fidb-bsim-library-drained/v1",
                                "batch_id": allocation.batch_id,
                                "next_batch_started": False,
                                "queue": coordinator.status(),
                            }
                        )
                        return 0
                    status = coordinator.status()
                    if status.get("paused") is True or status.get("armed") is not True:
                        _print_json(
                            {
                                "schema_version": "fidb-bsim-worker-stop/v1",
                                "reason": (
                                    "queue-paused"
                                    if status.get("paused") is True
                                    else "queue-disarmed"
                                ),
                                "batch_id": allocation.batch_id,
                                "next_batch_started": False,
                                "queue": status,
                            }
                        )
                        return 0
                    if arguments.once:
                        _print_json(status)
                        return 0
                    time.sleep(config.poll_seconds)
                    continue
                succeeded = _execute_claim(
                    coordinator=coordinator,
                    state=state,
                    root=root,
                    config=config,
                    allocation=allocation,
                    preflight_authority=preflight_authority,
                    lease=lease,
                    java_home=java_home,
                    java_tool_options=arguments.java_tool_options,
                    vm_arguments=tuple(arguments.vm_arg),
                )
                if not succeeded:
                    return 1
                drained = coordinator.finish_active_block_if_drained(
                    actor=arguments.worker_id,
                    expected_complete=int(allocation.chunk["cell_count"]),
                )
                if drained:
                    _print_json(
                        {
                            "schema_version": "fidb-bsim-library-drained/v1",
                            "batch_id": allocation.batch_id,
                            "next_batch_started": False,
                            "queue": coordinator.status(),
                        }
                    )
                    return 0
                if arguments.once:
                    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    arguments.coordinator_workload = "bsim"
    handlers = {
        "sync": _sync,
        "arm": _arm,
        "status": _status,
        "events": _events,
        "pause": _pause,
        "resume": _resume,
        "reconfigure-runtime": _reconfigure_runtime,
        "disarm-for-recovery": _bsim_disarm_for_recovery,
        "requeue-failed": _requeue_failed,
        "requeue-interrupted": _requeue_interrupted,
        "requeue-interrupted-set": _requeue_interrupted_set,
        "recover-expired": _recover_expired,
        "preflight": _preflight,
        "resolve-preflight": _resolution_preflight,
        "doctor": _bsim_doctor,
        "start-block": _start_block,
        "run": _run_worker,
    }
    try:
        if arguments.command in _PRODUCTION_FORWARD_COMMANDS:
            _require_recovery_mutations_enabled()
        return handlers[arguments.command](arguments)
    except KeyboardInterrupt:
        print("BSim worker interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError, CoordinatorError, QueueCliError) as error:
        message = str(error).replace(
            "run 'fidb-poc queue sync' first",
            "run 'fidb-poc bsim-queue sync' first",
        )
        print(f"error: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
