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
import re
import shlex
import shutil
import signal
import stat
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
    build_typed_canary_admission,
    ensure_arm_receipt,
    ensure_allocation_generation,
    ensure_library_admission,
    ensure_typed_canary_admission,
    load_json as load_admission_json,
    validate_arm_receipt,
    validate_library_admission,
    validate_typed_canary_admission,
)
from .bsim_c10_preflight import validate_preflight_receipt
from .bsim_c10_resources import (
    RECEIPT_SCHEMA,
    canonical_sha256 as canonical_resource_sha256,
    resolve_from_files,
    validate_resolution_receipt,
    write_receipt_exclusive,
)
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
    resolve_bsim_typed_canary_plan,
    validate_bsim_campaign_identity,
)
from .bsim_runtime import (
    BSimRuntimeError,
    OUTER_UNSET_ENVIRONMENT,
    PYTHON_PYCACHE_PREFIX,
    isolated_bsim_cli_command,
    isolated_python_command,
    minimal_runtime_environment,
    validate_python_import_authority,
    validate_runtime_identity,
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


def _bsim_quarantine_pathological(arguments: argparse.Namespace) -> int:
    """Atomically pause a disarmed BSim queue and quarantine the reviewed set."""

    root = _project_root(arguments.project_root)
    state = _inside_project(arguments.state, root, "coordinator state")
    _existing_state(state)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        result = coordinator.quarantine_pathological_jobs(
            arguments.batch,
            tuple(arguments.jobs),
            arguments.expected_count,
            arguments.reason,
            actor="operator",
            pause_if_disarmed=True,
        )
        result["queue"] = coordinator.status()
        _print_json(result)
    return 0


DEFAULT_QUEUE = Path("bsim/backfill-c10-fresh-v46.queue.toml")
DEFAULT_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46/coordinator.sqlite3"
)
DEFAULT_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v46.typed-canary.queue.toml")
DEFAULT_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v46.armed.queue.toml")
_V14_QUEUE = Path("bsim/backfill-c10-fresh-v14.queue.toml")
_V14_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v14.armed.queue.toml")
_V14_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v14.typed-canary.queue.toml")
_V14_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v14/coordinator.sqlite3"
)
_V15_QUEUE = Path("bsim/backfill-c10-fresh-v15.queue.toml")
_V15_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v15.armed.queue.toml")
_V15_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v15.typed-canary.queue.toml")
_V15_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v15/coordinator.sqlite3"
)
_V16_QUEUE = Path("bsim/backfill-c10-fresh-v16.queue.toml")
_V16_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v16.armed.queue.toml")
_V16_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v16.typed-canary.queue.toml")
_V16_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v16/coordinator.sqlite3"
)
_V17_QUEUE = Path("bsim/backfill-c10-fresh-v17.queue.toml")
_V17_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v17.armed.queue.toml")
_V17_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v17.typed-canary.queue.toml")
_V17_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v17/coordinator.sqlite3"
)
_V18_QUEUE = Path("bsim/backfill-c10-fresh-v18.queue.toml")
_V18_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v18.armed.queue.toml")
_V18_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v18.typed-canary.queue.toml")
_V18_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v18/coordinator.sqlite3"
)
_V19_QUEUE = Path("bsim/backfill-c10-fresh-v19.queue.toml")
_V19_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v19.armed.queue.toml")
_V19_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v19.typed-canary.queue.toml")
_V19_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v19/coordinator.sqlite3"
)
_V20_QUEUE = Path("bsim/backfill-c10-fresh-v20.queue.toml")
_V20_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v20.armed.queue.toml")
_V20_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v20.typed-canary.queue.toml")
_V20_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/coordinator.sqlite3"
)
_V21_QUEUE = Path("bsim/backfill-c10-fresh-v21.queue.toml")
_V21_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v21.armed.queue.toml")
_V21_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v21.typed-canary.queue.toml")
_V21_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v21/coordinator.sqlite3"
)
_V22_QUEUE = Path("bsim/backfill-c10-fresh-v22.queue.toml")
_V22_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v22.armed.queue.toml")
_V22_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v22.typed-canary.queue.toml")
_V22_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v22/coordinator.sqlite3"
)
_V23_QUEUE = Path("bsim/backfill-c10-fresh-v23.queue.toml")
_V23_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v23.armed.queue.toml")
_V23_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v23.typed-canary.queue.toml")
_V23_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v23/coordinator.sqlite3"
)
_V24_QUEUE = Path("bsim/backfill-c10-fresh-v24.queue.toml")
_V24_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v24.armed.queue.toml")
_V24_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v24.typed-canary.queue.toml")
_V24_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v24/coordinator.sqlite3"
)
_V25_QUEUE = Path("bsim/backfill-c10-fresh-v25.queue.toml")
_V25_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v25.armed.queue.toml")
_V25_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v25.typed-canary.queue.toml")
_V25_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v25/coordinator.sqlite3"
)
_V26_QUEUE = Path("bsim/backfill-c10-fresh-v26.queue.toml")
_V26_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v26.armed.queue.toml")
_V26_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v26.typed-canary.queue.toml")
_V26_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v26/coordinator.sqlite3"
)
_V27_QUEUE = Path("bsim/backfill-c10-fresh-v27.queue.toml")
_V27_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v27.armed.queue.toml")
_V27_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v27.typed-canary.queue.toml")
_V27_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v27/coordinator.sqlite3"
)
_V31_QUEUE = Path("bsim/backfill-c10-fresh-v31.queue.toml")
_V31_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v31.armed.queue.toml")
_V31_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v31.typed-canary.queue.toml")
_V31_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v31/coordinator.sqlite3"
)
_V32_QUEUE = Path("bsim/backfill-c10-fresh-v32.queue.toml")
_V32_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v32.armed.queue.toml")
_V32_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v32.typed-canary.queue.toml")
_V32_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v32/coordinator.sqlite3"
)
_V33_QUEUE = Path("bsim/backfill-c10-fresh-v33.queue.toml")
_V33_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v33.armed.queue.toml")
_V33_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v33.typed-canary.queue.toml")
_V33_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v33/coordinator.sqlite3"
)
_V34_QUEUE = Path("bsim/backfill-c10-fresh-v34.queue.toml")
_V34_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v34.armed.queue.toml")
_V34_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v34.typed-canary.queue.toml")
_V34_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v34/coordinator.sqlite3"
)
_V35_QUEUE = Path("bsim/backfill-c10-fresh-v35.queue.toml")
_V35_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v35.armed.queue.toml")
_V35_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v35.typed-canary.queue.toml")
_V35_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v35/coordinator.sqlite3"
)
_V36_QUEUE = Path("bsim/backfill-c10-fresh-v36.queue.toml")
_V36_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v36.armed.queue.toml")
_V36_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v36.typed-canary.queue.toml")
_V36_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v36/coordinator.sqlite3"
)
_V37_QUEUE = Path("bsim/backfill-c10-fresh-v37.queue.toml")
_V37_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v37.armed.queue.toml")
_V37_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v37.typed-canary.queue.toml")
_V37_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v37/coordinator.sqlite3"
)
_V38_QUEUE = Path("bsim/backfill-c10-fresh-v38.queue.toml")
_V38_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v38.armed.queue.toml")
_V38_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v38.typed-canary.queue.toml")
_V38_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v38/coordinator.sqlite3"
)
_V39_QUEUE = Path("bsim/backfill-c10-fresh-v39.queue.toml")
_V39_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v39.armed.queue.toml")
_V39_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v39.typed-canary.queue.toml")
_V39_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v39/coordinator.sqlite3"
)
_V40_QUEUE = Path("bsim/backfill-c10-fresh-v40.queue.toml")
_V40_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v40.armed.queue.toml")
_V40_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v40.typed-canary.queue.toml")
_V40_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v40/coordinator.sqlite3"
)
_V41_QUEUE = Path("bsim/backfill-c10-fresh-v41.queue.toml")
_V41_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v41.armed.queue.toml")
_V41_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v41.typed-canary.queue.toml")
_V41_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v41/coordinator.sqlite3"
)
_V42_QUEUE = Path("bsim/backfill-c10-fresh-v42.queue.toml")
_V42_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v42.armed.queue.toml")
_V42_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v42.typed-canary.queue.toml")
_V42_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v42/coordinator.sqlite3"
)
_V43_QUEUE = Path("bsim/backfill-c10-fresh-v43.queue.toml")
_V43_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v43.armed.queue.toml")
_V43_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v43.typed-canary.queue.toml")
_V43_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v43/coordinator.sqlite3"
)
_V44_QUEUE = Path("bsim/backfill-c10-fresh-v44.queue.toml")
_V44_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v44.armed.queue.toml")
_V44_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v44.typed-canary.queue.toml")
_V44_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v44/coordinator.sqlite3"
)
_V45_QUEUE = Path("bsim/backfill-c10-fresh-v45.queue.toml")
_V45_ARMED_QUEUE = Path("bsim/backfill-c10-fresh-v45.armed.queue.toml")
_V45_TYPED_CANARY_QUEUE = Path("bsim/backfill-c10-fresh-v45.typed-canary.queue.toml")
_V45_STATE = Path(
    "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v45/coordinator.sqlite3"
)
CELL_SEAL_SCHEMA = "fidb-bsim-cell-seal/v1"
CATALOGUE_ENTRY_SCHEMA = "fidb-bsim-portable-catalogue-entry/v1"
JOB_RESULT_SCHEMA = "fidb-bsim-coordinator-job-result/v1"
INDEPENDENT_VERIFICATION_SCHEMA = "fidb-bsim-independent-capture-verification/v1"
CAPTURE_RESULT_SCHEMA = "fidb-bsim-project-capture-result/v1"
CAPTURE_METHOD = "fresh-sealed-object-import/v1"
WORKER_RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
TYPED_CANARY_RESULT_SCHEMA = "fidb-bsim-c10-typed-canary-result/v1"
TYPED_CANARY_TERMINAL_SCHEMA = "fidb-bsim-typed-canary-terminal-evidence/v1"
TYPED_CANARY_TERMINAL_DOMAIN = "fidb-bsim-typed-canary-terminal-evidence-v1"
TYPED_CANARY_UNIT_ROOT = Path("/home/grayadmin/.config/systemd/user")
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}\Z")
MAX_BSIM_WORKERS = 10
PRODUCTION_EXECUTION_ENABLED = True
PRODUCTION_EXECUTION_BLOCKER = None
RECOVERY_MUTATIONS_ENABLED = False
RECOVERY_MUTATIONS_BLOCKER = (
    "BSim sealed-generation database recovery mutations require a reviewed "
    "recovery authority; "
    "use /usr/bin/systemctl --user stop for emergency process stop only"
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
_SEALED_ENTRY_COMMANDS = frozenset(
    {
        "sync",
        "arm",
        "pause",
        "quarantine-pathological",
        "preflight",
        "resolve-preflight",
        "sequence",
        "start-block",
        "run",
        "typed-canary",
    }
)
_DISABLED_DB_RECOVERY_COMMANDS = frozenset(
    {
        "pause",
        "resume",
        "reconfigure-runtime",
        "disarm-for-recovery",
        "requeue-failed",
        "requeue-interrupted",
        "requeue-interrupted-set",
        "recover-expired",
    }
)
_V14_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V15_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V16_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V17_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V18_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V19_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V20_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V21_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V22_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V23_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V24_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V25_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V26_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V27_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V33_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V34_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V35_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V36_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V37_SEALED_ENTRY_COMMANDS = _SEALED_ENTRY_COMMANDS
_V14_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V15_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V16_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V17_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V18_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V19_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V20_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V21_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V22_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V23_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V24_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V25_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V26_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V27_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V33_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V34_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V35_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V36_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_V37_DISABLED_DB_RECOVERY_COMMANDS = _DISABLED_DB_RECOVERY_COMMANDS
_WORKER_CODE_PATHS = {
    "coordinator_module": "src/fidb_poc/coordinator.py",
    "coordinator_config_module": "src/fidb_poc/coordinator_config.py",
    "plan_request_module": "src/fidb_poc/plan_request.py",
    "bsim_queue_module": "src/fidb_poc/bsim_queue.py",
    "bsim_queue_cli_module": "src/fidb_poc/bsim_queue_cli.py",
    "bsim_admission_module": "src/fidb_poc/bsim_admission.py",
    "bsim_preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
    "bsim_sequencer_module": "src/fidb_poc/bsim_sequencer.py",
    "evidence_module": "src/fidb_poc/bsim_evidence.py",
    "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
    "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
    "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
    "isolated_cli_launcher": "scripts/bsim_isolated_cli.py",
    "worker_service_template": "operations/fidb-bsim-worker@.service",
    "typed_canary_service_template": ("operations/fidb-bsim-typed-canary-v46.service"),
    "typed_terminal_recorder": "scripts/record_bsim_typed_terminal_v46.py",
    "capture_support_driver": "scripts/capture_bsim_project.py",
    "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
    "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
    "runtime_module": "src/fidb_poc/bsim_runtime.py",
    "queue_service_module": "src/fidb_poc/queue_cli.py",
    "operations_policy_module": "src/fidb_poc/operations_policy.py",
    "pipeline_module": "src/fidb_poc/pipeline.py",
    "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
}
_LOWER_HEX = frozenset("0123456789abcdef")
_SEALED_ENTRY: tuple[Path, Path] | None = None


class BSimQueueCliError(QueueCliError):
    """A BSim queue operation could not satisfy its evidence gates."""


class BSimCaptureProcessError(BSimQueueCliError):
    """The isolated capture process failed or exceeded its outer timeout."""


class BSimCellFailure(BSimQueueCliError):
    """One content cell failed without invalidating the campaign authority."""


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
    worker_runtime_evidence_path: Path | None = None
    worker_runtime_evidence_sha256: str = ""
    worker_runtime_evidence: dict[str, Any] | None = None
    runtime_identity: dict[str, object] | None = None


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


def _mountinfo_path(value: str) -> Path:
    """Decode the octal escaping used by Linux mountinfo path fields."""

    for encoded, decoded in (
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ):
        value = value.replace(encoded, decoded)
    return Path(value).resolve()


def _typed_mount_sandbox_document(
    *,
    root: Path,
    typed_root: Path,
    mountinfo: Path = Path("/proc/self/mountinfo"),
) -> dict[str, Any]:
    try:
        lines = mountinfo.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BSimQueueCliError("typed-canary mount namespace is unreadable") from error
    mounts: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError as error:
            raise BSimQueueCliError("typed-canary mountinfo is malformed") from error
        if separator < 6 or len(fields) < separator + 4:
            raise BSimQueueCliError("typed-canary mountinfo is malformed")
        mounts.append(
            {
                "index": index,
                "mount_id": fields[0],
                "mount_point": _mountinfo_path(fields[4]),
                "options": fields[5].split(","),
                "filesystem": fields[separator + 1],
                "source": fields[separator + 2],
                "super_options": fields[separator + 3].split(","),
            }
        )
    if not mounts:
        raise BSimQueueCliError("typed-canary mount namespace is empty")

    def effective(path: Path) -> dict[str, Any]:
        target = path.resolve()
        candidates = [
            row
            for row in mounts
            if target == row["mount_point"] or target.is_relative_to(row["mount_point"])
        ]
        if not candidates:
            raise BSimQueueCliError(
                f"typed-canary mount namespace does not cover {target}"
            )
        return max(
            candidates,
            key=lambda row: (len(row["mount_point"].parts), row["index"]),
        )

    targets = {
        "typed_root": typed_root.resolve(),
        "project_root": root.resolve(),
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
    }
    evidence: dict[str, Any] = {}
    for name, path in targets.items():
        row = effective(path)
        options = set(row["options"])
        writable = "rw" in options and "ro" not in options
        if name == "typed_root":
            if row["mount_point"] != typed_root.resolve() or not writable:
                raise BSimQueueCliError(
                    "typed-canary root is not its own writable sandbox mount"
                )
        elif writable:
            raise BSimQueueCliError(f"typed-canary sandbox leaves {name} writable")
        evidence[name] = {
            "path": str(path.resolve()),
            "mount_id": row["mount_id"],
            "mount_point": str(row["mount_point"]),
            "options": list(row["options"]),
            "filesystem": row["filesystem"],
            "source": row["source"],
            "writable": writable,
        }
    for row in mounts:
        mount_point = row["mount_point"]
        if not (
            mount_point == root.resolve() or mount_point.is_relative_to(root.resolve())
        ):
            continue
        writable = "rw" in row["options"] and "ro" not in row["options"]
        if writable and not (
            mount_point == typed_root.resolve()
            or mount_point.is_relative_to(typed_root.resolve())
        ):
            raise BSimQueueCliError(
                "typed-canary sandbox has another writable project mount"
            )
    return {
        "schema_version": "fidb-bsim-typed-canary-mount-sandbox/v1",
        "status": "pass",
        "targets": evidence,
        "only_typed_root_writable_below_project": True,
    }


def _typed_terminal_recorder_command(
    *, root: Path, typed_root: Path, unit: str
) -> list[str]:
    """Return the exact reviewed ExecStopPost argv for terminal evidence."""

    return [
        str(root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(root / "scripts/record_bsim_typed_terminal_v46.py"),
        "--project-root",
        str(root),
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


def _typed_systemd_sandbox_document(
    *,
    root: Path,
    typed_root: Path,
    unit: str,
    cgroup_path: str,
    service_source: Path,
    service_sha256: str,
    proc_mountinfo: Path = Path("/proc/self/mountinfo"),
) -> dict[str, Any]:
    properties = (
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
    )
    command = [
        "/usr/bin/systemctl",
        "--user",
        "show",
        unit,
        "--no-pager",
        *[f"--property={name}" for name in properties],
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=_systemctl_probe_environment(),
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise BSimQueueCliError(
            "could not inspect the typed-canary systemd unit"
        ) from error
    if result.returncode != 0:
        raise BSimQueueCliError("typed-canary systemd unit inspection failed")
    observed = _parse_systemctl_show_properties(
        result.stdout,
        properties,
        label="typed-canary",
    )
    fragment = Path(observed["FragmentPath"]).resolve()
    if (
        not fragment.is_file()
        or fragment.is_symlink()
        or sha256_file(fragment) != service_sha256
        or not service_source.is_file()
        or service_source.is_symlink()
        or sha256_file(service_source) != service_sha256
    ):
        raise BSimQueueCliError(
            "typed-canary systemd fragment differs from reviewed authority"
        )
    expected_command = " ".join(
        isolated_bsim_cli_command(
            root,
            "bsim-queue",
            "typed-canary",
            "--project-root",
            root,
            "--queue",
            root / DEFAULT_TYPED_CANARY_QUEUE,
            "--execute",
        )
    )
    expected = {
        "DropInPaths": "",
        "ControlGroup": cgroup_path,
        "MainPID": str(os.getpid()),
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
    if any(observed.get(key) != value for key, value in expected.items()):
        raise BSimQueueCliError(
            "typed-canary systemd properties differ from reviewed isolation"
        )
    environment = dict(
        entry.split("=", 1) for entry in shlex.split(observed["Environment"])
    )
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
    if environment != expected_environment or set(
        shlex.split(observed["UnsetEnvironment"])
    ) != set(OUTER_UNSET_ENVIRONMENT):
        raise BSimQueueCliError(
            "typed-canary effective environment differs from reviewed isolation"
        )

    def command_argv(value: str) -> list[str]:
        return [fragment.split(" ;", 1)[0] for fragment in value.split("argv[]=")[1:]]

    expected_pre = [
        f"/usr/bin/install -d -m 0700 {typed_root / name}"
        for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
    ]
    if command_argv(observed["ExecStartPre"]) != expected_pre:
        raise BSimQueueCliError(
            "typed-canary effective ExecStartPre differs from reviewed authority"
        )
    if command_argv(observed["ExecStart"]) != [expected_command]:
        raise BSimQueueCliError(
            "typed-canary effective ExecStart differs from reviewed authority"
        )
    if command_argv(observed["ExecStartPost"]):
        raise BSimQueueCliError("typed-canary systemd unit has an ExecStartPost")
    expected_stop = " ".join(
        _typed_terminal_recorder_command(root=root, typed_root=typed_root, unit=unit)
    )
    if command_argv(observed["ExecStopPost"]) != [expected_stop]:
        raise BSimQueueCliError(
            "typed-canary effective ExecStopPost differs from reviewed authority"
        )
    if not observed["SystemCallFilter"] or "mount" not in observed["SystemCallFilter"]:
        raise BSimQueueCliError(
            "typed-canary systemd unit does not retain its mount syscall filter"
        )
    return {
        "schema_version": "fidb-bsim-typed-canary-systemd-sandbox/v1",
        "status": "pass",
        "unit": unit,
        "fragment": {
            "path": str(fragment),
            "bytes": fragment.stat().st_size,
            "sha256": service_sha256,
        },
        "reviewed_fragment": _relative_identity(service_source, root),
        "properties": observed,
        "mount_namespace": _typed_mount_sandbox_document(
            root=root,
            typed_root=typed_root,
            mountinfo=proc_mountinfo,
        ),
    }


def _systemctl_probe_environment() -> dict[str, str]:
    uid = os.getuid()
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise BSimQueueCliError("could not derive the user-manager UID")
    runtime = f"/run/user/{uid}"
    return {
        "HOME": "/home/grayadmin",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "TZ": "UTC",
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
    }


def _parse_systemctl_show_properties(
    output: str,
    properties: Sequence[str],
    *,
    label: str,
) -> dict[str, str]:
    """Parse scalar and command-list properties without weakening absence checks."""

    requested = tuple(properties)
    if len(set(requested)) != len(requested):
        raise BSimQueueCliError(f"{label} systemd property request is ambiguous")
    requested_set = set(requested)
    command_lists = {"ExecStartPre", "ExecStart", "ExecStartPost", "ExecStopPost"}
    values: dict[str, list[str]] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in requested_set:
            values.setdefault(key, []).append(value)

    # systemd 261 omits an empty ExecStartPost array instead of emitting
    # ``ExecStartPost=``.  A configured post command is still emitted and is
    # rejected by each caller after parsing.
    if "ExecStartPost" in requested_set:
        values.setdefault("ExecStartPost", [])
    if set(values) != requested_set:
        raise BSimQueueCliError(
            f"{label} systemd unit lacks required effective properties"
        )
    if any(
        len(entries) != 1 for key, entries in values.items() if key not in command_lists
    ):
        raise BSimQueueCliError(
            f"{label} systemd unit repeats scalar effective properties"
        )
    return {key: "\n".join(values[key]) for key in requested}


def _production_mount_sandbox_document(
    *,
    root: Path,
    runtime_root: Path,
    immutable: Sequence[Path],
    mountinfo: Path,
) -> dict[str, Any]:
    try:
        lines = mountinfo.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BSimQueueCliError(
            "production worker mount namespace is unreadable"
        ) from error
    mounts: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError as error:
            raise BSimQueueCliError(
                "production worker mountinfo is malformed"
            ) from error
        if separator < 6 or len(fields) < separator + 4:
            raise BSimQueueCliError("production worker mountinfo is malformed")
        mounts.append(
            {
                "index": index,
                "mount_id": fields[0],
                "mount_point": _mountinfo_path(fields[4]),
                "options": fields[5].split(","),
                "filesystem": fields[separator + 1],
                "source": fields[separator + 2],
            }
        )
    if not mounts:
        raise BSimQueueCliError("production worker mount namespace is empty")

    def effective(path: Path) -> dict[str, Any]:
        target = path.resolve()
        candidates = [
            row
            for row in mounts
            if target == row["mount_point"] or target.is_relative_to(row["mount_point"])
        ]
        if not candidates:
            raise BSimQueueCliError(
                f"production worker mount namespace does not cover {target}"
            )
        return max(
            candidates,
            key=lambda row: (len(row["mount_point"].parts), row["index"]),
        )

    targets = {
        "runtime_root": runtime_root,
        "project_root": root,
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
        **{f"immutable_{index}": path for index, path in enumerate(immutable)},
    }
    evidence: dict[str, Any] = {}
    for name, path in targets.items():
        row = effective(path)
        options = set(row["options"])
        writable = "rw" in options and "ro" not in options
        if name == "runtime_root":
            if row["mount_point"] != runtime_root.resolve() or not writable:
                raise BSimQueueCliError(
                    "production runtime root is not its exact writable sandbox mount"
                )
        elif name.startswith("immutable_"):
            if row["mount_point"] != path.resolve() or writable:
                raise BSimQueueCliError(
                    f"production immutable path is not an exact read-only mount: {path}"
                )
        elif writable:
            raise BSimQueueCliError(f"production worker sandbox leaves {name} writable")
        evidence[name] = {
            "path": str(path.resolve()),
            "mount_id": row["mount_id"],
            "mount_point": str(row["mount_point"]),
            "options": list(row["options"]),
            "filesystem": row["filesystem"],
            "source": row["source"],
            "writable": writable,
        }
    for row in mounts:
        mount_point = row["mount_point"]
        if not (
            mount_point == root.resolve() or mount_point.is_relative_to(root.resolve())
        ):
            continue
        writable = "rw" in row["options"] and "ro" not in row["options"]
        if writable and mount_point != runtime_root.resolve():
            raise BSimQueueCliError(
                "production worker sandbox has an unexpected writable project mount"
            )
    return {
        "schema_version": "fidb-bsim-production-mount-sandbox/v1",
        "status": "pass",
        "targets": evidence,
        "only_runtime_root_writable_below_project": True,
        "immutable_children_read_only": True,
    }


def _production_systemd_sandbox_document(
    *,
    root: Path,
    runtime_root: Path,
    state: Path,
    allocation: WorkerAllocation,
    worker_id: str,
    unit: str,
    cgroup_path: str,
    service_source: Path,
    service_sha256: str,
    proc_cmdline: Path = Path("/proc/self/cmdline"),
    proc_mountinfo: Path = Path("/proc/self/mountinfo"),
) -> dict[str, Any]:
    """Bind the live production unit to the reviewed fragment and sandbox."""

    properties = (
        "FragmentPath",
        "DropInPaths",
        "EnvironmentFiles",
        "ExecStartPre",
        "ExecStart",
        "ExecStartPost",
        "Environment",
        "UnsetEnvironment",
        "ControlGroup",
        "MainPID",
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
    )
    try:
        result = subprocess.run(
            [
                "/usr/bin/systemctl",
                "--user",
                "show",
                unit,
                "--no-pager",
                *[f"--property={name}" for name in properties],
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=_systemctl_probe_environment(),
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise BSimQueueCliError(
            "could not inspect the production worker systemd unit"
        ) from error
    if result.returncode != 0:
        raise BSimQueueCliError("production worker systemd unit inspection failed")
    observed = _parse_systemctl_show_properties(
        result.stdout,
        properties,
        label="production worker",
    )

    fragment = Path(observed["FragmentPath"]).resolve()
    if (
        not fragment.is_file()
        or fragment.is_symlink()
        or sha256_file(fragment) != service_sha256
        or not service_source.is_file()
        or service_source.is_symlink()
        or sha256_file(service_source) != service_sha256
    ):
        raise BSimQueueCliError(
            "production worker systemd fragment differs from reviewed authority"
        )
    environment = dict(
        entry.split("=", 1) for entry in shlex.split(observed["Environment"])
    )
    ordinal = allocation.worker_ordinal
    worker_environment_root = runtime_root / "worker-runtime" / f"worker-{ordinal}"
    fixed_environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(worker_environment_root / "tmp"),
        "TMP": str(worker_environment_root / "tmp"),
        "TEMP": str(worker_environment_root / "tmp"),
        "HOME": str(worker_environment_root / "home"),
        "XDG_CACHE_HOME": str(worker_environment_root / "xdg-cache"),
        "XDG_CONFIG_HOME": str(worker_environment_root / "xdg-config"),
        "XDG_DATA_HOME": str(worker_environment_root / "xdg-data"),
    }
    if environment != fixed_environment:
        raise BSimQueueCliError(
            "production worker fixed environment differs from reviewed isolation"
        )
    if any(os.environ.get(key) != value for key, value in fixed_environment.items()):
        raise BSimQueueCliError(
            "production worker live environment differs from reviewed isolation"
        )
    required_dynamic = {
        "FIDB_BSIM_QUEUE": allocation.queue_path,
        "FIDB_BSIM_STATE": state,
        "FIDB_BSIM_WORKER_ALLOCATION": allocation.receipt_path,
    }
    for name, expected_path in required_dynamic.items():
        spelling = os.environ.get(name)
        if not spelling:
            raise BSimQueueCliError(f"production worker environment lacks {name}")
        candidate = Path(spelling)
        resolved = (
            candidate if candidate.is_absolute() else root / candidate
        ).resolve()
        if resolved != expected_path.resolve():
            raise BSimQueueCliError(
                f"production worker environment {name} differs from allocation"
            )
    if os.environ.get("FIDB_BSIM_CHUNK_ID") != allocation.chunk.get("chunk_id"):
        raise BSimQueueCliError(
            "production worker environment chunk differs from allocation"
        )
    dynamic_environment = {
        name: os.environ[name] for name in (*required_dynamic, "FIDB_BSIM_CHUNK_ID")
    }
    expected_environment_file = "/home/grayadmin/.config/fidb-factory/bsim-worker.env"
    if observed["EnvironmentFiles"] != (
        f"{expected_environment_file} (ignore_errors=no)"
    ):
        raise BSimQueueCliError(
            "production worker EnvironmentFile differs from reviewed authority"
        )

    immutable = (
        runtime_root / "materialized-plan.json",
        runtime_root / "qualification-ledger.sqlite3",
        runtime_root / "qualifications",
        runtime_root / "canaries",
        runtime_root / "receipts",
        runtime_root / "worker-resolutions",
        runtime_root / "qualification-worker-runtime",
        runtime_root / "qualification-terminal-evidence.json",
        runtime_root / "admissions",
        runtime_root / "typed-canary",
        runtime_root / ".c10-supervisor.lock",
    )
    for path in immutable:
        if path.is_symlink() or not path.exists():
            raise BSimQueueCliError(
                f"production worker immutable sandbox path is unavailable: {path}"
            )
    expected_read_only = " ".join(
        [
            *(str(path) for path in immutable),
            "/tmp",
            "/var/tmp",
            "/dev/shm",
            "/sys/fs/cgroup",
        ]
    )
    expected = {
        "DropInPaths": "",
        "ControlGroup": cgroup_path,
        "MainPID": str(os.getpid()),
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": str(runtime_root),
        "ReadOnlyPaths": expected_read_only,
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
    }
    if any(observed.get(key) != value for key, value in expected.items()):
        raise BSimQueueCliError(
            "production worker systemd properties differ from reviewed isolation"
        )
    if set(shlex.split(observed["UnsetEnvironment"])) != set(OUTER_UNSET_ENVIRONMENT):
        raise BSimQueueCliError(
            "production worker unset environment differs from reviewed isolation"
        )

    def command_argv(value: str) -> list[str]:
        return [part.split(" ;", 1)[0] for part in value.split("argv[]=")[1:]]

    expected_pre = [
        f"/usr/bin/install -d -m 0700 {worker_environment_root / name}"
        for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
    ]
    if command_argv(observed["ExecStartPre"]) != expected_pre:
        raise BSimQueueCliError(
            "production worker effective ExecStartPre differs from authority"
        )
    expected_template_command = " ".join(
        isolated_bsim_cli_command(
            root,
            "bsim-queue",
            "run",
            "--project-root",
            root,
            "--queue",
            "${FIDB_BSIM_QUEUE}",
            "--state",
            "${FIDB_BSIM_STATE}",
            "--worker-id",
            f"fidb-bsim-${{FIDB_BSIM_CHUNK_ID}}-{ordinal}",
            "--worker-ordinal",
            ordinal,
            "--worker-allocation",
            "${FIDB_BSIM_WORKER_ALLOCATION}",
            "--chunk-id",
            "${FIDB_BSIM_CHUNK_ID}",
            "--use-synced-queue",
        )
    )
    if command_argv(observed["ExecStart"]) != [expected_template_command]:
        raise BSimQueueCliError(
            "production worker effective ExecStart differs from reviewed authority"
        )
    if command_argv(observed["ExecStartPost"]):
        raise BSimQueueCliError("production worker systemd unit has an ExecStartPost")
    if not observed["SystemCallFilter"] or "mount" not in observed["SystemCallFilter"]:
        raise BSimQueueCliError(
            "production worker systemd unit lacks its mount syscall filter"
        )
    expected_process_command = isolated_bsim_cli_command(
        root,
        "bsim-queue",
        "run",
        "--project-root",
        root,
        "--queue",
        dynamic_environment["FIDB_BSIM_QUEUE"],
        "--state",
        dynamic_environment["FIDB_BSIM_STATE"],
        "--worker-id",
        worker_id,
        "--worker-ordinal",
        ordinal,
        "--worker-allocation",
        dynamic_environment["FIDB_BSIM_WORKER_ALLOCATION"],
        "--chunk-id",
        dynamic_environment["FIDB_BSIM_CHUNK_ID"],
        "--use-synced-queue",
    )
    try:
        observed_process_command = [
            value.decode("utf-8")
            for value in proc_cmdline.read_bytes().split(b"\0")
            if value
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise BSimQueueCliError(
            "production worker process argv is unreadable"
        ) from error
    if observed_process_command != expected_process_command:
        raise BSimQueueCliError(
            "production worker process argv differs from expanded authority"
        )
    read_only_handoff = _require_production_read_only_handoff(root, allocation.plan)
    mount_namespace = _production_mount_sandbox_document(
        root=root,
        runtime_root=runtime_root,
        immutable=immutable,
        mountinfo=proc_mountinfo,
    )
    return {
        "schema_version": "fidb-bsim-production-systemd-sandbox/v1",
        "status": "pass",
        "unit": unit,
        "fragment": {
            "path": str(fragment),
            "bytes": fragment.stat().st_size,
            "sha256": service_sha256,
        },
        "reviewed_fragment": _relative_identity(service_source, root),
        "properties": observed,
        "process_argv": observed_process_command,
        "immutable_paths": [str(path) for path in immutable],
        "read_only_handoff": read_only_handoff,
        "mount_namespace": mount_namespace,
        "writable_outputs": [
            str(runtime_root / relative)
            for relative in (
                "coordinator.sqlite3",
                "coordinator-vector-index.sqlite3",
                "allocation-generations",
                "worker-slots",
                "worker-runtime",
                "coordinator-evidence",
                "coordinator-publication-staging",
                "production",
            )
        ],
    }


def _worker_cgroup_document(
    worker_id: str,
    worker_ordinal: int,
    *,
    expected_unit: str | None = None,
    typed_sandbox_root: Path | None = None,
    typed_service_source: Path | None = None,
    typed_service_sha256: str | None = None,
    project_root: Path | None = None,
    proc_cgroup: Path = Path("/proc/self/cgroup"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    proc_mountinfo: Path = Path("/proc/self/mountinfo"),
) -> dict[str, Any]:
    """Require the reviewed systemd cgroup envelope for one BSim worker."""

    if not worker_id or worker_id != worker_id.strip():
        raise BSimQueueCliError("worker ID must be a non-empty trimmed string")
    ordinal = _positive(worker_ordinal, "worker ordinal")
    try:
        rows = [
            row
            for row in proc_cgroup.read_text(encoding="utf-8").splitlines()
            if row.startswith("0::")
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise BSimQueueCliError("worker cgroup identity is unreadable") from error
    if len(rows) != 1:
        raise BSimQueueCliError("worker is not in one unified cgroup-v2 hierarchy")
    spelling = rows[0][3:]
    if not spelling.startswith("/") or ".." in Path(spelling).parts:
        raise BSimQueueCliError("worker cgroup path is invalid")
    unit = expected_unit or f"fidb-bsim-worker@{ordinal}.service"
    if not unit or Path(unit).name != unit:
        raise BSimQueueCliError("expected worker systemd unit is invalid")
    if Path(spelling).name != unit:
        raise BSimQueueCliError(f"worker must run in the reviewed {unit} systemd unit")
    base = cgroup_root.resolve()
    directory = (base / spelling.lstrip("/")).resolve()
    try:
        directory.relative_to(base)
    except ValueError as error:
        raise BSimQueueCliError("worker cgroup escapes the cgroup-v2 root") from error

    def read_limit(name: str) -> str:
        path = directory / name
        try:
            value = path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as error:
            raise BSimQueueCliError(f"worker cgroup lacks {name}") from error
        if not value:
            raise BSimQueueCliError(f"worker cgroup {name} is empty")
        return value

    cpu_max = read_limit("cpu.max")
    parts = cpu_max.split()
    if len(parts) != 2 or "max" in parts:
        raise BSimQueueCliError("worker cgroup cpu.max is not an exact quota")
    try:
        quota, period = (int(value) for value in parts)
        memory_high = int(read_limit("memory.high"))
        memory_max = int(read_limit("memory.max"))
        pids_max = int(read_limit("pids.max"))
    except ValueError as error:
        raise BSimQueueCliError(
            "worker cgroup limits are not exact integers"
        ) from error
    if quota != period * 4 or period < 1:
        raise BSimQueueCliError("worker cgroup CPU quota is not exactly four CPUs")
    if memory_high != 6 * 1024**3 or memory_max != 8 * 1024**3:
        raise BSimQueueCliError("worker cgroup memory limits differ from 6G/8G")
    if pids_max != 2048:
        raise BSimQueueCliError("worker cgroup task limit is not exactly 2048")
    document = {
        "schema_version": WORKER_RUNTIME_SCHEMA,
        "status": "pass",
        "worker_id": worker_id,
        "worker_ordinal": ordinal,
        "unit": unit,
        "cgroup_path": spelling,
        "limits": {
            "cpu_max": cpu_max,
            "cpu_quota_ratio": 4,
            "memory_high": memory_high,
            "memory_max": memory_max,
            "pids_max": pids_max,
        },
    }
    sandbox_values = (
        typed_sandbox_root,
        typed_service_source,
        typed_service_sha256,
        project_root,
    )
    if any(value is not None for value in sandbox_values):
        if any(value is None for value in sandbox_values):
            raise BSimQueueCliError("typed-canary sandbox authority is incomplete")
        assert typed_sandbox_root is not None
        assert typed_service_source is not None
        assert typed_service_sha256 is not None
        assert project_root is not None
        invocation_id = os.environ.get("INVOCATION_ID", "")
        if _INVOCATION_ID.fullmatch(invocation_id) is None:
            raise BSimQueueCliError(
                "typed-canary runtime lacks an exact systemd invocation ID"
            )
        document["invocation_id"] = invocation_id
        document["sandbox"] = _typed_systemd_sandbox_document(
            root=project_root.resolve(),
            typed_root=typed_sandbox_root.resolve(),
            unit=unit,
            cgroup_path=spelling,
            service_source=typed_service_source.resolve(),
            service_sha256=_sha(typed_service_sha256, "typed-canary service digest"),
            proc_mountinfo=proc_mountinfo,
        )
    return document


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

    quarantine = commands.add_parser(
        "quarantine-pathological", parents=[_common_parser(queue=False)]
    )
    quarantine.add_argument("--batch", required=True)
    quarantine.add_argument("--job", action="append", required=True, dest="jobs")
    quarantine.add_argument("--expected-count", required=True, type=int)
    quarantine.add_argument("--reason", required=True)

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

    sequence = commands.add_parser("sequence", parents=[_common_parser(queue=True)])
    sequence.add_argument("--arm-receipt", required=True, type=Path)
    sequence.add_argument(
        "--worker-environment",
        type=Path,
        default=Path.home() / ".config/fidb-factory/bsim-worker.env",
    )
    sequence.add_argument(
        "--installed-worker-unit",
        type=Path,
        default=Path.home() / ".config/systemd/user/fidb-bsim-worker@.service",
    )
    sequence.add_argument("--poll-seconds", type=int, default=30)
    sequence.add_argument("--watch", action="store_true")
    sequence.add_argument("--execute", action="store_true")

    worker = commands.add_parser("run", parents=[_common_parser(queue=True)])
    worker.add_argument("--worker-id", required=True)
    worker.add_argument("--worker-ordinal", required=True, type=int)
    worker.add_argument("--worker-allocation", required=True, type=Path)
    worker.add_argument("--chunk-id", required=True)
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--use-synced-queue", action="store_true")

    typed = commands.add_parser("typed-canary")
    typed.add_argument("--project-root", type=Path, default=Path.cwd())
    typed.add_argument("--queue", type=Path, default=DEFAULT_TYPED_CANARY_QUEUE)
    typed_mode = typed.add_mutually_exclusive_group(required=True)
    typed_mode.add_argument("--check", action="store_true")
    typed_mode.add_argument("--execute", action="store_true")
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
    expected_config_sha256 = sha256_file(config.source_path)
    if status.get("config_sha256") != expected_config_sha256:
        mismatches.append("queue digest differs from synchronized authority")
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
        "performance_profile": (
            None
            if config.performance_profile is None
            else config.performance_profile.document()
        ),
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


def _typed_service_authority(root: Path, plan: Mapping[str, Any]) -> tuple[Path, str]:
    execution = _mapping(plan.get("execution"), "plan execution")
    expected_relative = "operations/fidb-bsim-typed-canary-v46.service"
    source = _safe_project_path(
        root,
        execution.get("typed_canary_service_template"),
        "typed-canary service template",
        file=True,
    )
    if source != (root / expected_relative).resolve():
        raise BSimQueueCliError(
            "plan does not select the reviewed typed-canary service"
        )
    digest = _sha(
        execution.get("typed_canary_service_template_sha256"),
        "typed-canary service digest",
    )
    if sha256_file(source) != digest:
        raise BSimQueueCliError("typed-canary service template changed")
    return source, digest


def _typed_terminal_recorder_authority(
    root: Path, plan: Mapping[str, Any]
) -> tuple[Path, str]:
    execution = _mapping(plan.get("execution"), "plan execution")
    expected_relative = "scripts/record_bsim_typed_terminal_v46.py"
    source = _safe_project_path(
        root,
        execution.get("typed_terminal_recorder"),
        "typed terminal recorder",
        file=True,
    )
    if source != (root / expected_relative).resolve():
        raise BSimQueueCliError(
            "plan does not select the reviewed typed terminal recorder"
        )
    digest = _sha(
        execution.get("typed_terminal_recorder_sha256"),
        "typed terminal recorder digest",
    )
    if sha256_file(source) != digest:
        raise BSimQueueCliError("typed terminal recorder changed")
    return source, digest


def _production_service_authority(
    root: Path, plan: Mapping[str, Any]
) -> tuple[Path, str]:
    execution = _mapping(plan.get("execution"), "plan execution")
    expected_relative = "operations/fidb-bsim-worker@.service"
    source = _safe_project_path(
        root,
        execution.get("worker_service_template"),
        "production worker service template",
        file=True,
    )
    if source != (root / expected_relative).resolve():
        raise BSimQueueCliError(
            "plan does not select the reviewed production worker service"
        )
    digest = _sha(
        execution.get("worker_service_template_sha256"),
        "production worker service digest",
    )
    if sha256_file(source) != digest:
        raise BSimQueueCliError("production worker service template changed")
    return source, digest


def _require_production_read_only_handoff(
    root: Path, plan: Mapping[str, Any]
) -> dict[str, object]:
    """Require checkpointed qualification state and absent unused live stores."""

    outputs = _mapping(plan.get("outputs"), "plan outputs")
    work_ledger = _safe_project_path(
        root, outputs.get("work_ledger"), "qualification ledger", file=True
    )
    sidecars = tuple(
        Path(f"{work_ledger}{suffix}") for suffix in ("-wal", "-shm", "-journal")
    )
    if any(path.exists() or path.is_symlink() for path in sidecars):
        raise BSimQueueCliError(
            "qualification ledger is not checkpointed for read-only handoff"
        )
    runtime_root = _safe_project_path(root, outputs.get("runtime_root"), "runtime root")
    unused = (
        runtime_root / "objects",
        runtime_root / "inputs",
        runtime_root / "catalogue.sqlite3",
        runtime_root / "catalogue.sqlite3-wal",
        runtime_root / "catalogue.sqlite3-shm",
        runtime_root / "catalogue.sqlite3-journal",
    )
    if any(path.exists() or path.is_symlink() for path in unused):
        raise BSimQueueCliError(
            "disabled live object/input/catalogue outputs must remain absent"
        )
    return {
        "qualification_ledger": _relative_identity(work_ledger, root),
        "checkpoint_sidecars_absent": [str(path) for path in sidecars],
        "disabled_outputs_absent": [str(path) for path in unused],
    }


def _typed_production_absence(root: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    state = _safe_project_path(
        root, outputs.get("coordinator_database"), "production coordinator state"
    )
    production = _safe_project_path(
        root, outputs.get("production_root"), "production output root"
    )
    if (
        state.exists()
        or state.is_symlink()
        or production.exists()
        or production.is_symlink()
    ):
        raise BSimQueueCliError(
            "typed canary must not overlap initialized production state"
        )
    return {
        "schema_version": "fidb-bsim-typed-canary-production-absence/v1",
        "status": "absent",
        "coordinator_state": state.relative_to(root).as_posix(),
        "production_root": production.relative_to(root).as_posix(),
    }


def _typed_canary_authority(root: Path, config: QueueConfig) -> tuple[
    tuple[Path, dict[str, Any], Path, dict[str, Any], Path],
    dict[str, Any],
    Path,
    Path,
]:
    """Resolve the isolated typed-canary authority and every mutable root."""

    assert_no_chain(config)
    expected_operations = {
        "schedule": {
            "enabled": False,
            "timezone": "Europe/Luxembourg",
            "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
            "start": "00:00",
            "stop_claiming": "23:59",
            "hard_cutoff": None,
            "finish_started_batch": True,
            "chain_batches": False,
            "tail_fill": {
                "enabled": False,
                "max_active_blocks": 1,
                "minimum_idle_slots": 1,
                "conservative_block_minutes": 60,
                "require_estimated_fit_before_cutoff": True,
            },
            "date_overrides": [],
        },
        "resources": {
            "min_available_memory_gib": 0.0,
            "min_free_disk_gib": 0.0,
            "max_load_per_cpu": 0.0,
            "max_temperature_c": 0.0,
        },
        "notifications": {
            "events": [
                "job-failed",
                "job-requeued",
                "queue-drained",
                "resource-blocked",
                "schedule-cutoff",
            ],
            "outbox": None,
            "webhook_url_env": None,
            "webhook_bearer_env": None,
            "timeout_seconds": 10,
        },
        "watchdog": {
            "enabled": False,
            "cancel_grace_seconds": 30,
            "stages": [],
        },
    }
    if (
        not config.armed
        or config.max_workers != 1
        or config.performance_profile is not None
        or config.poll_seconds != 5
        or config.lease_seconds != 7200
        or config.max_attempts != 1
        or config.retry_backoff_seconds != 60
        or config.retry_backoff_max_seconds != 300
        or config.authority_failure_threshold != 1
        or config.operations.document() != expected_operations
        or list(config.batch_order) != ["typed-canary-sqlite"]
        or len(config.batches) != 1
        or config.batches[0].executions != 1
        or config.batches[0].matrices != ("c10-sqlite",)
        or config.batches[0].name != "C10 fresh BSim · isolated SQLite typed canary"
        or config.batches[0].queue_digest is None
    ):
        raise BSimQueueCliError(
            "typed-canary queue is not the exact one-cell authority"
        )
    manifest_path = config.batches[0].plan.resolve()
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
    _campaign_id, campaign_root = validate_bsim_campaign_identity(
        manifest, plan, root, queue_name=config.name
    )
    expected_manifest = _safe_project_path(
        root,
        outputs.get("materialized_manifest"),
        "declared materialized manifest",
        file=True,
    )
    expected_queue = _safe_project_path(
        root,
        outputs.get("typed_canary_queue_authority"),
        "typed-canary queue authority",
        file=True,
    )
    if manifest_path != expected_manifest or config.source_path != expected_queue:
        raise BSimQueueCliError("typed-canary queue differs from generated authority")
    descriptor = _mapping(manifest.get("typed_canary"), "typed canary")
    typed_root = _safe_project_path(
        root, outputs.get("typed_canary_root"), "typed canary root"
    )
    if typed_root != campaign_root / "typed-canary":
        raise BSimQueueCliError(
            "typed-canary root is not the exact isolated runtime path"
        )
    try:
        typed_root.relative_to(campaign_root)
    except ValueError as error:
        raise BSimQueueCliError("typed-canary root escapes the campaign") from error
    state = typed_root / "coordinator.sqlite3"
    production_state = _safe_project_path(
        root, outputs.get("coordinator_database"), "production coordinator state"
    )
    if state == production_state or production_state.is_relative_to(typed_root):
        raise BSimQueueCliError("typed canary overlaps production coordinator state")
    for key in (
        "work_ledger",
        "coordinator_database",
        "materialized_manifest",
        "canary_root",
        "production_root",
        "qualification_root",
        "worker_resolution_root",
        "object_root",
        "input_object_root",
        "receipt_root",
        "evidence_catalogue",
    ):
        value = outputs.get(key)
        if not isinstance(value, str) or not value:
            continue
        other = _safe_project_path(root, value, f"plan {key}")
        if (
            typed_root == other
            or typed_root.is_relative_to(other)
            or other.is_relative_to(typed_root)
        ):
            raise BSimQueueCliError(f"typed-canary root overlaps plan {key}")
    production_root = _safe_project_path(
        root, outputs.get("production_root"), "production output root"
    )
    if (
        production_state.exists()
        or production_state.is_symlink()
        or production_root.exists()
        or production_root.is_symlink()
    ):
        raise BSimQueueCliError(
            "typed canary must run before production state or output exists"
        )
    return (
        (manifest_path, manifest, plan_path, plan, typed_root),
        descriptor,
        typed_root,
        state,
    )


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
    if len(matches) != 1:
        raise BSimQueueCliError("batch does not map to one exact production chunk")
    cell_count = matches[0].get("cell_count")
    source_cell_ids = matches[0].get("source_cell_ids")
    if (
        isinstance(cell_count, bool)
        or not isinstance(cell_count, int)
        or cell_count < 1
        or not isinstance(source_cell_ids, list)
        or len(source_cell_ids) != cell_count
    ):
        raise BSimQueueCliError("production chunk population is invalid")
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
    if any(batch.executions is None for batch in config.batches):
        raise BSimQueueCliError("BSim initialization requires exact batch job counts")
    expected_jobs = sum(int(batch.executions or 0) for batch in config.batches)
    if expected_jobs < 1:
        raise BSimQueueCliError("BSim initialization selected no jobs")
    config_sha256 = sha256_file(config.source_path)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        before = coordinator.status()
        generation = before.get("sync_generation")
        if generation == 0:
            snapshot = coordinator.sync_queue(
                config,
                actor="operator:bsim-sync",
                plan_resolver=resolve_bsim_plan,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_arm_authority_id=None,
                new_config_sha256=config_sha256,
                arm_authority_id=None,
                require_virgin_state=True,
            )
        elif generation == 1:
            _assert_synced(
                before,
                config,
                expected_generation=1,
                expected_jobs=expected_jobs,
            )
            counts = _mapping(before.get("counts"), "coordinator counts")
            if (
                before.get("armed") is not False
                or before.get("paused") is not False
                or before.get("arm_authority_id") is not None
                or counts.get("queued") != expected_jobs
                or any(
                    counts.get(state_name) != 0
                    for state_name in (
                        "blocked",
                        "leased",
                        "running",
                        "complete",
                        "failed",
                    )
                )
                or coordinator.execution_block().get("active") is not False
            ):
                raise BSimQueueCliError(
                    "generation-1 BSim initialization is not an exact replay"
                )
            snapshot = before
        else:
            raise BSimQueueCliError(
                "BSim sync is limited to virgin initialization and exact "
                "generation-1 replay"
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
            expected_current_config_sha256=expected_queue,
            new_config_sha256=expected_predecessor,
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
    if arguments.expected_sync_generation != 1:
        raise BSimQueueCliError("BSim arm requires exact source generation 1")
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
    _require_production_read_only_handoff(root, plan)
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
            "sync_generation": 2,
            "counts": {"queued": arguments.expected_active_jobs},
            "arm_authority_id": arm_receipt["arm_id"],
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
            expected_current_config_sha256=expected_predecessor,
            expected_current_armed=False,
            expected_current_arm_authority_id=None,
            new_config_sha256=expected_queue,
            arm_authority_id=str(arm_receipt["arm_id"]),
            resume_pathological_quarantine_on_guarded_arm=True,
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
    if arguments.expected_sync_generation != 2:
        raise BSimQueueCliError("BSim library admission requires exact generation 2")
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
    arm_document = load_admission_json(arm_path, "arm receipt")
    arm_id = arm_document.get("arm_id")
    if not isinstance(arm_id, str) or not arm_id:
        raise BSimQueueCliError("arm receipt lacks an identity")
    expected_arm_path = runtime_root / "admissions" / f"{arm_id}.json"
    if arm_path != expected_arm_path:
        raise BSimQueueCliError(f"arm receipt must use {expected_arm_path}")
    chunk = _production_chunk_for_batch(manifest, arguments.batch)
    chunk_jobs = int(chunk["cell_count"])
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
            actor="operator:bsim-start", expected_complete=chunk_jobs
        )
        admission = build_library_admission(
            root=root,
            arm_receipt=arm_path,
            batch_id=arguments.batch,
            chunk_id=str(chunk["chunk_id"]),
            sync_generation=arguments.expected_sync_generation,
            expected_batch_jobs=chunk_jobs,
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
            expected_batch_jobs=chunk_jobs,
        )
        _print_json(
            {
                "block": block,
                "admission_receipt": _relative_identity(admission_path, root),
            }
        )
    return 0


class _ProductionSequencerBackend:
    """Bind the pure successor policy to reviewed BSim control operations."""

    def __init__(self, arguments: argparse.Namespace) -> None:
        from .bsim_sequencer import SequencerStop

        self._stop = SequencerStop
        self.root, self.state, queue = _paths(arguments, require_queue=True)
        assert queue is not None
        self.queue = queue
        self.config = QueueConfig.load(queue, self.root)
        if not self.config.armed:
            raise SequencerStop("authority", "sequencer requires an armed queue")
        self.authority = _config_authority(self.root, self.config, state=self.state)
        (
            self.manifest_path,
            self.manifest,
            self.plan_path,
            self.plan,
            self.runtime_root,
        ) = self.authority
        self.arm_receipt = _inside_project(
            arguments.arm_receipt, self.root, "arm receipt"
        )
        self.worker_environment = arguments.worker_environment.expanduser().absolute()
        self.installed_worker_unit = (
            arguments.installed_worker_unit.expanduser().absolute()
        )
        self._allocation_paths: dict[str, Path] = {}
        self._chunks: dict[str, dict[str, Any]] = {}
        self._generation_paths: dict[str, Path] = {}
        self._prepared_admission: "SequencerAdmission | None" = None

    def _coordinator(self) -> Coordinator:
        return Coordinator(self.state, self.root, expected_workload="bsim")

    def _cli(self, *arguments: object) -> dict[str, Any]:
        command = isolated_bsim_cli_command(self.root, "bsim-queue", *arguments)
        delimiter = command.index("--")
        command[delimiter:delimiter] = ["--authority-queue", str(self.queue)]
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
        )
        try:
            document = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise self._stop(
                "runtime",
                f"supported BSim command returned invalid JSON: {completed.stderr.strip()}",
            ) from error
        if completed.returncode != 0:
            raise self._stop(
                "runtime",
                f"supported BSim command refused: {completed.stderr.strip()}",
            )
        if not isinstance(document, dict):
            raise self._stop("integrity", "supported BSim command returned no object")
        return document

    def authority_token(self) -> str:
        service, service_sha256 = _production_service_authority(self.root, self.plan)
        if (
            not self.installed_worker_unit.is_file()
            or self.installed_worker_unit.is_symlink()
            or sha256_file(self.installed_worker_unit) != service_sha256
        ):
            raise self._stop(
                "identity", "installed worker unit differs from reviewed authority"
            )
        with self._coordinator() as coordinator:
            status = coordinator.status()
        validate_arm_receipt(
            root=self.root,
            receipt_path=self.arm_receipt,
            state=self.state,
            queue=self.queue,
            predecessor_queue=_disarmed_queue_for_plan(self.root, self.plan),
            plan=self.plan_path,
            manifest=self.manifest_path,
            config=self.config,
            status=status,
        )
        return _canonical_sha256(
            {
                "queue": sha256_file(self.queue),
                "plan": sha256_file(self.plan_path),
                "manifest": sha256_file(self.manifest_path),
                "arm": sha256_file(self.arm_receipt),
                "service": sha256_file(service),
                "installed_service": sha256_file(self.installed_worker_unit),
                "config_sha256": status.get("config_sha256"),
                "arm_authority_id": status.get("arm_authority_id"),
                "sync_generation": status.get("sync_generation"),
            }
        )

    def snapshot(self) -> Mapping[str, object]:
        with self._coordinator() as coordinator:
            snapshot = coordinator.sequencer_status()
        batches = snapshot.get("batches")
        if not isinstance(batches, list):
            raise self._stop("integrity", "coordinator batch projection is invalid")
        for batch in batches:
            if not isinstance(batch, dict) or not isinstance(
                batch.get("batch_id"), str
            ):
                raise self._stop("integrity", "coordinator batch identity is invalid")
            chunk = _production_chunk_for_batch(self.manifest, str(batch["batch_id"]))
            batch["expected_jobs"] = int(chunk["cell_count"])
        return snapshot

    def finish(self, batch_id: str, expected_terminal: int) -> None:
        with self._coordinator() as coordinator:
            block = coordinator.execution_block()
            if block.get(
                "batch_id"
            ) != batch_id or not coordinator.finish_active_block_if_drained(
                expected_terminal=expected_terminal,
                actor="operator:bsim-sequencer",
            ):
                raise self._stop(
                    "integrity", "coordinator refused exact terminal block closure"
                )

    def doctor(self, batch_id: str) -> None:
        document = self._cli(
            "doctor",
            "--project-root",
            self.root,
            "--state",
            self.state,
            "--batch",
            batch_id,
        )
        if document.get("schema_version") != "fidb-bsim-queue-incident-report/v1":
            raise self._stop("integrity", "BSim doctor returned an invalid report")

    def operations_preflight(self) -> None:
        document = self._cli(
            "preflight",
            "--project-root",
            self.root,
            "--state",
            self.state,
            "--queue",
            self.queue,
        )
        if document.get("ready") is not True or document.get("queue_armed") is not True:
            raise self._stop("runtime", "operations preflight is not ready")

    def resolution_preflight(self, batch_id: str) -> None:
        document = self._cli(
            "resolve-preflight",
            "--project-root",
            self.root,
            "--state",
            self.state,
            "--batch",
            batch_id,
        )
        summary = document.get("summary")
        if not isinstance(summary, dict) or summary.get("ready") is not True:
            raise self._stop("authority", "resolution preflight is not ready")

    def resolve_workers(self, batch_id: str) -> "SequencerWorkerAllocation":
        from .bsim_sequencer import WorkerAllocation as SequencerWorkerAllocation

        chunk = _production_chunk_for_batch(self.manifest, batch_id)
        outputs = _mapping(self.plan.get("outputs"), "plan outputs")
        qualification_root = _safe_project_path(
            self.root, outputs.get("qualification_root"), "qualification root"
        )
        stratum_id = chunk.get("workload_stratum_id")
        if not isinstance(stratum_id, str) or not stratum_id:
            raise self._stop("authority", "production chunk lacks a stratum")
        receipt = resolve_from_files(
            project_root=self.root,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            chunk_id=str(chunk["chunk_id"]),
            qualification_path=qualification_root / f"{stratum_id}.json",
        )
        resolution_root = _safe_project_path(
            self.root,
            outputs.get("worker_resolution_root"),
            "worker resolution root",
        )
        receipt_id = canonical_resource_sha256(receipt)
        receipt_path = resolution_root / f"sequencer-{receipt_id}.json"
        if receipt_path.exists() or receipt_path.is_symlink():
            if _load_json(receipt_path, "worker resolution receipt") != receipt:
                raise self._stop("integrity", "worker resolution identity conflict")
        else:
            write_receipt_exclusive(receipt_path, receipt)
        if receipt.get("status") != "pass" or receipt.get("blockers") != []:
            raise self._stop(
                "resource", f"worker allocation refused: {receipt.get('blockers')}"
            )
        workers = _positive(receipt.get("resolved_workers"), "resolved workers")
        if workers > min(MAX_BSIM_WORKERS, self.config.max_workers):
            raise self._stop("resource", "worker allocation exceeds the queue cap")
        self._allocation_paths[batch_id] = receipt_path
        self._chunks[batch_id] = chunk
        return SequencerWorkerAllocation(workers, str(receipt_path))

    def active_admission(self, batch_id: str) -> "SequencerAdmission":
        from .bsim_sequencer import Admission as SequencerAdmission

        with self._coordinator() as coordinator:
            block = coordinator.execution_block()
            status = coordinator.status()
        admission_id = block.get("admission_id")
        if (
            block.get("active") is not True
            or block.get("batch_id") != batch_id
            or not isinstance(admission_id, str)
        ):
            raise self._stop("integrity", "active admission does not match the batch")
        chunk = _production_chunk_for_batch(self.manifest, batch_id)
        path = self.runtime_root / "admissions" / f"{admission_id}.json"
        receipt = validate_library_admission(
            root=self.root,
            receipt_path=path,
            arm_receipt=self.arm_receipt,
            block=block,
            status=status,
            expected_chunk_id=str(chunk["chunk_id"]),
            expected_batch_jobs=int(chunk["cell_count"]),
        )
        return SequencerAdmission(
            str(receipt["admission_id"]), batch_id, str(receipt["chunk_id"])
        )

    def admit(self, batch_id: str, expected_jobs: int) -> "SequencerAdmission":
        with self._coordinator() as coordinator:
            status = coordinator.status()
        document = self._cli(
            "start-block",
            "--project-root",
            self.root,
            "--state",
            self.state,
            "--queue",
            self.queue,
            "--batch",
            batch_id,
            "--expected-sync-generation",
            2,
            "--expected-active-jobs",
            _active_jobs(status),
            "--arm-receipt",
            self.arm_receipt,
        )
        block = document.get("block")
        if not isinstance(block, dict) or block.get("batch_id") != batch_id:
            raise self._stop("integrity", "supported admission selected another batch")
        if expected_jobs != int(
            _production_chunk_for_batch(self.manifest, batch_id)["cell_count"]
        ):
            raise self._stop("integrity", "queue population differs from the chunk")
        return self.active_admission(batch_id)

    def install_worker_configuration(
        self,
        admission: "SequencerAdmission",
        allocation: "SequencerWorkerAllocation",
    ) -> str:
        self.authority_token()
        snapshot = self.snapshot()
        block = _mapping(snapshot.get("execution_block"), "execution block")
        if (
            snapshot.get("armed") is not True
            or snapshot.get("paused") is not False
            or block.get("active") is not True
            or block.get("batch_id") != admission.batch_id
            or block.get("admission_id") != admission.admission_id
        ):
            raise self._stop(
                "pause", "admission stopped before worker configuration install"
            )
        batch_id = admission.batch_id
        allocation_path = self._allocation_paths.get(batch_id)
        chunk = self._chunks.get(batch_id)
        if allocation_path is None or chunk is None:
            raise self._stop("integrity", "allocation is not bound to the admission")
        admission_document = load_admission_json(
            self.runtime_root / "admissions" / f"{admission.admission_id}.json",
            "library admission",
        )
        _generation_id, generation_path = ensure_allocation_generation(
            root=self.root,
            runtime_root=self.runtime_root,
            admission=admission_document,
            queue_sha256=sha256_file(self.queue),
            plan_sha256=sha256_file(self.plan_path),
            manifest_sha256=sha256_file(self.manifest_path),
            resolved_workers=allocation.workers,
        )
        self._generation_paths[batch_id] = generation_path
        values = {
            "FIDB_BSIM_QUEUE": self.queue.relative_to(self.root).as_posix(),
            "FIDB_BSIM_STATE": self.state.relative_to(self.root).as_posix(),
            "FIDB_BSIM_WORKER_ALLOCATION": allocation_path.relative_to(
                self.root
            ).as_posix(),
            "FIDB_BSIM_CHUNK_ID": str(chunk["chunk_id"]),
        }
        body = "".join(f"{name}={value}\n" for name, value in values.items())
        _atomic_worker_environment(self.worker_environment, body)
        self._prepared_admission = admission
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def launch_workers(self, workers: int) -> tuple[str, ...]:
        self.authority_token()
        admission = self._prepared_admission
        snapshot = self.snapshot()
        block = _mapping(snapshot.get("execution_block"), "execution block")
        if (
            admission is None
            or snapshot.get("armed") is not True
            or snapshot.get("paused") is not False
            or block.get("active") is not True
            or block.get("batch_id") != admission.batch_id
            or block.get("admission_id") != admission.admission_id
        ):
            raise self._stop("pause", "admission stopped before worker launch")
        fragment = subprocess.run(
            [
                "/usr/bin/systemctl",
                "--user",
                "show",
                "fidb-bsim-worker@1.service",
                "--property=FragmentPath",
                "--value",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        fragment_path = Path(fragment.stdout.strip())
        if (
            fragment.returncode != 0
            or fragment_path.resolve() != self.installed_worker_unit.resolve()
            or not fragment_path.is_file()
            or fragment_path.is_symlink()
            or sha256_file(fragment_path) != sha256_file(self.installed_worker_unit)
        ):
            raise self._stop("identity", "loaded worker unit differs from authority")
        listed = subprocess.run(
            [
                "/usr/bin/systemctl",
                "--user",
                "list-units",
                "--all",
                "--no-legend",
                "--plain",
                "fidb-bsim-worker@*.service",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if listed.returncode != 0:
            raise self._stop("runtime", "worker unit inspection failed")
        pattern = re.compile(
            r"^fidb-bsim-worker@(\d+)\.service\s+.*\s(active|activating)\s"
        )
        for line in listed.stdout.splitlines():
            match = pattern.match(line)
            if match and int(match.group(1)) > workers:
                raise self._stop("resource", "active worker exceeds fresh allocation")
        units = tuple(
            f"fidb-bsim-worker@{ordinal}.service" for ordinal in range(1, workers + 1)
        )
        started = subprocess.run(
            ["/usr/bin/systemctl", "--user", "start", *units],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if started.returncode != 0:
            raise self._stop(
                "runtime", f"worker launch failed: {started.stderr.strip()}"
            )
        return units

    def record(
        self,
        admission: "SequencerAdmission",
        allocation: "SequencerWorkerAllocation",
        configuration: str,
        units: tuple[str, ...],
    ) -> str:
        allocation_path = self._allocation_paths[admission.batch_id]
        generation_path = self._generation_paths[admission.batch_id]
        core = {
            "schema_version": "fidb-bsim-sequencer-launch/v1",
            "admission_id": admission.admission_id,
            "batch_id": admission.batch_id,
            "chunk_id": admission.chunk_id,
            "allocation": _relative_identity(allocation_path, self.root),
            "allocation_generation": _relative_identity(generation_path, self.root),
            "resolved_workers": allocation.workers,
            "worker_environment": str(self.worker_environment),
            "worker_environment_sha256": configuration,
            "units": list(units),
            "authority_token": self.authority_token(),
        }
        receipt_id = _canonical_sha256(core)
        document = {**core, "receipt_id": receipt_id}
        path = self.runtime_root / "sequencer-receipts" / f"{receipt_id}.json"
        _write_json_exact(path, document)
        return str(path)


def _write_json_exact(path: Path, document: Mapping[str, object]) -> None:
    body = json.dumps(document, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or path.read_text(encoding="utf-8") != body:
            raise BSimQueueCliError(f"receipt identity conflict: {path}")
        return
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    try:
        os.write(descriptor, body.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _atomic_worker_environment(path: Path, body: str) -> None:
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if parent.is_symlink() or parent.resolve() != parent.absolute():
        raise BSimQueueCliError("worker environment parent is unsafe")
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
        ):
            raise BSimQueueCliError("worker environment is unsafe")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
    temporary_path = Path(temporary)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


def _sequence(arguments: argparse.Namespace) -> int:
    from .bsim_sequencer import advance_once

    if not arguments.execute:
        raise BSimQueueCliError("sequencer state changes require explicit --execute")
    if arguments.poll_seconds < 1 or arguments.poll_seconds > 300:
        raise BSimQueueCliError("sequencer poll seconds must be within 1..300")
    _require_production_execution_enabled()
    backend = _ProductionSequencerBackend(arguments)
    lock_path = backend.runtime_root / ".bsim-sequencer.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        while True:
            result = advance_once(backend)
            _print_json(result)
            status = result.get("status")
            if status == "stopped":
                return 1
            if not arguments.watch or status == "complete":
                return 0
            time.sleep(arguments.poll_seconds)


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


def _typed_canary_chunk(manifest: Mapping[str, Any], chunk_id: str) -> dict[str, Any]:
    descriptor = _mapping(manifest.get("typed_canary"), "typed canary")
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    rows = chunks.get("canary_chunks")
    if not isinstance(rows, list) or chunk_id != descriptor.get("chunk_id"):
        raise BSimQueueCliError("typed worker does not select the sealed canary")
    matches = [
        dict(row)
        for row in rows
        if isinstance(row, dict) and row.get("chunk_id") == chunk_id
    ]
    if (
        len(matches) != 1
        or matches[0].get("kind") != "canary"
        or matches[0].get("cell_count") != 1
        or matches[0].get("source_cell_ids") != [descriptor.get("source_cell_id")]
        or descriptor.get("production_admission_effect") != "none"
    ):
        raise BSimQueueCliError("typed-canary chunk differs from its descriptor")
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
    typed_canary: bool = False,
) -> WorkerAllocation:
    """Validate the short-lived receipt immediately before the claim session."""

    if config.max_workers > MAX_BSIM_WORKERS:
        raise BSimQueueCliError("BSim queue exceeds the conservative ten-worker cap")
    if typed_canary and config.max_workers != 1:
        raise BSimQueueCliError("typed-canary queue must use exactly one worker")
    if worker_ordinal < 1:
        raise BSimQueueCliError("worker ordinal must be positive")
    if not block.get("active") or not isinstance(block.get("batch_id"), str):
        raise BSimQueueCliError("run requires one explicitly admitted library block")
    batch_id = str(block["batch_id"])
    if typed_canary and batch_id != "typed-canary-sqlite":
        raise BSimQueueCliError("typed canary admitted an unexpected batch")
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
    chunk = (
        _typed_canary_chunk(manifest, chunk_id)
        if typed_canary
        else _production_chunk(manifest, chunk_id)
    )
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
    qualification_path: Path | None
    if typed_canary:
        qualification_path = None
    else:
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
        normalized_chunk.get("kind") != ("canary" if typed_canary else "production")
        or normalized_chunk.get("chunk_id") != chunk_id
        or normalized_chunk.get("library_id") != library_id
        or normalized_chunk.get("workload_stratum_id") != stratum_id
        or normalized_chunk.get("source_cell_ids") != source_ids
    ):
        raise BSimQueueCliError(
            "worker allocation differs from the exact admitted chunk"
        )
    resolved_workers = _positive(
        validated.get("resolved_workers"), "resolved worker count"
    )
    if resolved_workers > MAX_BSIM_WORKERS or resolved_workers > config.max_workers:
        raise BSimQueueCliError("resolved workers exceed the BSim/queue ceiling")
    if typed_canary and resolved_workers != 1:
        raise BSimQueueCliError("typed-canary allocation must resolve one worker")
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
    campaign_root = _safe_project_path(
        root, outputs.get("runtime_root"), "runtime root"
    )
    runtime_root = (
        _safe_project_path(root, outputs.get("typed_canary_root"), "typed canary root")
        if typed_canary
        else campaign_root
    )
    production_root = (
        runtime_root / "publication"
        if typed_canary
        else _safe_project_path(root, outputs.get("production_root"), "production root")
    )
    try:
        production_root.relative_to(runtime_root)
    except ValueError as error:
        raise BSimQueueCliError(
            "publication output escapes the runtime root"
        ) from error
    retention = _mapping(plan.get("retention"), "plan retention")
    prune = retention.get("prune_disposable_copied_work_after_durable_pass_receipt")
    if not isinstance(prune, bool):
        raise BSimQueueCliError("plan lacks an exact capture retention decision")
    try:
        runtime_identity = validate_runtime_identity(root, plan)
    except BSimRuntimeError as error:
        raise BSimQueueCliError(str(error)) from error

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
        runtime_identity=runtime_identity,
    )


def _rehash_worker_execution_authority(
    root: Path, allocation: WorkerAllocation
) -> dict[str, object]:
    """Revalidate mutable executor bytes immediately before each capture spawn."""

    files = (
        (allocation.queue_path, allocation.queue_sha256, "queue authority"),
        (allocation.manifest_path, allocation.manifest_sha256, "materialized manifest"),
        (allocation.plan_path, allocation.plan_sha256, "generated plan"),
        (allocation.receipt_path, allocation.receipt_sha256, "worker allocation"),
        (
            allocation.capture_driver,
            allocation.capture_driver_sha256,
            "capture driver",
        ),
    )
    identities: dict[str, dict[str, object]] = {}
    for path, expected_sha256, label in files:
        resolved = path.resolve()
        try:
            relative = resolved.relative_to(root.resolve()).as_posix()
        except ValueError as error:
            raise BSimQueueCliError(f"{label} escapes the project root") from error
        if (
            not resolved.is_file()
            or resolved.is_symlink()
            or sha256_file(resolved) != expected_sha256
        ):
            raise BSimQueueCliError(f"{label} changed after worker allocation")
        identities[label] = {
            "path": relative,
            "bytes": resolved.stat().st_size,
            "sha256": expected_sha256,
        }

    execution = _mapping(allocation.plan.get("execution"), "plan execution")
    code_identity = _validate_executor_code_identity(root, execution)
    if code_identity != allocation.executor_code_identity:
        raise BSimQueueCliError("executor code changed after worker allocation")
    profile = _mapping(allocation.plan.get("profile"), "plan profile")
    try:
        import_identity = validate_python_import_authority(profile, root)
    except BSimRuntimeError as error:
        raise BSimQueueCliError(str(error)) from error
    recorded_runtime = allocation.runtime_identity
    if not isinstance(recorded_runtime, Mapping):
        raise BSimQueueCliError("worker lacks its allocated runtime identity")
    sealed_runtime = _mapping(
        recorded_runtime.get("sealed_runtime"), "allocated sealed runtime"
    )
    expected_import_identity = {
        "python": sealed_runtime.get("python"),
        "native_runtime_libraries": sealed_runtime.get("native_runtime_libraries"),
    }
    if import_identity != expected_import_identity:
        raise BSimQueueCliError("Python import runtime changed after worker allocation")
    return {
        "files": identities,
        "executor_code_identity": code_identity,
        "python_import_identity": import_identity,
    }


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
    arm_authority_id = status.get("arm_authority_id")
    if not isinstance(arm_authority_id, str) or not arm_authority_id:
        raise BSimQueueCliError("coordinator lacks a durable arm authority")
    expected_arm_path = (
        allocation.runtime_root / "admissions" / f"{arm_authority_id}.json"
    )
    if arm_path != expected_arm_path:
        raise BSimQueueCliError(
            "library admission does not use the durable canonical arm receipt"
        )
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
    del root
    if not allocation.allocation_generation_id:
        raise BSimQueueCliError("worker lacks a global allocation generation")
    lock_root = (
        allocation.runtime_root / "worker-slots" / (allocation.allocation_generation_id)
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
) -> list[str]:
    inventory = _mapping(checked.get("object_inventory"), "sealed object inventory")
    profile = _mapping(allocation.plan.get("profile", {}), "plan profile")
    runtime_identity = allocation.runtime_identity
    if not isinstance(runtime_identity, dict):
        raise BSimQueueCliError("worker lacks the sealed runtime identity")
    sealed_runtime = _mapping(
        runtime_identity.get("sealed_runtime"), "sealed runtime identity"
    )
    command = isolated_python_command(
        sealed_runtime,
        allocation.capture_driver,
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
        "--h2-round-trip",
    )
    if profile.get("require_worker_cgroup_evidence") is True:
        evidence_path = allocation.worker_runtime_evidence_path
        evidence_sha256 = _sha(
            allocation.worker_runtime_evidence_sha256,
            "worker runtime evidence digest",
        )
        if evidence_path is None:
            raise BSimQueueCliError("worker lacks required cgroup evidence")
        command.extend(
            [
                "--worker-runtime-evidence",
                str(evidence_path),
                "--expected-worker-runtime-sha256",
                evidence_sha256,
            ]
        )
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
    environment: Mapping[str, str],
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
            env=dict(environment),
        )
        timed_out = False
        try:
            returncode = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            returncode = _terminate_capture_process_group(
                process, termination_grace_seconds
            )
        except BaseException:
            _terminate_capture_process_group(process, termination_grace_seconds)
            raise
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


def _terminate_capture_process_group(
    process: subprocess.Popen[bytes], termination_grace_seconds: int
) -> int:
    """Boundedly terminate and reap one isolated capture process group."""

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return process.wait()
    try:
        return process.wait(timeout=termination_grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return process.wait()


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


def _bind_worker_runtime_evidence(
    *,
    root: Path,
    allocation: WorkerAllocation,
    worker_id: str,
    worker_ordinal: int,
    expected_unit: str | None = None,
    state: Path | None = None,
) -> WorkerAllocation:
    sandbox: dict[str, Any] = {}
    if expected_unit is not None:
        service_source, service_sha256 = _typed_service_authority(root, allocation.plan)
        sandbox = {
            "typed_sandbox_root": allocation.runtime_root,
            "typed_service_source": service_source,
            "typed_service_sha256": service_sha256,
            "project_root": root,
        }
        unit = expected_unit
    else:
        unit = f"fidb-bsim-worker@{worker_ordinal}.service"
        if state is None:
            raise BSimQueueCliError(
                "production worker runtime evidence lacks coordinator state"
            )
    document = {
        **_worker_cgroup_document(
            worker_id,
            worker_ordinal,
            expected_unit=unit,
            **sandbox,
        ),
        "observed_at": datetime.now(UTC).isoformat(),
    }
    if expected_unit is None:
        assert state is not None
        service_source, service_sha256 = _production_service_authority(
            root, allocation.plan
        )
        cgroup_path = str(document["cgroup_path"])
        document["sandbox"] = _production_systemd_sandbox_document(
            root=root,
            runtime_root=allocation.runtime_root,
            state=state.resolve(),
            allocation=allocation,
            worker_id=worker_id,
            unit=unit,
            cgroup_path=cgroup_path,
            service_source=service_source,
            service_sha256=service_sha256,
        )
    identity = _canonical_sha256(
        {
            "domain": "fidb-bsim-worker-runtime-evidence-v1",
            "document": document,
        }
    )
    path = allocation.runtime_root / "worker-runtime" / f"{identity}.json"
    if path.exists() or path.is_symlink():
        if (
            not path.is_file()
            or _load_json(path, "worker runtime evidence") != document
        ):
            raise BSimQueueCliError("worker runtime evidence identity conflict")
    else:
        try:
            _write_json_exclusive(path, document)
        except FileExistsError:
            if _load_json(path, "worker runtime evidence") != document:
                raise BSimQueueCliError("worker runtime evidence publication race")
    evidence_sha256 = sha256_file(path)
    return replace(
        allocation,
        worker_runtime_evidence_path=path,
        worker_runtime_evidence_sha256=evidence_sha256,
        worker_runtime_evidence=document,
    )


def _admitted_reconciliation(capture: Mapping[str, Any]) -> dict[str, Any]:
    """Return the reviewed reconciliation admission for a publishable capture."""

    reconciliation = _mapping(capture.get("reconciliation"), "capture reconciliation")
    admission = _mapping(
        reconciliation.get("admission"), "capture reconciliation admission"
    )
    observed = (reconciliation.get("status"), admission.get("status"))
    if observed not in {
        ("pass", "admitted-complete"),
        ("partial", "admitted-partial"),
    }:
        raise BSimCellFailure(
            "capture reconciliation is not admitted by the reviewed completeness policy"
        )
    return dict(admission)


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
    reconciliation_admission = _admitted_reconciliation(capture)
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
        "reconciliation_admission": reconciliation_admission,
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
        allocation.runtime_root,
    )
    os.replace(staging, final)
    _fsync_directory_chains(
        [
            final,
            final.parent,
            staging.parent,
            *(path.parent for path in final.rglob("*") if path.is_file()),
        ],
        allocation.runtime_root,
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
        scratch_root=capture_output.parent / "verification-tmp",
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


def _write_failure_evidence_best_effort(
    attempt_root: Path | None, lease: Mapping[str, Any], error: BaseException
) -> None:
    """Retain auxiliary failure evidence without weakening the durable stop."""

    try:
        _write_failure_evidence(attempt_root, lease, error)
    except Exception as evidence_error:  # pragma: no cover - reporting fallback
        print(
            f"warning: durable BSim stop recorded but failure evidence could not "
            f"be written: {evidence_error}",
            file=sys.stderr,
            flush=True,
        )


def _durably_stop_failed_claim(
    *,
    coordinator: Coordinator,
    lease: Mapping[str, Any],
    attempt_root: Path | None,
    error: BaseException,
    durable_message: str,
    retryable: bool,
    failure_class: str,
    pause_reason: str | None,
    pathological: bool = False,
    quarantine_on_terminal: bool = False,
) -> None:
    """Fence the failed lease before best-effort file evidence."""

    try:
        coordinator.fail(
            str(lease["job_id"]),
            str(lease["lease_token"]),
            int(lease["lease_generation"]),
            durable_message,
            retryable=retryable,
            failure_class=failure_class,
            pathological=pathological,
            quarantine_on_terminal=quarantine_on_terminal,
            pause_reason=pause_reason,
        )
    except LeaseConflictError:
        pass
    _write_failure_evidence_best_effort(attempt_root, lease, error)


def _execute_claim(
    *,
    coordinator: Coordinator,
    state: Path,
    root: Path,
    config: QueueConfig,
    allocation: WorkerAllocation,
    preflight_authority: BSimPreflightAuthority,
    lease: dict[str, Any],
    quarantine_local_failures: bool = False,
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
                    "worker_runtime_evidence_sha256": (
                        allocation.worker_runtime_evidence_sha256 or None
                    ),
                }
            )

        attempt_root, capture_output, staging = _attempt_paths(root, allocation, lease)
        command = _capture_command(
            root=root,
            allocation=allocation,
            lease=lease,
            checked=checked,
            capture_output=capture_output,
        )
        profile = _mapping(allocation.plan.get("profile"), "plan profile")
        try:
            environment = minimal_runtime_environment(
                profile,
                attempt_root / "capture-driver-home",
                temp_root=attempt_root / "tmp",
            )
        except BSimRuntimeError as error:
            raise BSimQueueCliError(str(error)) from error
        with _stage(coordinator, heartbeat, lease, "fresh-bsim-capture") as details:
            # The worker is intentionally long-lived, while the checkout and
            # system runtime remain host-visible. Rehash the full sealed
            # executor immediately before every child spawn so post-start
            # drift cannot reach the capture driver's top-level imports.
            refreshed = _rehash_worker_execution_authority(root, allocation)
            details["pre_exec_authority_sha256"] = _canonical_sha256(refreshed)
            run = _run_capture_process(
                command,
                attempt_root=attempt_root,
                environment=environment,
                timeout_seconds=allocation.outer_timeout_seconds,
                termination_grace_seconds=allocation.termination_grace_seconds,
            )
            details.update(run)
        capture = _load_json(capture_output / "capture-result.json", "capture result")
        if (
            capture.get("schema_version") != CAPTURE_RESULT_SCHEMA
            or capture.get("capture_method") != CAPTURE_METHOD
        ):
            raise BSimQueueCliError("fresh capture result has an unsupported contract")
        if capture.get("status") != "pass":
            raise BSimCellFailure("fresh capture result is not a supported pass")

        with _stage(
            coordinator, heartbeat, lease, "independent-bsim-verification"
        ) as details:
            verification = verify_capture_output(
                project_root=root,
                output=capture_output,
                capture=capture,
                plan=allocation.plan,
                scratch_root=attempt_root / "verification-tmp",
            )
            if verification.get("schema_version") != INDEPENDENT_VERIFICATION_SCHEMA:
                raise BSimQueueCliError(
                    "independent capture verification has an unsupported contract"
                )
            if verification.get("status") != "pass":
                raise BSimCellFailure("independent capture verification did not pass")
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
        if allocation.worker_runtime_evidence_path is not None:
            result["worker_runtime_evidence"] = _relative_identity(
                allocation.worker_runtime_evidence_path, root
            )
        heartbeat.check()
        coordinator.complete(job_id, token, generation, result=result)
        print(f"{job_id}: complete: {result['cell_seal']['path']}", flush=True)
        return True
    except KeyboardInterrupt:
        error = BSimCaptureProcessError("worker interrupted")
        _durably_stop_failed_claim(
            coordinator=coordinator,
            lease=lease,
            attempt_root=attempt_root,
            error=error,
            durable_message=str(error),
            retryable=True,
            failure_class="worker:interrupted",
            pause_reason=f"BSim dispatch stopped on first failure: {job_id}",
        )
        raise
    except Exception as error:
        retryable = isinstance(error, (BSimCaptureProcessError, OSError))
        local_failure = quarantine_local_failures and isinstance(
            error, (BSimCaptureProcessError, BSimCellFailure)
        )
        _durably_stop_failed_claim(
            coordinator=coordinator,
            lease=lease,
            attempt_root=attempt_root,
            error=error,
            durable_message=f"{type(error).__name__}: {error}",
            retryable=retryable,
            failure_class=(
                f"bsim-cell:{type(error).__name__}"
                if local_failure
                else f"bsim-systemic:{type(error).__name__}"
            ),
            pause_reason=(
                None
                if local_failure
                else (
                    f"BSim dispatch stopped on systemic failure: {job_id}: "
                    f"{type(error).__name__}"
                )
            ),
            pathological=local_failure and not retryable,
            quarantine_on_terminal=local_failure and retryable,
        )
        print(f"error: {job_id}: {error}", file=sys.stderr, flush=True)
        return local_failure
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
                or status.get("config_sha256") != sha256_file(config.source_path)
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
        profile = _mapping(allocation.plan.get("profile", {}), "plan profile")
        if profile.get("require_worker_cgroup_evidence") is True:
            allocation = _bind_worker_runtime_evidence(
                root=root,
                allocation=allocation,
                worker_id=arguments.worker_id,
                worker_ordinal=arguments.worker_ordinal,
                state=state,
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
                if (
                    current.get("batch_id") != allocation.batch_id
                    or current.get("admission_id") != allocation.admission_id
                    or current.get("claim_batch_ids") != [allocation.batch_id]
                ):
                    raise BSimQueueCliError(
                        "explicit BSim library admission changed; worker will not chain"
                    )
                lease = coordinator.claim(
                    arguments.worker_id,
                    pool=EXECUTOR,
                    workload="bsim",
                    batch_id=allocation.batch_id,
                    expected_admission_id=allocation.admission_id,
                )
                if lease is None:
                    if coordinator.finish_active_block_if_drained(
                        actor=arguments.worker_id,
                        expected_terminal=int(allocation.chunk["cell_count"]),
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
                    quarantine_local_failures=True,
                )
                if not succeeded:
                    return 1
                drained = coordinator.finish_active_block_if_drained(
                    actor=arguments.worker_id,
                    expected_terminal=int(allocation.chunk["cell_count"]),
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


def _validate_typed_canary_result(
    *,
    root: Path,
    result_path: Path,
    authority: tuple[Path, dict[str, Any], Path, dict[str, Any], Path],
    descriptor: Mapping[str, Any],
    typed_root: Path,
    state: Path,
    queue_path: Path,
) -> dict[str, Any]:
    result = _load_json(result_path, "typed-canary result")
    result_id = result.get("result_id")
    core = {key: value for key, value in result.items() if key != "result_id"}
    if (
        result.get("schema_version") != TYPED_CANARY_RESULT_SCHEMA
        or result.get("status") != "pass"
        or result.get("production_admission_effect") != "none"
        or result.get("counts_toward_stratum_qualification") is not False
        or result.get("typed_canary") != dict(descriptor)
        or result_id
        != _canonical_sha256(
            {"domain": "fidb-bsim-c10-typed-canary-result-v1", "result": core}
        )
    ):
        raise BSimQueueCliError("typed-canary result is not an exact pass")
    manifest_path, _manifest, plan_path, plan, _ = authority
    for key, expected in (
        ("queue", queue_path),
        ("plan", plan_path),
        ("manifest", manifest_path),
    ):
        _referenced_file(
            result.get(key), root, f"typed-canary {key}", expected=expected
        )
    for key in (
        "admission",
        "worker_allocation",
        "allocation_generation",
        "worker_runtime_evidence",
        "cell_seal",
    ):
        path = _referenced_file(result.get(key), root, f"typed-canary {key}")
        try:
            path.relative_to(typed_root)
        except ValueError as error:
            raise BSimQueueCliError(
                f"typed-canary {key} escapes its isolated root"
            ) from error
    if result.get("coordinator_state") != state.relative_to(root).as_posix():
        raise BSimQueueCliError("typed-canary result binds a different coordinator")
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    expected_absence = {
        "schema_version": "fidb-bsim-typed-canary-production-absence/v1",
        "status": "absent",
        "coordinator_state": str(outputs.get("coordinator_database")),
        "production_root": str(outputs.get("production_root")),
    }
    invariant = _mapping(
        result.get("production_state_invariant"),
        "typed-canary production-state invariant",
    )
    if (
        invariant.get("before") != expected_absence
        or invariant.get("after") != expected_absence
    ):
        raise BSimQueueCliError(
            "typed-canary result does not prove production stayed absent"
        )
    status = _mapping(result.get("queue_status"), "typed-canary queue status")
    counts = _mapping(status.get("counts"), "typed-canary counts")
    block = _mapping(result.get("execution_block"), "typed-canary execution block")
    if (
        status.get("sync_generation") != 1
        or status.get("armed") is not True
        or status.get("paused") is not False
        or status.get("config_sha256") != sha256_file(queue_path)
        or counts.get("complete") != 1
        or any(
            counts.get(name) != 0
            for name in ("blocked", "queued", "leased", "running", "failed")
        )
        or block.get("active") is not False
    ):
        raise BSimQueueCliError("typed-canary result lacks one drained passing job")
    return result


def _validate_typed_terminal_evidence(
    *,
    root: Path,
    typed_root: Path,
    result_path: Path,
    result: Mapping[str, Any],
    authority: tuple[Path, dict[str, Any], Path, dict[str, Any], Path],
    descriptor: Mapping[str, Any],
) -> dict[str, Any]:
    """Bind a durable exited/0 systemd outcome to the exact typed result."""

    _manifest_path, _manifest, _plan_path, plan, _runtime_root = authority
    plan_typed = _mapping(plan.get("typed_canary"), "plan typed canary")
    unit = descriptor.get("systemd_unit")
    if (
        plan_typed.get("require_terminal_evidence") is not True
        or descriptor.get("require_terminal_evidence") is not True
        or unit != "fidb-bsim-typed-canary-v46.service"
    ):
        raise BSimQueueCliError(
            "typed-canary authority does not require the v46 terminal boundary"
        )
    terminal_path = typed_root / "terminal-evidence.json"
    if not terminal_path.is_file() or terminal_path.is_symlink():
        raise BSimQueueCliError("typed-canary terminal evidence is unavailable")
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
    invocation_id = terminal.get("invocation_id")
    if (
        set(terminal) != fields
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
        != _canonical_sha256({"domain": TYPED_CANARY_TERMINAL_DOMAIN, "evidence": core})
    ):
        raise BSimQueueCliError(
            "typed-canary terminal evidence is not an exact exited/0 pass"
        )
    try:
        recorded_at = datetime.fromisoformat(str(terminal.get("recorded_at")))
        completed_at = datetime.fromisoformat(str(result.get("completed_at")))
    except ValueError as error:
        raise BSimQueueCliError(
            "typed-canary terminal evidence has an invalid timestamp"
        ) from error
    if (
        recorded_at.tzinfo is None
        or recorded_at.utcoffset() is None
        or completed_at.tzinfo is None
        or completed_at.utcoffset() is None
        or recorded_at < completed_at
    ):
        raise BSimQueueCliError(
            "typed-canary terminal evidence timestamp precedes its result"
        )
    expected_result = _relative_identity(result_path, root)
    if terminal.get("typed_canary_result") != expected_result:
        raise BSimQueueCliError(
            "typed-canary terminal evidence binds a different result"
        )
    recorder_source, recorder_sha256 = _typed_terminal_recorder_authority(root, plan)
    expected_recorder = _relative_identity(recorder_source, root)
    if (
        expected_recorder.get("sha256") != recorder_sha256
        or terminal.get("recorder") != expected_recorder
    ):
        raise BSimQueueCliError(
            "typed-canary terminal evidence binds a different recorder"
        )
    service_source, service_sha256 = _typed_service_authority(root, plan)
    expected_fragment_path = TYPED_CANARY_UNIT_ROOT / str(unit)
    if (
        expected_fragment_path.is_symlink()
        or not expected_fragment_path.is_file()
        or sha256_file(expected_fragment_path) != service_sha256
    ):
        raise BSimQueueCliError(
            "typed-canary installed unit differs from reviewed authority"
        )
    expected_fragment = {
        "path": str(expected_fragment_path),
        "bytes": expected_fragment_path.stat().st_size,
        "sha256": service_sha256,
    }
    if terminal.get("unit_fragment") != expected_fragment:
        raise BSimQueueCliError(
            "typed-canary terminal evidence binds a different installed unit"
        )
    runtime_path = _referenced_file(
        result.get("worker_runtime_evidence"),
        root,
        "typed-canary worker runtime evidence",
    )
    runtime = _load_json(runtime_path, "typed-canary worker runtime evidence")
    sandbox = _mapping(runtime.get("sandbox"), "typed-canary systemd sandbox")
    properties = _mapping(
        sandbox.get("properties"), "typed-canary effective systemd properties"
    )
    if (
        runtime.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or runtime.get("status") != "pass"
        or runtime.get("worker_id") != "typed-canary-v46"
        or runtime.get("unit") != unit
        or runtime.get("invocation_id") != invocation_id
        or sandbox.get("status") != "pass"
        or sandbox.get("unit") != unit
        or sandbox.get("fragment") != expected_fragment
        or sandbox.get("reviewed_fragment") != _relative_identity(service_source, root)
        or properties.get("FragmentPath") != str(expected_fragment_path)
    ):
        raise BSimQueueCliError(
            "typed-canary terminal evidence does not bind its runtime invocation"
        )
    return terminal


def _typed_canary_environment(typed_root: Path) -> None:
    expected = {
        "TMPDIR": typed_root / "tmp",
        "TMP": typed_root / "tmp",
        "TEMP": typed_root / "tmp",
        "HOME": typed_root / "home",
        "XDG_CACHE_HOME": typed_root / "xdg-cache",
        "XDG_CONFIG_HOME": typed_root / "xdg-config",
        "XDG_DATA_HOME": typed_root / "xdg-data",
    }
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYTHON_PYCACHE_PREFIX
    ):
        raise BSimQueueCliError(
            "typed canary requires pinned Python with -I -S -B and sealed pycache"
        )
    for name, path in expected.items():
        value = os.environ.get(name)
        if not value or Path(value).expanduser().resolve() != path.resolve():
            raise BSimQueueCliError(f"typed canary requires exact {name}={path}")


def _typed_canary_bootstrap_state(typed_root: Path) -> str:
    """Accept only the empty 0700 mount target or its reviewed empty skeleton."""

    if not typed_root.exists() and not typed_root.is_symlink():
        return "absent"
    if typed_root.is_symlink() or not typed_root.is_dir():
        raise BSimQueueCliError("typed-canary bootstrap root is unavailable or unsafe")
    root_stat = typed_root.stat()
    if root_stat.st_uid != os.getuid() or root_stat.st_mode & 0o777 != 0o700:
        raise BSimQueueCliError(
            "typed-canary bootstrap root must be operator-owned mode 0700"
        )
    expected = {"tmp", "home", "xdg-cache", "xdg-config", "xdg-data"}
    children = {path.name: path for path in typed_root.iterdir()}
    if not set(children).issubset(expected):
        raise BSimQueueCliError(
            "typed-canary root contains retained non-pass evidence; a reviewed "
            "successor or recovery is required"
        )
    for name, path in children.items():
        if path.is_symlink() or not path.is_dir() or any(path.iterdir()):
            raise BSimQueueCliError(
                f"typed-canary bootstrap directory is not empty and safe: {name}"
            )
        metadata = path.stat()
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o777 != 0o700:
            raise BSimQueueCliError(
                f"typed-canary bootstrap directory must be mode 0700: {name}"
            )
    return "skeleton" if children else "empty"


def _require_typed_canary_bootstrap_skeleton(typed_root: Path) -> None:
    if _typed_canary_bootstrap_state(typed_root) not in {"empty", "skeleton"}:
        raise BSimQueueCliError(
            "typed-canary execute requires a precreated empty mode-0700 sandbox root"
        )
    for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data"):
        path = typed_root / name
        path.mkdir(mode=0o700, exist_ok=True)
        path.chmod(0o700)
    if _typed_canary_bootstrap_state(typed_root) != "skeleton":
        raise BSimQueueCliError("typed-canary sandbox skeleton could not be sealed")


def _typed_canary(arguments: argparse.Namespace) -> int:
    """Run one isolated coordinator-to-publication canary before production arm."""

    root = _project_root(arguments.project_root)
    queue_path = _inside_project(arguments.queue, root, "typed-canary queue")
    if not queue_path.is_file() or queue_path.is_symlink():
        raise BSimQueueCliError("typed-canary queue authority is unavailable")
    config = QueueConfig.load(queue_path, root)
    authority, descriptor, typed_root, state = _typed_canary_authority(root, config)
    manifest_path, manifest, plan_path, plan, _ = authority
    production_before = _typed_production_absence(root, plan)
    resolved = resolve_bsim_typed_canary_plan(manifest_path, root)
    if config.batches[0].queue_digest != resolved.get("queue_digest"):
        raise BSimQueueCliError("typed-canary queue digest differs from resolution")
    try:
        validate_runtime_identity(root, plan)
    except BSimRuntimeError as error:
        raise BSimQueueCliError(str(error)) from error
    _validate_executor_code_identity(
        root, _mapping(plan.get("execution"), "plan execution")
    )
    cells = tuple(
        _mapping(row, "typed-canary resolved cell") for row in resolved.get("cells", [])
    )
    if len(cells) != 1:
        raise BSimQueueCliError("typed-canary resolver did not return one cell")
    preflight_authority = prepare_bsim_preflight_authority(cells, root)
    preflight_bsim_cell(cells[0], root, authority=preflight_authority)
    allocation_receipt = resolve_from_files(
        project_root=root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=str(descriptor["chunk_id"]),
        qualification_path=None,
    )
    if (
        allocation_receipt.get("status") != "pass"
        or allocation_receipt.get("blockers") != []
        or allocation_receipt.get("resolved_workers") != 1
    ):
        raise BSimQueueCliError(
            "typed-canary live worker resolution is blocked: "
            + ", ".join(str(value) for value in allocation_receipt.get("blockers", []))
        )
    admission = build_typed_canary_admission(
        root=root,
        state=state,
        queue=queue_path,
        plan=plan_path,
        manifest=manifest_path,
        config=config,
        descriptor=descriptor,
    )
    result_path = typed_root / "typed-canary-result.json"
    if result_path.is_file() and not result_path.is_symlink():
        result = _validate_typed_canary_result(
            root=root,
            result_path=result_path,
            authority=authority,
            descriptor=descriptor,
            typed_root=typed_root,
            state=state,
            queue_path=queue_path,
        )
        _validate_typed_terminal_evidence(
            root=root,
            typed_root=typed_root,
            result_path=result_path,
            result=result,
            authority=authority,
            descriptor=descriptor,
        )
        _print_json(result)
        return 0
    bootstrap_state = _typed_canary_bootstrap_state(typed_root)
    if arguments.check:
        _print_json(
            {
                "schema_version": "fidb-bsim-c10-typed-canary-readiness/v1",
                "status": "ready",
                "queue": _relative_identity(queue_path, root),
                "plan": _relative_identity(plan_path, root),
                "manifest": _relative_identity(manifest_path, root),
                "typed_canary": descriptor,
                "resolved_workers": 1,
                "execution_required": True,
                "bootstrap_root": typed_root.relative_to(root).as_posix(),
                "bootstrap_state": bootstrap_state,
                "bootstrap_required_before_execute": bootstrap_state == "absent",
                "production_admission_effect": "none",
            }
        )
        return 0

    _typed_canary_environment(typed_root)
    service_source, service_sha256 = _typed_service_authority(root, plan)
    _worker_cgroup_document(
        "typed-canary-v46",
        1,
        expected_unit=str(descriptor["systemd_unit"]),
        typed_sandbox_root=typed_root,
        typed_service_source=service_source,
        typed_service_sha256=service_sha256,
        project_root=root,
    )
    _require_typed_canary_bootstrap_skeleton(typed_root)
    admission_path = typed_root / "admissions" / f"{admission['admission_id']}.json"
    ensure_typed_canary_admission(admission_path, admission)
    allocation_id = _canonical_sha256(
        {
            "domain": "fidb-bsim-c10-typed-canary-worker-allocation-v1",
            "receipt": allocation_receipt,
        }
    )
    allocation_path = typed_root / "allocations" / f"{allocation_id}.json"
    write_receipt_exclusive(allocation_path, allocation_receipt)
    with Coordinator(state, root, expected_workload="bsim") as coordinator:
        snapshot = coordinator.sync_queue(
            config,
            actor="operator:bsim-typed-canary",
            plan_resolver=resolve_bsim_typed_canary_plan,
            expected_current_sync_generation=0,
            expected_current_armed=False,
            expected_current_config_sha256=None,
            expected_current_arm_authority_id=None,
            new_config_sha256=sha256_file(queue_path),
            arm_authority_id=str(admission["admission_id"]),
            require_virgin_state=True,
        )
        block = coordinator.start_next_block(
            str(admission["admission_id"]),
            scheduled=False,
            expected_batch_id="typed-canary-sqlite",
            actor="operator:bsim-typed-canary",
        )
        if block is None:
            raise BSimQueueCliError("typed-canary block was not admitted")
        validate_typed_canary_admission(
            root=root,
            receipt_path=admission_path,
            state=state,
            queue=queue_path,
            plan=plan_path,
            manifest=manifest_path,
            config=config,
            descriptor=descriptor,
            status=snapshot,
            block=block,
        )
        allocation = _validate_worker_allocation(
            root=root,
            config=config,
            config_authority=authority,
            coordinator=coordinator,
            block=block,
            receipt_path=allocation_path,
            chunk_id=str(descriptor["chunk_id"]),
            worker_ordinal=1,
            typed_canary=True,
        )
        generation_id, generation_path = ensure_allocation_generation(
            root=root,
            runtime_root=typed_root,
            admission=admission,
            queue_sha256=allocation.queue_sha256,
            plan_sha256=allocation.plan_sha256,
            manifest_sha256=allocation.manifest_sha256,
            resolved_workers=1,
        )
        allocation = replace(
            allocation,
            admission_id=str(admission["admission_id"]),
            admission_receipt_path=admission_path,
            allocation_generation_id=generation_id,
            allocation_generation_path=generation_path,
        )
        allocation = _bind_worker_runtime_evidence(
            root=root,
            allocation=allocation,
            worker_id="typed-canary-v46",
            worker_ordinal=1,
            expected_unit=str(descriptor["systemd_unit"]),
        )
        with _worker_slot_lock(root, allocation):
            lease = coordinator.claim(
                "typed-canary-v46",
                pool=EXECUTOR,
                workload="bsim",
                batch_id="typed-canary-sqlite",
                expected_admission_id=str(admission["admission_id"]),
            )
            if lease is None:
                raise BSimQueueCliError("typed-canary coordinator returned no claim")
            if not _execute_claim(
                coordinator=coordinator,
                state=state,
                root=root,
                config=config,
                allocation=allocation,
                preflight_authority=preflight_authority,
                lease=lease,
            ):
                return 1
        if not coordinator.finish_active_block_if_drained(
            actor="operator:bsim-typed-canary", expected_complete=1
        ):
            raise BSimQueueCliError("typed-canary block did not drain exactly once")
        final = _publication_final(allocation, lease)
        queue_status = coordinator.status()
        execution_block = coordinator.execution_block()
    assert allocation.allocation_generation_path is not None
    assert allocation.worker_runtime_evidence_path is not None
    production_after = _typed_production_absence(root, plan)
    result_core = {
        "schema_version": TYPED_CANARY_RESULT_SCHEMA,
        "status": "pass",
        "completed_at": datetime.now(UTC).isoformat(),
        "queue": _relative_identity(queue_path, root),
        "plan": _relative_identity(plan_path, root),
        "manifest": _relative_identity(manifest_path, root),
        "typed_canary": descriptor,
        "coordinator_state": state.relative_to(root).as_posix(),
        "queue_status": queue_status,
        "execution_block": execution_block,
        "admission": _relative_identity(admission_path, root),
        "worker_allocation": _relative_identity(allocation_path, root),
        "allocation_generation": _relative_identity(
            allocation.allocation_generation_path, root
        ),
        "worker_runtime_evidence": _relative_identity(
            allocation.worker_runtime_evidence_path, root
        ),
        "cell_seal": _relative_identity(final / "cell-seal.json", root),
        "production_state_invariant": {
            "before": production_before,
            "after": production_after,
        },
        "production_admission_effect": "none",
        "counts_toward_stratum_qualification": False,
    }
    result = {
        **result_core,
        "result_id": _canonical_sha256(
            {
                "domain": "fidb-bsim-c10-typed-canary-result-v1",
                "result": result_core,
            }
        ),
    }
    _write_json_exclusive(result_path, result)
    validated = _validate_typed_canary_result(
        root=root,
        result_path=result_path,
        authority=authority,
        descriptor=descriptor,
        typed_root=typed_root,
        state=state,
        queue_path=queue_path,
    )
    _print_json(validated)
    return 0


def _register_isolated_entry(project_root: Path, launcher: Path) -> None:
    """Record the already-authenticated stdlib-only outer launcher."""

    global _SEALED_ENTRY
    root = project_root.resolve()
    expected = (root / "scripts/bsim_isolated_cli.py").resolve()
    if launcher.resolve() != expected:
        raise BSimQueueCliError("isolated BSim launcher path is not supported")
    _SEALED_ENTRY = (root, expected)


def _same_authority_path(candidate: Path, expected: Path) -> bool:
    """Match an authority by spelling or by its existing filesystem identity."""

    if candidate.resolve() == expected.resolve():
        return True
    try:
        return candidate.samefile(expected)
    except OSError:
        return False


def _targets_generation_authority(
    arguments: argparse.Namespace,
    root: Path,
    *,
    queues: Sequence[Path],
    state_path: Path,
) -> bool:
    queue = getattr(arguments, "queue", None)
    if isinstance(queue, Path):
        candidate = queue if queue.is_absolute() else root / queue
        supported = tuple(root / path for path in queues)
        if any(_same_authority_path(candidate, expected) for expected in supported):
            return True
    state = getattr(arguments, "state", None)
    if isinstance(state, Path):
        candidate = state if state.is_absolute() else root / state
        if _same_authority_path(candidate, root / state_path):
            return True
    return False


def _targets_v14_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v14 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V14_QUEUE, _V14_ARMED_QUEUE, _V14_TYPED_CANARY_QUEUE),
        state_path=_V14_STATE,
    )


def _targets_v15_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v15 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V15_QUEUE, _V15_ARMED_QUEUE, _V15_TYPED_CANARY_QUEUE),
        state_path=_V15_STATE,
    )


def _targets_v16_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v16 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V16_QUEUE, _V16_ARMED_QUEUE, _V16_TYPED_CANARY_QUEUE),
        state_path=_V16_STATE,
    )


def _targets_v17_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v17 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V17_QUEUE, _V17_ARMED_QUEUE, _V17_TYPED_CANARY_QUEUE),
        state_path=_V17_STATE,
    )


def _targets_v18_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v18 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V18_QUEUE, _V18_ARMED_QUEUE, _V18_TYPED_CANARY_QUEUE),
        state_path=_V18_STATE,
    )


def _targets_v19_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize historical v19 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V19_QUEUE, _V19_ARMED_QUEUE, _V19_TYPED_CANARY_QUEUE),
        state_path=_V19_STATE,
    )


def _targets_v20_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v20 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V20_QUEUE, _V20_ARMED_QUEUE, _V20_TYPED_CANARY_QUEUE),
        state_path=_V20_STATE,
    )


def _targets_v21_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v21 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V21_QUEUE, _V21_ARMED_QUEUE, _V21_TYPED_CANARY_QUEUE),
        state_path=_V21_STATE,
    )


def _targets_v22_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v22 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V22_QUEUE, _V22_ARMED_QUEUE, _V22_TYPED_CANARY_QUEUE),
        state_path=_V22_STATE,
    )


def _targets_v23_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v23 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V23_QUEUE, _V23_ARMED_QUEUE, _V23_TYPED_CANARY_QUEUE),
        state_path=_V23_STATE,
    )


def _targets_v24_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v24 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V24_QUEUE, _V24_ARMED_QUEUE, _V24_TYPED_CANARY_QUEUE),
        state_path=_V24_STATE,
    )


def _targets_v25_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v25 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V25_QUEUE, _V25_ARMED_QUEUE, _V25_TYPED_CANARY_QUEUE),
        state_path=_V25_STATE,
    )


def _targets_v26_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v26 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V26_QUEUE, _V26_ARMED_QUEUE, _V26_TYPED_CANARY_QUEUE),
        state_path=_V26_STATE,
    )


def _targets_v27_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v27 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V27_QUEUE, _V27_ARMED_QUEUE, _V27_TYPED_CANARY_QUEUE),
        state_path=_V27_STATE,
    )


def _targets_v31_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v31 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V31_QUEUE, _V31_ARMED_QUEUE, _V31_TYPED_CANARY_QUEUE),
        state_path=_V31_STATE,
    )


def _targets_v32_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v32 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V32_QUEUE, _V32_ARMED_QUEUE, _V32_TYPED_CANARY_QUEUE),
        state_path=_V32_STATE,
    )


def _targets_v33_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v33 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V33_QUEUE, _V33_ARMED_QUEUE, _V33_TYPED_CANARY_QUEUE),
        state_path=_V33_STATE,
    )


def _targets_v34_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v34 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V34_QUEUE, _V34_ARMED_QUEUE, _V34_TYPED_CANARY_QUEUE),
        state_path=_V34_STATE,
    )


def _targets_v35_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v35 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V35_QUEUE, _V35_ARMED_QUEUE, _V35_TYPED_CANARY_QUEUE),
        state_path=_V35_STATE,
    )


def _targets_v36_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v36 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V36_QUEUE, _V36_ARMED_QUEUE, _V36_TYPED_CANARY_QUEUE),
        state_path=_V36_STATE,
    )


def _targets_v46_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize current v46 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(DEFAULT_QUEUE, DEFAULT_ARMED_QUEUE, DEFAULT_TYPED_CANARY_QUEUE),
        state_path=DEFAULT_STATE,
    )


def _targets_v43_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v43 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V43_QUEUE, _V43_ARMED_QUEUE, _V43_TYPED_CANARY_QUEUE),
        state_path=_V43_STATE,
    )


def _targets_v44_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v44 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V44_QUEUE, _V44_ARMED_QUEUE, _V44_TYPED_CANARY_QUEUE),
        state_path=_V44_STATE,
    )


def _targets_v45_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v45 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V45_QUEUE, _V45_ARMED_QUEUE, _V45_TYPED_CANARY_QUEUE),
        state_path=_V45_STATE,
    )


def _targets_v37_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v37 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V37_QUEUE, _V37_ARMED_QUEUE, _V37_TYPED_CANARY_QUEUE),
        state_path=_V37_STATE,
    )


def _targets_v38_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v38 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V38_QUEUE, _V38_ARMED_QUEUE, _V38_TYPED_CANARY_QUEUE),
        state_path=_V38_STATE,
    )


def _targets_v39_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v39 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V39_QUEUE, _V39_ARMED_QUEUE, _V39_TYPED_CANARY_QUEUE),
        state_path=_V39_STATE,
    )


def _targets_v40_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v40 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V40_QUEUE, _V40_ARMED_QUEUE, _V40_TYPED_CANARY_QUEUE),
        state_path=_V40_STATE,
    )


def _targets_v41_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v41 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V41_QUEUE, _V41_ARMED_QUEUE, _V41_TYPED_CANARY_QUEUE),
        state_path=_V41_STATE,
    )


def _targets_v42_authority(arguments: argparse.Namespace, root: Path) -> bool:
    """Recognize preserved v42 authority, including hardlink aliases."""

    return _targets_generation_authority(
        arguments,
        root,
        queues=(_V42_QUEUE, _V42_ARMED_QUEUE, _V42_TYPED_CANARY_QUEUE),
        state_path=_V42_STATE,
    )


def _require_generation_sealed_entry(
    arguments: argparse.Namespace,
    *,
    generations: frozenset[str],
) -> None:
    """Reject ambient-console access before sealed coordinator/state access."""

    if (
        arguments.command in _DISABLED_DB_RECOVERY_COMMANDS
        and arguments.command != "pause"
    ):
        raise BSimQueueCliError(
            "sealed-generation database recovery mutations are disabled; stop "
            "worker units with "
            "/usr/bin/systemctl --user stop and obtain a reviewed recovery authority"
        )
    root = _project_root(arguments.project_root)
    targets = tuple(
        generation
        for generation, predicate in (
            ("v14", _targets_v14_authority),
            ("v15", _targets_v15_authority),
            ("v16", _targets_v16_authority),
            ("v17", _targets_v17_authority),
            ("v18", _targets_v18_authority),
            ("v19", _targets_v19_authority),
            ("v20", _targets_v20_authority),
            ("v21", _targets_v21_authority),
            ("v22", _targets_v22_authority),
            ("v23", _targets_v23_authority),
            ("v24", _targets_v24_authority),
            ("v25", _targets_v25_authority),
            ("v26", _targets_v26_authority),
            ("v27", _targets_v27_authority),
            ("v31", _targets_v31_authority),
            ("v32", _targets_v32_authority),
            ("v33", _targets_v33_authority),
            ("v34", _targets_v34_authority),
            ("v35", _targets_v35_authority),
            ("v36", _targets_v36_authority),
            ("v37", _targets_v37_authority),
            ("v38", _targets_v38_authority),
            ("v39", _targets_v39_authority),
            ("v40", _targets_v40_authority),
            ("v41", _targets_v41_authority),
            ("v42", _targets_v42_authority),
            ("v43", _targets_v43_authority),
            ("v44", _targets_v44_authority),
            ("v45", _targets_v45_authority),
            ("v46", _targets_v46_authority),
        )
        if generation in generations and predicate(arguments, root)
    )
    if not targets:
        return
    if len(targets) != 1:
        raise BSimQueueCliError(
            "sealed BSim authority path ambiguously aliases multiple generations"
        )
    generation = targets[0]
    if arguments.command == "pause" and generation != "v46":
        raise BSimQueueCliError(
            "sealed-generation database recovery mutations are disabled; stop "
            "worker units with "
            "/usr/bin/systemctl --user stop and obtain a reviewed recovery authority"
        )
    if arguments.command not in _SEALED_ENTRY_COMMANDS:
        return
    launcher = (root / "scripts/bsim_isolated_cli.py").resolve()
    main_module = sys.modules.get("__main__")
    main_file = getattr(main_module, "__file__", None)
    flags = sys.flags
    if (
        _SEALED_ENTRY != (root, launcher)
        or not isinstance(main_file, str)
        or Path(main_file).resolve() != launcher
        or flags.isolated != 1
        or flags.no_site != 1
        or flags.ignore_environment != 1
        or flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYTHON_PYCACHE_PREFIX
    ):
        raise BSimQueueCliError(
            f"{generation} control/admission commands require the reviewed isolated "
            "BSim launcher"
        )


def _require_v14_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v14 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v14"}))


def _require_v15_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v15 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v15"}))


def _require_v16_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v16 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v16"}))


def _require_v17_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v17 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v17"}))


def _require_v18_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v18 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v18"}))


def _require_v19_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v19 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v19"}))


def _require_v20_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v20 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v20"}))


def _require_v21_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v21 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v21"}))


def _require_v22_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v22 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v22"}))


def _require_v23_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v23 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v23"}))


def _require_v24_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v24 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v24"}))


def _require_v25_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v25 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v25"}))


def _require_v26_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v26 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v26"}))


def _require_v27_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v27 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v27"}))


def _require_v31_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v31 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v31"}))


def _require_v32_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v32 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v32"}))


def _require_v33_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v33 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v33"}))


def _require_v34_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v34 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v34"}))


def _require_v35_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v35 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v35"}))


def _require_v36_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v36 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v36"}))


def _require_v46_sealed_entry(arguments: argparse.Namespace) -> None:
    """Apply the current v46 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v46"}))


def _require_v43_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v43 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v43"}))


def _require_v44_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v44 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v44"}))


def _require_v45_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v45 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v45"}))


def _require_v37_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v37 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v37"}))


def _require_v38_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v38 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v38"}))


def _require_v39_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v39 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v39"}))


def _require_v40_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v40 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v40"}))


def _require_v41_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v41 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v41"}))


def _require_v42_sealed_entry(arguments: argparse.Namespace) -> None:
    """Preserve the historical v42 fail-closed entry boundary."""

    _require_generation_sealed_entry(arguments, generations=frozenset({"v42"}))


def _require_sealed_entry(arguments: argparse.Namespace) -> None:
    """Protect preserved v14-v27/v31-v44 and current v46 authority routes."""

    _require_generation_sealed_entry(
        arguments,
        generations=frozenset(
            {
                "v14",
                "v15",
                "v16",
                "v17",
                "v18",
                "v19",
                "v20",
                "v21",
                "v22",
                "v23",
                "v24",
                "v25",
                "v26",
                "v27",
                "v31",
                "v32",
                "v33",
                "v34",
                "v35",
                "v36",
                "v37",
                "v38",
                "v39",
                "v40",
                "v41",
                "v42",
                "v43",
                "v44",
                "v45",
                "v46",
            }
        ),
    )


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
        "quarantine-pathological": _bsim_quarantine_pathological,
        "preflight": _preflight,
        "resolve-preflight": _resolution_preflight,
        "doctor": _bsim_doctor,
        "start-block": _start_block,
        "sequence": _sequence,
        "run": _run_worker,
        "typed-canary": _typed_canary,
    }
    try:
        _require_sealed_entry(arguments)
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
