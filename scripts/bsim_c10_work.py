#!/usr/bin/env python3
"""Run one digest-bound C10 BSim chunk through the exact capture path."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any, Callable, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc import bsim_c10_work as work  # noqa: E402
from fidb_poc.bsim_c10_resources import (  # noqa: E402
    canonical_sha256,
    source_cell_list_sha256,
    validate_resolution_receipt,
)
from fidb_poc.bsim_capture_verify import verify_capture_output  # noqa: E402
from fidb_poc.bsim_sealed_objects import PROGRAM_MAPPING_SCHEMA  # noqa: E402

PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
CAPTURE_SCHEMA = "fidb-bsim-project-capture-result/v1"
CHUNK_RECEIPT_SCHEMA = "fidb-bsim-c10-chunk-receipt/v1"
H2_RESULT_SCHEMA = "fidb-bsim-c10-h2-canary-result/v1"
QUALIFICATION_SCHEMA = "fidb-bsim-c10-stratum-qualification/v1"
CAPTURE_REGISTRY_SCHEMA = "fidb-bsim-c10-active-capture-registry/v1"
_STOP_SIGNALS = {signal.SIGINT, signal.SIGTERM}


@dataclass(frozen=True)
class RunnerContext:
    project_root: Path
    plan_path: Path
    plan_sha256: str
    manifest_path: Path
    manifest_sha256: str
    dispatch_path: Path
    dispatch_sha256: str
    ledger: Path
    worker_resolution_path: Path
    worker_resolution_sha256: str
    plan: dict[str, Any]
    manifest: dict[str, Any]
    chunk: dict[str, Any]
    work_items: dict[str, dict[str, Any]]
    workers: int
    capture_timeout_seconds: int
    outer_timeout_seconds: int
    termination_grace_seconds: int
    chunk_output: Path
    receipt_path: Path
    qualification_root: Path
    report_root: Path
    capture_driver: Path
    prune_work_after_pass: bool


@dataclass
class ActiveCapture:
    job: dict[str, Any]
    item: dict[str, Any]
    output: Path
    log: Path
    log_stream: Any
    process: Any
    process_group_id: int
    started: float


class RunnerInterrupted(BaseException):
    """Raised by the bounded SIGINT/SIGTERM handler to enter safe cleanup."""

    def __init__(self, signum: int):
        super().__init__(f"received signal {signum}")
        self.signum = signum


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object/table")
    return value


def _list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _nonnegative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def _sha(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _lower_hex(value: Any, length: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be {length} lowercase hexadecimal characters")
    return value


def _canonical_program_count(program_mapping: Mapping[str, Any]) -> int:
    if program_mapping.get("schema_version") != PROGRAM_MAPPING_SCHEMA:
        raise ValueError("fresh Program mapping has an unsupported schema")
    rows = _list(program_mapping.get("programs"), "fresh Program mapping rows")
    reported_count = _nonnegative_int(
        program_mapping.get("program_count"), "fresh Program mapping count"
    )
    if len(rows) != reported_count:
        raise ValueError("fresh Program mapping row count is inconsistent")
    executable_md5s = set()
    for ordinal, raw in enumerate(rows, start=1):
        row = _mapping(raw, f"fresh Program mapping row {ordinal}")
        executable_md5s.add(
            _lower_hex(
                row.get("executable_md5"),
                32,
                f"fresh Program mapping row {ordinal} executable MD5",
            )
        )
    return len(executable_md5s)


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid {label}: {path}") from error
    return dict(_mapping(value, label))


def _load_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"invalid {label}: {path}") from error
    return dict(_mapping(value, label))


def _inside(project_root: Path, value: Any, label: str, *, file: bool = False) -> Path:
    spelling = _string(value, label)
    candidate = Path(spelling)
    path = (
        candidate if candidate.is_absolute() else project_root / candidate
    ).resolve()
    try:
        path.relative_to(project_root)
    except ValueError as error:
        raise ValueError(f"{label} escapes the project root") from error
    if file and (not path.is_file() or path.is_symlink()):
        raise ValueError(f"{label} is unavailable or unsafe: {path}")
    return path


def _relative(path: Path, project_root: Path) -> str:
    return path.resolve().relative_to(project_root.resolve()).as_posix()


def _reference(
    project_root: Path,
    value: Any,
    label: str,
    *,
    expected_path: Path | None = None,
    expected_sha256: str | None = None,
) -> tuple[Path, str]:
    reference = _mapping(value, label)
    path = _inside(project_root, reference.get("path"), f"{label} path", file=True)
    digest = _sha(reference.get("sha256"), f"{label} digest")
    if sha256_file(path) != digest:
        raise ValueError(f"{label} digest mismatch")
    if expected_path is not None and path != expected_path.resolve():
        raise ValueError(f"{label} path differs from current authority")
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError(f"{label} digest differs from current authority")
    return path, digest


def _declared_path(
    project_root: Path, runtime_root: Path, outputs: Mapping[str, Any], key: str
) -> Path:
    path = _inside(project_root, outputs.get(key), f"plan outputs.{key}")
    try:
        path.relative_to(runtime_root)
    except ValueError as error:
        raise ValueError(f"plan outputs.{key} is outside the runtime root") from error
    return path


def _manifest_chunk(manifest: Mapping[str, Any], chunk_id: str) -> dict[str, Any]:
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    found: list[dict[str, Any]] = []
    all_ids: set[str] = set()
    for kind, key in (("canary", "canary_chunks"), ("production", "production_chunks")):
        for raw in _list(chunks.get(key), f"manifest {key}"):
            row = dict(_mapping(raw, f"manifest {kind} chunk"))
            identifier = _string(row.get("chunk_id"), "manifest chunk id")
            if identifier in all_ids:
                raise ValueError(f"manifest repeats chunk id: {identifier}")
            all_ids.add(identifier)
            if row.get("kind") != kind:
                raise ValueError(f"manifest chunk kind is inconsistent: {identifier}")
            if identifier == chunk_id:
                found.append(row)
    if len(found) != 1:
        raise ValueError("requested chunk is not one exact manifest member")
    chunk = found[0]
    source_ids = _list(chunk.get("source_cell_ids"), "chunk source-cell list")
    if (
        not source_ids
        or any(not isinstance(item, str) or not item for item in source_ids)
        or len(source_ids) != len(set(source_ids))
        or chunk.get("cell_count") != len(source_ids)
    ):
        raise ValueError("manifest chunk has an invalid source-cell list")
    if chunk["kind"] == "canary" and (
        len(source_ids) != 1 or chunk.get("requires_h2_round_trip") is not True
    ):
        raise ValueError("C10 canary must be one H2-qualified cell")
    return chunk


def _work_items(
    manifest: Mapping[str, Any], chunk: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    all_items: dict[str, dict[str, Any]] = {}
    for raw in _list(manifest.get("work_items"), "manifest work_items"):
        item = dict(_mapping(raw, "manifest work item"))
        source_id = _string(item.get("source_cell_id"), "work-item source_cell_id")
        if source_id in all_items:
            raise ValueError(f"manifest repeats work item: {source_id}")
        all_items[source_id] = item
    selected: dict[str, dict[str, Any]] = {}
    for source_id in chunk["source_cell_ids"]:
        if source_id not in all_items:
            raise ValueError(
                f"chunk source cell is absent from work_items: {source_id}"
            )
        item = all_items[source_id]
        if (
            item.get("library_id") != chunk.get("library_id")
            or item.get("library_version") != chunk.get("library_version")
            or item.get("workload_stratum_id") != chunk.get("workload_stratum_id")
        ):
            raise ValueError("chunk contains mixed library/version/stratum work")
        if item.get("capture_input_mode") == "fresh-sealed-object-import":
            _string(item.get("cell_seal"), "fresh work-item cell seal")
            _sha(item.get("cell_seal_sha256"), "fresh work-item cell-seal digest")
            inventory = _mapping(
                item.get("sealed_object_inventory"),
                "fresh work-item sealed-object inventory",
            )
            if (
                inventory.get("schema_version")
                != "fidb-bsim-sealed-object-inventory/v1"
            ):
                raise ValueError("fresh work item has an invalid sealed inventory")
            _sha(inventory.get("inventory_sha256"), "sealed-object inventory digest")
            object_count = _positive_int(
                inventory.get("object_count"), "sealed-object count"
            )
            _positive_int(inventory.get("object_bytes"), "sealed-object bytes")
            if (
                object_count != item.get("program_count")
                or object_count != item.get("sealed_object_count")
                or inventory.get("object_bytes") != item.get("sealed_object_bytes")
                or len(_list(inventory.get("objects"), "sealed objects"))
                != object_count
            ):
                raise ValueError("fresh work-item object counts disagree")
        else:
            snapshot = _mapping(
                item.get("project_tree_snapshot"), "project tree snapshot"
            )
            if snapshot.get("schema_version") != "fidb-bsim-project-tree-sha256/v1":
                raise ValueError("work item has an unsupported project-tree snapshot")
            _sha(snapshot.get("sha256"), "project-tree digest")
        selected[source_id] = item
    return selected


def load_context(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    ledger: Path,
    chunk_id: str,
    worker_resolution_path: Path,
    now: datetime | None = None,
    ledger_status: Callable[[Path], dict[str, Any]] = work.ledger_status,
) -> RunnerContext:
    """Validate immutable authority, the current ledger, and fresh worker receipt."""

    root = project_root.resolve()
    plan_path = _inside(root, str(plan_path), "generated plan", file=True)
    manifest_path = _inside(
        root, str(manifest_path), "materialized manifest", file=True
    )
    ledger = _inside(root, str(ledger), "C10 work ledger", file=True)
    worker_resolution_path = _inside(
        root, str(worker_resolution_path), "worker-resolution receipt", file=True
    )
    plan = _load_toml(plan_path, "generated C10 plan")
    manifest = _load_json(manifest_path, "materialized C10 manifest")
    if (
        plan.get("schema_version") != PLAN_SCHEMA
        or plan.get("state") != "approved-disarmed"
    ):
        raise ValueError("runner requires the approved-disarmed generated C10 v2 plan")
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise ValueError("unsupported C10 materialized manifest schema")
    if manifest.get("campaign_id") != plan.get("id"):
        raise ValueError("plan and manifest campaign IDs differ")
    plan_sha = sha256_file(plan_path)
    manifest_sha = sha256_file(manifest_path)
    _reference(
        root,
        manifest.get("plan"),
        "manifest plan",
        expected_path=plan_path,
        expected_sha256=plan_sha,
    )
    dispatch_path, dispatch_sha = _reference(
        root, plan.get("dispatch"), "plan dispatch"
    )
    dispatch = _load_toml(dispatch_path, "C10 workload dispatch")
    if dispatch.get("schema_version") != "fidb-bsim-workload-dispatch/v1":
        raise ValueError("unsupported C10 workload-dispatch schema")
    if (
        _mapping(dispatch.get("decision"), "dispatch decision").get("hard_max_workers")
        != 10
    ):
        raise ValueError("dispatch no longer has the reviewed ten-worker ceiling")
    if "dispatch" in manifest:
        _reference(
            root,
            manifest.get("dispatch"),
            "manifest dispatch",
            expected_path=dispatch_path,
            expected_sha256=dispatch_sha,
        )

    execution = _mapping(plan.get("execution"), "plan execution")
    raw_qualification_execution = plan.get("qualification_execution")
    qualification_execution = (
        _mapping(raw_qualification_execution, "plan qualification execution")
        if raw_qualification_execution is not None
        else execution
    )
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    if (
        plan.get("portable_signatures_only") is not True
        or plan.get("postgresql_materialization") is not False
    ):
        raise ValueError("runner authority must remain portable-signatures-only")
    if execution.get("hard_max_workers") != 10:
        raise ValueError("C10 plan must retain its ten-worker hard ceiling")
    capture_timeout = _positive_int(
        execution.get("capture_stage_timeout_seconds"), "capture-stage timeout"
    )
    outer_timeout = _positive_int(
        execution.get("outer_cell_timeout_seconds"), "outer-cell timeout"
    )
    termination_grace = _positive_int(
        execution.get("termination_grace_seconds"), "termination grace"
    )
    if outer_timeout <= capture_timeout:
        raise ValueError("outer-cell timeout must exceed the capture-stage timeout")
    if termination_grace != 30:
        raise ValueError("termination grace must remain pinned to 30 seconds")

    execution_paths: dict[str, Path] = {}
    execution_digests: dict[str, str] = {}
    for key, label, section in (
        ("capture_driver", "capture driver", execution),
        ("evidence_module", "BSim evidence module", execution),
        ("work_runner", "C10 work runner", qualification_execution),
        ("work_module", "C10 work module", qualification_execution),
        (
            "hardware_worker_resolver",
            "hardware worker resolver",
            qualification_execution,
        ),
        (
            "hardware_worker_module",
            "hardware worker module",
            qualification_execution,
        ),
        (
            "work_ledger_schema",
            "C10 work-ledger schema",
            qualification_execution,
        ),
    ):
        path, digest = _reference(
            root,
            {
                "path": section.get(key),
                "sha256": section.get(f"{key}_sha256"),
            },
            label,
        )
        execution_paths[key] = path
        execution_digests[key] = digest
    capture_driver = execution_paths["capture_driver"]
    runner_sha = execution_digests["work_runner"]
    if sha256_file(Path(__file__).resolve()) != runner_sha:
        raise ValueError("running C10 work-runner code differs from the generated plan")
    planned_ledger = _inside(root, outputs.get("work_ledger"), "plan work ledger")
    if ledger != planned_ledger:
        raise ValueError("requested ledger differs from the plan")
    runtime_root = _inside(root, outputs.get("runtime_root"), "plan runtime root")
    canary_root = _declared_path(root, runtime_root, outputs, "canary_root")
    production_root = _declared_path(root, runtime_root, outputs, "production_root")
    qualification_root = _declared_path(
        root, runtime_root, outputs, "qualification_root"
    )
    report_root = _inside(root, outputs.get("report_root"), "plan report root")
    try:
        report_root.relative_to((root / "var/fidb-bsim").resolve())
    except ValueError as error:
        raise ValueError("plan report root is outside var/fidb-bsim") from error
    receipt_root = _inside(
        root,
        outputs.get("receipt_root", f"{outputs['runtime_root']}/receipts"),
        "plan receipt root",
    )
    try:
        receipt_root.relative_to(runtime_root)
    except ValueError as error:
        raise ValueError("plan receipt root is outside the runtime root") from error

    chunk = _manifest_chunk(manifest, chunk_id)
    items = _work_items(manifest, chunk)
    matching_strata = [
        row
        for row in _list(dispatch.get("stratum"), "dispatch strata")
        if isinstance(row, dict)
        and row.get("id") == chunk.get("workload_stratum_id")
        and row.get("library_id") == chunk.get("library_id")
        and row.get("library_version") == chunk.get("library_version")
    ]
    if len(matching_strata) != 1:
        raise ValueError("manifest chunk is not one exact dispatch stratum")
    stratum = matching_strata[0]
    minimum = _positive_int(
        stratum.get("minimum_programs_per_cell"), "dispatch stratum minimum"
    )
    maximum = _positive_int(
        stratum.get("maximum_programs_per_cell"), "dispatch stratum maximum"
    )
    if minimum > maximum or not all(
        minimum <= int(item.get("program_count", 0)) <= maximum
        for item in items.values()
    ):
        raise ValueError("manifest chunk is outside its dispatch program-count range")
    qualification_path = (
        None
        if chunk["kind"] == "canary"
        else qualification_root / f"{chunk['workload_stratum_id']}.json"
    )
    resolution_document = _load_json(
        worker_resolution_path, "C10 worker-resolution receipt"
    )
    validated_resolution = validate_resolution_receipt(
        project_root=root,
        receipt=resolution_document,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
        now=now or datetime.now(UTC),
    )
    if (
        resolution_document.get("status") != "pass"
        or resolution_document.get("blockers") != []
    ):
        raise ValueError("worker-resolution receipt is not an unblocked pass")
    if (
        validated_resolution["plan_sha256"] != plan_sha
        or validated_resolution["manifest_sha256"] != manifest_sha
        or validated_resolution["dispatch_path"] != dispatch_path
        or validated_resolution["dispatch_sha256"] != dispatch_sha
    ):
        raise ValueError("strict worker resolution returned stale authority bindings")
    workers = _positive_int(
        validated_resolution["resolved_workers"], "resolved workers"
    )
    if workers > 10 or workers > int(chunk["cell_count"]):
        raise ValueError("resolved workers exceed the C10/chunk ceiling")
    if chunk["kind"] == "canary" and workers != 1:
        raise ValueError("canary resolution must use exactly one worker")
    resolution_sha = sha256_file(worker_resolution_path)

    status = ledger_status(ledger)
    if status.get("schema_version") != "fidb-bsim-c10-work-ledger-status/v2":
        raise ValueError("unsupported C10 ledger status schema")
    campaign = _mapping(status.get("campaign"), "ledger campaign")
    expected_campaign = {
        "campaign_id": plan.get("id"),
        "plan_sha256": plan_sha,
        "manifest_sha256": manifest_sha,
        "dispatch_sha256": dispatch_sha,
        "work_ledger_path": str(ledger),
    }
    for key, expected in expected_campaign.items():
        if campaign.get(key) != expected:
            raise ValueError(f"ledger campaign binding differs: {key}")
    required_state = "disarmed" if chunk["kind"] == "canary" else "armed"
    if campaign.get("state") != required_state:
        raise ValueError(f"{chunk['kind']} chunk requires a {required_state} ledger")
    if status.get("running_chunks") != []:
        raise ValueError("ledger already has an active chunk")
    next_chunk = _mapping(status.get("next_chunk"), "ledger next chunk")
    if (
        next_chunk.get("chunk_id") != chunk_id
        or next_chunk.get("kind") != chunk["kind"]
        or next_chunk.get("state") != "planned"
    ):
        raise ValueError("requested chunk is not the exact next planned ledger chunk")
    if chunk["kind"] == "production":
        qualifications = _list(status.get("qualifications"), "ledger qualifications")
        matches = [
            row
            for row in qualifications
            if isinstance(row, dict)
            and row.get("library_id") == chunk["library_id"]
            and row.get("workload_stratum_id") == chunk["workload_stratum_id"]
        ]
        if (
            len(matches) != 1
            or matches[0].get("state") != "qualified"
            or matches[0].get("receipt_sha256")
            != validated_resolution.get("qualification_sha256")
        ):
            raise ValueError("production qualification differs from the ledger")

    chunk_parent = canary_root if chunk["kind"] == "canary" else production_root
    chunk_output = chunk_parent / chunk_id
    receipt_path = receipt_root / "chunks" / f"{chunk_id}.json"
    for candidate, label in (
        (chunk_output, "chunk output"),
        (receipt_path, "chunk receipt"),
    ):
        try:
            candidate.resolve().relative_to(runtime_root)
        except ValueError as error:
            raise ValueError(f"{label} escapes the plan runtime root") from error
        if candidate.exists() or candidate.is_symlink():
            raise ValueError(f"{label} already exists: {candidate}")
    if chunk["kind"] == "canary":
        for candidate in (
            qualification_root / f"{chunk['workload_stratum_id']}.json",
            qualification_root
            / f"{chunk['workload_stratum_id']}-h2-canary-result.json",
        ):
            if candidate.exists() or candidate.is_symlink():
                raise ValueError(
                    f"canary qualification evidence already exists: {candidate}"
                )

    return RunnerContext(
        project_root=root,
        plan_path=plan_path,
        plan_sha256=plan_sha,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        dispatch_path=dispatch_path,
        dispatch_sha256=dispatch_sha,
        ledger=ledger,
        worker_resolution_path=worker_resolution_path,
        worker_resolution_sha256=resolution_sha,
        plan=plan,
        manifest=manifest,
        chunk=chunk,
        work_items=items,
        workers=workers,
        capture_timeout_seconds=capture_timeout,
        outer_timeout_seconds=outer_timeout,
        termination_grace_seconds=termination_grace,
        chunk_output=chunk_output,
        receipt_path=receipt_path,
        qualification_root=qualification_root,
        report_root=report_root,
        capture_driver=capture_driver,
        prune_work_after_pass=bool(
            _mapping(plan.get("retention"), "plan retention").get(
                "prune_disposable_copied_work_after_durable_pass_receipt"
            )
        ),
    )


def capture_command(
    context: RunnerContext, item: Mapping[str, Any], output: Path
) -> list[str]:
    if item.get("capture_input_mode") == "fresh-sealed-object-import":
        inventory = _mapping(
            item.get("sealed_object_inventory"), "sealed-object inventory"
        )
        command = [
            sys.executable,
            str(context.capture_driver),
            str(
                _inside(
                    context.project_root,
                    item.get("cell_seal"),
                    "cell seal",
                    file=True,
                )
            ),
            str(output),
            "--plan",
            str(context.plan_path),
            "--timeout-seconds",
            str(context.capture_timeout_seconds),
            "--expected-inventory-sha256",
            _sha(inventory.get("inventory_sha256"), "inventory digest"),
            "--expected-object-count",
            str(_positive_int(inventory.get("object_count"), "object count")),
            "--expected-object-bytes",
            str(_positive_int(inventory.get("object_bytes"), "object bytes")),
            "--project-name",
            "fresh_" + hashlib.sha256(item["source_cell_id"].encode()).hexdigest()[:16],
            "--h2-round-trip",
        ]
        comparison = item.get("comparison_project")
        if isinstance(comparison, dict) and comparison.get("available") is True:
            snapshot = _mapping(
                comparison.get("project_tree_snapshot"),
                "retained comparison project tree",
            )
            command.extend(
                [
                    "--retained-project-parent",
                    str(
                        _inside(
                            context.project_root,
                            comparison.get("source_project_parent"),
                            "retained comparison project parent",
                        )
                    ),
                    "--retained-project-name",
                    _string(
                        comparison.get("project_name"),
                        "retained comparison project name",
                    ),
                    "--expected-retained-project-tree-sha256",
                    _sha(snapshot.get("sha256"), "retained project-tree digest"),
                ]
            )
        return command

    command = [
        sys.executable,
        str(context.capture_driver),
        str(
            _inside(
                context.project_root,
                item.get("source_project_parent"),
                "source project parent",
            )
        ),
        _string(item.get("project_name"), "project name"),
        str(_inside(context.project_root, item.get("input_root"), "input root")),
        str(output),
        "--cell-seal",
        str(
            _inside(context.project_root, item.get("cell_seal"), "cell seal", file=True)
        ),
        "--plan",
        str(context.plan_path),
        "--timeout-seconds",
        str(context.capture_timeout_seconds),
        "--expected-project-tree-sha256",
        _sha(
            _mapping(item.get("project_tree_snapshot"), "project tree snapshot").get(
                "sha256"
            ),
            "project-tree digest",
        ),
    ]
    if context.chunk["kind"] == "canary":
        command.append("--h2-round-trip")
    if context.prune_work_after_pass:
        command.append("--prune-work-after-pass")
    return command


def _file_identity_at(
    project_root: Path, value: Any, label: str, *, expected_path: Path | None = None
) -> tuple[Path, str]:
    reference = _mapping(value, label)
    path = _inside(project_root, reference.get("path"), f"{label} path", file=True)
    if expected_path is not None and path != expected_path.resolve():
        raise ValueError(f"{label} path differs from the expected output")
    digest = _sha(reference.get("sha256"), f"{label} digest")
    if sha256_file(path) != digest:
        raise ValueError(f"{label} digest mismatch")
    return path, digest


def validate_capture_result(
    context: RunnerContext, item: Mapping[str, Any], output: Path, log: Path
) -> dict[str, Any]:
    result_path = output / "capture-result.json"
    result = _load_json(result_path, "capture result")
    if result.get("schema_version") != CAPTURE_SCHEMA or result.get("status") != "pass":
        raise ValueError("capture result is not a passing v1 result")
    _, result_plan_sha = _file_identity_at(
        context.project_root,
        result.get("plan"),
        "capture plan",
        expected_path=context.plan_path,
    )
    if result_plan_sha != context.plan_sha256:
        raise ValueError("capture result used a different generated plan")
    source = _mapping(result.get("source_cell"), "capture source cell")
    expected_source = {
        "source_cell_id": item.get("source_cell_id"),
        "exact_identity": item.get("exact_identity"),
        "library_id": item.get("library_id"),
        "library_version": item.get("library_version"),
        "resolved_cell_sha256": item.get("resolved_cell_sha256"),
        "pipeline_manifest_sha256": _mapping(
            item.get("pipeline_manifest"), "manifest pipeline"
        ).get("sha256"),
    }
    for key, expected in expected_source.items():
        if source.get(key) != expected:
            raise ValueError(f"capture source-cell binding differs: {key}")
    if _mapping(source.get("cell_seal"), "capture cell seal").get("sha256") != item.get(
        "cell_seal_sha256"
    ):
        raise ValueError("capture cell-seal digest differs from the manifest")
    fresh_capture = item.get("capture_input_mode") == "fresh-sealed-object-import"
    if fresh_capture:
        if result.get("capture_method") != "fresh-sealed-object-import/v1":
            raise ValueError("capture result used the wrong fresh-input method")
        expected_inventory = _mapping(
            item.get("sealed_object_inventory"), "manifest sealed-object inventory"
        )
        observed_inventory = _mapping(
            result.get("sealed_objects"), "capture sealed-object inventory"
        )
        for key in ("inventory_sha256", "object_count", "object_bytes"):
            if observed_inventory.get(key) != expected_inventory.get(key):
                raise ValueError(f"capture sealed-object binding differs: {key}")
    else:
        source_project = _mapping(result.get("source"), "capture source project")
        expected_tree = _mapping(
            item.get("project_tree_snapshot"), "manifest project tree"
        )
        for key in ("project_tree", "project_tree_final"):
            if _mapping(source_project.get(key), f"capture {key}") != expected_tree:
                raise ValueError(f"capture source {key} differs from the manifest")

    normalized = _mapping(result.get("normalized"), "capture normalized evidence")
    semantic_sha = _sha(normalized.get("semantic_sha256"), "capture semantic digest")
    manifest_program_count = _positive_int(
        item.get("program_count"), "manifest Program count"
    )
    vectorized_program_count = _nonnegative_int(
        normalized.get("program_count"), "normalized vectorized Program count"
    )
    if normalized.get("vector_hash_collision_count") != 0:
        raise ValueError("capture reports an internal vector conflict")
    reconciliation = _mapping(result.get("reconciliation"), "capture reconciliation")
    if reconciliation.get("status") not in {"pass", "partial"}:
        raise ValueError("capture reconciliation was not admitted")
    admission = _mapping(
        reconciliation.get("admission"), "capture reconciliation admission"
    )
    expected_admission = (
        "admitted-complete"
        if reconciliation.get("status") == "pass"
        else "admitted-partial"
    )
    if admission.get("status") != expected_admission:
        raise ValueError("capture reconciliation admission is inconsistent")
    totals = _mapping(reconciliation.get("totals"), "capture reconciliation totals")
    programs_expected = _nonnegative_int(
        totals.get("programs_expected"), "reconciled expected Program count"
    )
    programs_vectorized = _nonnegative_int(
        totals.get("programs_vectorized"), "reconciled vectorized Program count"
    )
    programs_zero_signature = _nonnegative_int(
        totals.get("programs_zero_signature"),
        "reconciled zero-signature Program count",
    )
    if programs_vectorized != vectorized_program_count:
        raise ValueError(
            "normalized vectorized Program count differs from reconciliation"
        )
    if programs_vectorized + programs_zero_signature != programs_expected:
        raise ValueError(
            "reconciled Program classes do not cover the manifest inventory"
        )
    if fresh_capture:
        fresh_import = _mapping(result.get("fresh_import"), "capture fresh import")
        program_mapping = _mapping(
            result.get("program_mapping"), "capture fresh Program mapping"
        )
        if fresh_import.get("program_count") != manifest_program_count:
            raise ValueError("fresh import Program count differs from the manifest")
        if program_mapping.get("program_count") != manifest_program_count:
            raise ValueError("fresh Program mapping count differs from the manifest")
        mapping_path, _ = _file_identity_at(
            context.project_root,
            program_mapping.get("evidence"),
            "capture fresh Program mapping evidence",
            expected_path=output / "evidence/fresh-program-mapping.json",
        )
        mapping_document = _load_json(mapping_path, "fresh Program mapping evidence")
        if mapping_document.get("mapping_sha256") != program_mapping.get(
            "mapping_sha256"
        ):
            raise ValueError("fresh Program mapping digest differs from its summary")
        expected_reconciled_programs = _canonical_program_count(mapping_document)
    else:
        expected_reconciled_programs = manifest_program_count
    if programs_expected != expected_reconciled_programs:
        raise ValueError("reconciled canonical Program inventory is inconsistent")

    vector_path, vector_sha = _file_identity_at(
        context.project_root,
        result.get("vector_index"),
        "capture vector index",
        expected_path=output / "evidence/vector-index.bin",
    )
    vector_count = result["vector_index"].get("record_count")
    if (
        isinstance(vector_count, bool)
        or not isinstance(vector_count, int)
        or vector_count < 0
        or vector_count != normalized.get("unique_vector_count")
    ):
        raise ValueError("capture vector-index count differs from normalized evidence")
    bundle = _mapping(result.get("bundle"), "capture bundle")
    _, bundle_sha = _file_identity_at(
        context.project_root,
        bundle.get("bundle"),
        "capture bundle object",
        expected_path=output / "objects/bsim-signatures.tar.zst",
    )
    _file_identity_at(
        context.project_root,
        result.get("pre_cleanup_pass_receipt"),
        "capture pre-cleanup pass receipt",
        expected_path=output / "evidence/capture-pass-before-cleanup.json",
    )
    h2 = result.get("h2_round_trip")
    if context.chunk["kind"] == "canary" or fresh_capture:
        h2 = _mapping(h2, "canary H2 round trip")
        if (
            h2.get("status") != "pass"
            or h2.get("semantic_sha256") != semantic_sha
            or h2.get("program_count") != normalized.get("program_count")
            or h2.get("signature_count") != normalized.get("signature_count")
            or h2.get("omitted_function_count")
            != normalized.get("omitted_function_count")
        ):
            raise ValueError("canary H2 round trip did not preserve exact semantics")
    elif h2 is not None:
        raise ValueError("production capture unexpectedly ran an H2 round trip")
    independent_verification = verify_capture_output(
        project_root=context.project_root,
        output=output,
        capture=result,
        plan=context.plan,
    )
    if independent_verification.get("semantic_sha256") != semantic_sha:
        raise ValueError(
            "independent capture verification returned a different semantic digest"
        )
    return {
        "source_cell_id": item["source_cell_id"],
        "status": "pass",
        "output_path": _relative(output, context.project_root),
        "capture_result": {
            "path": _relative(result_path, context.project_root),
            "sha256": sha256_file(result_path),
        },
        "semantic_sha256": semantic_sha,
        "bundle_sha256": bundle_sha,
        "vector_index": {
            "path": _relative(vector_path, context.project_root),
            "sha256": vector_sha,
            "record_count": vector_count,
        },
        "supervisor_log": {
            "path": _relative(log, context.project_root),
            "sha256": sha256_file(log),
        },
        "h2_round_trip": h2 if context.chunk["kind"] == "canary" else None,
    }


def validate_archived_chunk_receipt(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    chunk_id: str,
    receipt_path: Path,
    resolution_validator: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Revalidate a durable passing receipt at its resolution issue time.

    This is the crash-window validator used after capture work is complete but
    before the ledger receipt commit.  It deliberately repeats the exact
    per-capture archival checks and replays strict worker-resolution validation
    at the receipt's own ``created_at``.  The receipt may legitimately be stale
    at crash-recovery time, but it must have been fresh and fully bound when it
    was issued.
    """

    root = project_root.expanduser().resolve()
    plan_path = _inside(root, str(plan_path), "archived plan", file=True)
    manifest_path = _inside(root, str(manifest_path), "archived manifest", file=True)
    receipt_path = _inside(root, str(receipt_path), "archived chunk receipt", file=True)
    plan = _load_toml(plan_path, "archived generated plan")
    manifest = _load_json(manifest_path, "archived materialized manifest")
    if plan.get("schema_version") != PLAN_SCHEMA:
        raise ValueError("archived receipt plan has an unsupported schema")
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise ValueError("archived receipt manifest has an unsupported schema")
    plan_sha = sha256_file(plan_path)
    manifest_sha = sha256_file(manifest_path)
    _reference(
        root,
        manifest.get("plan"),
        "archived manifest plan",
        expected_path=plan_path,
        expected_sha256=plan_sha,
    )
    dispatch = _mapping(plan.get("dispatch"), "archived plan dispatch")
    dispatch_path, dispatch_sha = _reference(
        root,
        {"path": dispatch.get("path"), "sha256": dispatch.get("sha256")},
        "archived plan dispatch",
    )
    chunk = _manifest_chunk(manifest, chunk_id)
    items = _work_items(manifest, chunk)
    outputs = _mapping(plan.get("outputs"), "archived plan outputs")
    runtime_root = _inside(root, outputs.get("runtime_root"), "runtime root")
    parent_key = "canary_root" if chunk["kind"] == "canary" else "production_root"
    chunk_parent = _declared_path(root, runtime_root, outputs, parent_key)
    chunk_output = chunk_parent / chunk_id
    receipt_root = _declared_path(root, runtime_root, outputs, "receipt_root")
    if receipt_path != (receipt_root / "chunks" / f"{chunk_id}.json").resolve():
        raise ValueError("archived receipt is not at the plan-declared chunk path")

    receipt = _load_json(receipt_path, "archived chunk receipt")
    if set(receipt) != {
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
    }:
        raise ValueError("archived chunk receipt has an unexpected schema")
    if (
        receipt.get("schema_version") != CHUNK_RECEIPT_SCHEMA
        or receipt.get("status") != "pass"
        or receipt.get("unclaimed_source_cell_ids") != []
    ):
        raise ValueError("archived chunk receipt is not an exact pass")
    _reference(
        root,
        receipt.get("plan"),
        "archived receipt plan",
        expected_path=plan_path,
        expected_sha256=plan_sha,
    )
    _reference(
        root,
        receipt.get("manifest"),
        "archived receipt manifest",
        expected_path=manifest_path,
        expected_sha256=manifest_sha,
    )
    _reference(
        root,
        receipt.get("dispatch"),
        "archived receipt dispatch",
        expected_path=dispatch_path,
        expected_sha256=dispatch_sha,
    )
    resolution_path, resolution_sha = _reference(
        root, receipt.get("worker_resolution"), "archived worker resolution"
    )
    resolution = _load_json(resolution_path, "archived worker resolution")
    if (
        resolution.get("schema_version") != "fidb-bsim-c10-worker-resolution/v2"
        or resolution.get("status") != "pass"
        or resolution.get("blockers") != []
    ):
        raise ValueError("archived worker resolution is not an unblocked v2 pass")
    try:
        resolution_created = datetime.fromisoformat(
            _string(
                resolution.get("created_at"),
                "archived worker-resolution created_at",
            )
        )
    except ValueError as error:
        raise ValueError(
            "archived worker-resolution created_at is not ISO-8601"
        ) from error
    if resolution_created.tzinfo is None or resolution_created.utcoffset() is None:
        raise ValueError("archived worker-resolution created_at lacks an offset")
    for name, expected_path, expected_sha in (
        ("plan", plan_path, plan_sha),
        ("manifest", manifest_path, manifest_sha),
        ("dispatch", dispatch_path, dispatch_sha),
    ):
        _reference(
            root,
            resolution.get(name),
            f"archived worker-resolution {name}",
            expected_path=expected_path,
            expected_sha256=expected_sha,
        )
    expected_chunk = {
        "chunk_id": chunk_id,
        "kind": chunk["kind"],
        "library_id": chunk["library_id"],
        "library_version": chunk["library_version"],
        "workload_stratum_id": chunk["workload_stratum_id"],
        "cell_count": chunk["cell_count"],
        "canonical_sha256": canonical_sha256(chunk),
        "source_cell_list_sha256": source_cell_list_sha256(chunk["source_cell_ids"]),
    }
    if _mapping(receipt.get("chunk"), "archived receipt chunk") != expected_chunk:
        raise ValueError("archived receipt has a different exact chunk binding")
    resolution_chunk = _mapping(
        resolution.get("chunk"), "archived worker-resolution chunk"
    )
    for key, expected in expected_chunk.items():
        if resolution_chunk.get(key) != expected:
            raise ValueError(
                f"archived worker resolution has a different chunk binding: {key}"
            )
    workers = _positive_int(receipt.get("resolved_workers"), "archived workers")
    if (
        resolution.get("resolved_workers") != workers
        or workers > 10
        or workers > int(chunk["cell_count"])
        or (chunk["kind"] == "canary" and workers != 1)
    ):
        raise ValueError("archived receipt has an invalid resolved-worker count")

    qualification_root = _declared_path(
        root, runtime_root, outputs, "qualification_root"
    )
    qualification_path = (
        None
        if chunk["kind"] == "canary"
        else qualification_root / f"{chunk['workload_stratum_id']}.json"
    )
    validator = resolution_validator or validate_resolution_receipt
    validator(
        project_root=root,
        receipt=resolution,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
        now=resolution_created,
    )

    execution = _mapping(plan.get("execution"), "archived plan execution")
    capture_driver, _ = _reference(
        root,
        {
            "path": execution.get("capture_driver"),
            "sha256": execution.get("capture_driver_sha256"),
        },
        "archived capture driver",
    )
    context = RunnerContext(
        project_root=root,
        plan_path=plan_path,
        plan_sha256=plan_sha,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        dispatch_path=dispatch_path,
        dispatch_sha256=dispatch_sha,
        ledger=runtime_root / "work-ledger.sqlite3",
        worker_resolution_path=resolution_path,
        worker_resolution_sha256=resolution_sha,
        plan=plan,
        manifest=manifest,
        chunk=chunk,
        work_items=items,
        workers=workers,
        capture_timeout_seconds=1,
        outer_timeout_seconds=1,
        termination_grace_seconds=1,
        chunk_output=chunk_output,
        receipt_path=receipt_path,
        qualification_root=qualification_root,
        report_root=_inside(root, outputs.get("report_root"), "report root"),
        capture_driver=capture_driver,
        prune_work_after_pass=False,
    )
    results = _list(receipt.get("results"), "archived chunk results")
    if len(results) != len(chunk["source_cell_ids"]):
        raise ValueError("archived passing receipt omits a source cell")
    for ordinal, (source_id, raw) in enumerate(
        zip(chunk["source_cell_ids"], results, strict=True), start=1
    ):
        result = dict(_mapping(raw, "archived chunk result"))
        if result.get("source_cell_id") != source_id or result.get("status") != "pass":
            raise ValueError("archived result order/source identity differs")
        suffix = hashlib.sha256(source_id.encode()).hexdigest()[:12]
        expected_output = chunk_output / "cells" / f"cell-{ordinal:04d}-{suffix}"
        expected_log = chunk_output / "logs" / f"cell-{ordinal:04d}-{suffix}.log"
        output = _inside(root, result.get("output_path"), "archived cell output")
        if (
            output != expected_output.resolve()
            or not output.is_dir()
            or output.is_symlink()
        ):
            raise ValueError("archived cell output is outside its exact chunk slot")
        log, _ = _reference(
            root,
            result.get("supervisor_log"),
            "archived capture log",
            expected_path=expected_log,
        )
        revalidated = validate_capture_result(context, items[source_id], output, log)
        if revalidated != result:
            raise ValueError(
                "archived result differs from revalidated capture evidence"
            )
    return receipt


def write_json_exclusive_durable(path: Path, value: Mapping[str, Any]) -> str:
    if path.exists() or path.is_symlink():
        raise ValueError(f"refusing to overwrite durable evidence: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(value, indent=2, sort_keys=True) + "\n"
    body_bytes = body.encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".part", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise ValueError(
                f"refusing to overwrite durable evidence: {path}"
            ) from error
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)
    return hashlib.sha256(body_bytes).hexdigest()


def _boot_id() -> str:
    try:
        value = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )
    except (OSError, UnicodeDecodeError) as error:
        raise RuntimeError("could not read the Linux boot identity") from error
    if not value or any(character not in "0123456789abcdef-" for character in value):
        raise RuntimeError("Linux boot identity has an unsafe format")
    return value


def process_identity(pid: int) -> dict[str, Any] | None:
    """Read the PID-reuse-resistant Linux process identity used by the registry."""

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("process PID must be a positive integer")
    try:
        value = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, UnicodeDecodeError) as error:
        raise RuntimeError(f"could not inspect process {pid}") from error
    closing = value.rfind(")")
    if closing < 0:
        raise RuntimeError(f"process {pid} has a malformed /proc stat record")
    prefix = value[:closing]
    fields = value[closing + 2 :].split()
    try:
        observed_pid = int(prefix.split("(", 1)[0].strip())
        state = fields[0]
        parent_pid = int(fields[1])
        process_group_id = int(fields[2])
        session_id = int(fields[3])
        start_ticks = int(fields[19])
    except (IndexError, ValueError) as error:
        raise RuntimeError(
            f"process {pid} has a malformed /proc stat record"
        ) from error
    if observed_pid != pid or start_ticks <= 0:
        raise RuntimeError(f"process {pid} has an inconsistent /proc identity")
    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "process_group_id": process_group_id,
        "session_id": session_id,
        "start_ticks": start_ticks,
        "state": state,
        "boot_id": _boot_id(),
    }


def _capture_group_members(entry: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return every member of the exact registered capture session.

    A capture descendant may create another process group without leaving the
    launcher's session.  Session membership, rather than only the launcher's
    initial process group, is therefore the durable containment boundary.
    """

    pid = _positive_int(entry.get("pid"), "registered capture PID")
    process_group_id = _positive_int(
        entry.get("process_group_id"), "registered capture process group"
    )
    session_id = _positive_int(entry.get("session_id"), "registered capture session")
    start_ticks = _positive_int(
        entry.get("start_ticks"), "registered capture start time"
    )
    boot_id = _string(entry.get("boot_id"), "registered capture boot identity")
    if pid != process_group_id or pid != session_id:
        raise ValueError(
            "registered capture is not its own session/process-group leader"
        )
    if boot_id != _boot_id():
        raise ValueError("registered capture belongs to a different Linux boot")

    leader = process_identity(pid)
    if leader is not None and (
        leader["start_ticks"] != start_ticks
        or leader["process_group_id"] != process_group_id
        or leader["session_id"] != session_id
    ):
        raise ValueError("registered capture PID was reused or changed identity")

    members: list[dict[str, Any]] = []
    try:
        candidates = list(Path("/proc").iterdir())
    except OSError as error:
        raise RuntimeError("could not enumerate Linux processes") from error
    for candidate in candidates:
        if not candidate.name.isdigit():
            continue
        try:
            member = process_identity(int(candidate.name))
        except RuntimeError:
            raise
        if member is None or member["session_id"] != session_id:
            continue
        if member["start_ticks"] < start_ticks:
            raise ValueError("registered capture session predates its recorded leader")
        members.append(member)
    if leader is None and members:
        raise ValueError(
            "registered capture leader vanished while session members remain"
        )
    return sorted(members, key=lambda item: int(item["pid"]))


def _signal_capture_session(entry: Mapping[str, Any], signum: int) -> list[int]:
    """Signal each exact validated process generation in one capture session."""

    signaled: list[int] = []
    for member in _capture_group_members(entry):
        pid = int(member["pid"])
        descriptor: int | None = None
        try:
            descriptor = os.pidfd_open(pid, 0)
            # The pidfd pins one generation.  Re-read /proc after opening it
            # and require the same start/session identity before signalling.
            current = process_identity(pid)
            if current is None:
                continue
            for key in ("start_ticks", "session_id", "process_group_id", "boot_id"):
                if current[key] != member[key]:
                    raise ValueError(
                        "capture process identity changed before pidfd signal"
                    )
            try:
                signal.pidfd_send_signal(descriptor, signum)
            except ProcessLookupError:
                continue
            signaled.append(int(member["process_group_id"]))
        except (AttributeError, OSError) as error:
            raise RuntimeError(
                "could not obtain a PID-reuse-safe capture handle"
            ) from error
        finally:
            if descriptor is not None:
                os.close(descriptor)
    return sorted(set(signaled))


def _validate_registry_document(
    document: Mapping[str, Any],
    *,
    expected_plan_sha256: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_chunk_id: str | None = None,
    expected_runner_pid: int | None = None,
    expected_runner_start_ticks: int | None = None,
) -> dict[str, Any]:
    value = dict(_mapping(document, "active-capture registry"))
    required = {
        "schema_version",
        "status",
        "revision",
        "plan_sha256",
        "manifest_sha256",
        "chunk_id",
        "runner",
        "captures",
        "closed_by",
        "closure_reason",
    }
    if set(value) != required:
        raise ValueError("active-capture registry has an unexpected schema")
    if value.get("schema_version") != CAPTURE_REGISTRY_SCHEMA:
        raise ValueError("unsupported active-capture registry schema")
    if value.get("status") not in {"active", "closed", "uncertain"}:
        raise ValueError("active-capture registry has an invalid status")
    revision = value.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise ValueError("active-capture registry has an invalid revision")
    plan_sha = _sha(value.get("plan_sha256"), "registry plan digest")
    manifest_sha = _sha(value.get("manifest_sha256"), "registry manifest digest")
    chunk_id = _string(value.get("chunk_id"), "registry chunk ID")
    if expected_plan_sha256 is not None and plan_sha != expected_plan_sha256:
        raise ValueError("active-capture registry has a different plan digest")
    if (
        expected_manifest_sha256 is not None
        and manifest_sha != expected_manifest_sha256
    ):
        raise ValueError("active-capture registry has a different manifest digest")
    if expected_chunk_id is not None and chunk_id != expected_chunk_id:
        raise ValueError("active-capture registry has a different chunk ID")

    runner = dict(_mapping(value.get("runner"), "registry runner identity"))
    if set(runner) != {
        "pid",
        "process_group_id",
        "session_id",
        "start_ticks",
        "boot_id",
    }:
        raise ValueError("active-capture registry runner identity is incomplete")
    runner_pid = _positive_int(runner.get("pid"), "registry runner PID")
    runner_group = _positive_int(
        runner.get("process_group_id"), "registry runner process group"
    )
    runner_session = _positive_int(runner.get("session_id"), "registry runner session")
    runner_start = _positive_int(
        runner.get("start_ticks"), "registry runner start time"
    )
    runner_boot = _string(runner.get("boot_id"), "registry runner boot identity")
    if runner_pid != runner_group or runner_pid != runner_session:
        raise ValueError("registry runner is not an isolated session leader")
    if runner_boot != _boot_id():
        raise ValueError("registry runner belongs to a different Linux boot")
    if expected_runner_pid is not None and runner_pid != expected_runner_pid:
        raise ValueError("active-capture registry has a different runner PID")
    if (
        expected_runner_start_ticks is not None
        and runner_start != expected_runner_start_ticks
    ):
        raise ValueError("active-capture registry has a different runner start time")

    captures = _list(value.get("captures"), "registry captures")
    observed_pids: set[int] = set()
    normalized: list[dict[str, Any]] = []
    for raw in captures:
        entry = dict(_mapping(raw, "registered capture"))
        if set(entry) != {
            "source_cell_id",
            "pid",
            "process_group_id",
            "session_id",
            "start_ticks",
            "boot_id",
            "state",
        }:
            raise ValueError("registered capture has an unexpected schema")
        source_id = _string(entry.get("source_cell_id"), "registered source-cell ID")
        pid = _positive_int(entry.get("pid"), "registered capture PID")
        group = _positive_int(
            entry.get("process_group_id"), "registered capture process group"
        )
        session = _positive_int(entry.get("session_id"), "registered capture session")
        start = _positive_int(entry.get("start_ticks"), "registered capture start time")
        boot = _string(entry.get("boot_id"), "registered capture boot identity")
        state = entry.get("state")
        if pid != group or pid != session or boot != runner_boot:
            raise ValueError("registered capture identity is inconsistent")
        if pid in observed_pids:
            raise ValueError("active-capture registry repeats a capture PID")
        if state not in {"active", "stopped"}:
            raise ValueError("registered capture has an invalid state")
        observed_pids.add(pid)
        normalized.append(
            {
                "source_cell_id": source_id,
                "pid": pid,
                "process_group_id": group,
                "session_id": session,
                "start_ticks": start,
                "boot_id": boot,
                "state": state,
            }
        )
    if value["status"] == "closed" and any(
        entry["state"] == "active" for entry in normalized
    ):
        raise ValueError("closed active-capture registry still has active entries")
    if value["status"] == "active" and value.get("closed_by") is not None:
        raise ValueError("active registry unexpectedly records a closer")
    if value.get("closed_by") not in {None, "runner", "supervisor"}:
        raise ValueError("active-capture registry has an invalid closer")
    if value.get("closure_reason") is not None and not isinstance(
        value.get("closure_reason"), str
    ):
        raise ValueError("active-capture registry has an invalid closure reason")
    value["runner"] = runner
    value["captures"] = normalized
    return value


def load_capture_registry(
    path: Path,
    *,
    expected_plan_sha256: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_chunk_id: str | None = None,
    expected_runner_pid: int | None = None,
    expected_runner_start_ticks: int | None = None,
) -> dict[str, Any]:
    def stable_read() -> tuple[tuple[int, ...], bytes, str]:
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as error:
            raise ValueError(
                f"active-capture registry is unavailable or unsafe: {path}"
            ) from error
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("active-capture registry is not a regular file")
            blocks: list[bytes] = []
            while True:
                block = os.read(descriptor, 1024 * 1024)
                if not block:
                    break
                blocks.append(block)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        metadata = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if metadata[:5] != metadata[5:]:
            raise ValueError("active-capture registry changed while it was read")
        body = b"".join(blocks)
        if len(body) != before.st_size:
            raise ValueError("active-capture registry size changed while it was read")
        try:
            path_after = path.lstat()
        except OSError as error:
            raise ValueError(
                "active-capture registry disappeared after read"
            ) from error
        if (
            stat.S_ISLNK(path_after.st_mode)
            or (
                path_after.st_dev,
                path_after.st_ino,
                path_after.st_size,
                path_after.st_mtime_ns,
                path_after.st_ctime_ns,
            )
            != metadata[:5]
        ):
            raise ValueError("active-capture registry path changed while it was read")
        return metadata[:5], body, hashlib.sha256(body).hexdigest()

    first = stable_read()
    second = stable_read()
    if first != second:
        raise ValueError("active-capture registry content drifted across reads")
    try:
        decoded = json.loads(first[1].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid active-capture registry: {path}") from error
    document = dict(_mapping(decoded, "active-capture registry"))
    return _validate_registry_document(
        document,
        expected_plan_sha256=expected_plan_sha256,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_chunk_id=expected_chunk_id,
        expected_runner_pid=expected_runner_pid,
        expected_runner_start_ticks=expected_runner_start_ticks,
    )


def _replace_json_durable(path: Path, value: Mapping[str, Any]) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError("active-capture registry disappeared or became unsafe")
    body = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".part", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


class ActiveCaptureRegistry:
    """Durable mutable registry for independently sessioned capture processes."""

    def __init__(self, path: Path, document: dict[str, Any]):
        self.path = path
        self.document = document

    @classmethod
    def create(cls, context: RunnerContext, path: Path) -> "ActiveCaptureRegistry":
        expected_parent = context.report_root / "active-capture-registries"
        if path.parent.resolve() != expected_parent.resolve():
            raise ValueError("active-capture registry is outside its reviewed root")
        relative_parent = expected_parent.relative_to(context.project_root)
        cursor = context.project_root
        for part in relative_parent.parts:
            cursor /= part
            if cursor.is_symlink():
                raise ValueError("active-capture registry parent contains a symlink")
            if cursor.exists() and not cursor.is_dir():
                raise ValueError("active-capture registry parent is not a directory")
        if path.exists() or path.is_symlink():
            raise ValueError(f"active-capture registry already exists: {path}")
        runner = process_identity(os.getpid())
        if runner is None:
            raise RuntimeError("could not inspect the current runner process")
        if not (runner["pid"] == runner["process_group_id"] == runner["session_id"]):
            raise ValueError("C10 runner is not an isolated session leader")
        document = {
            "schema_version": CAPTURE_REGISTRY_SCHEMA,
            "status": "active",
            "revision": 0,
            "plan_sha256": context.plan_sha256,
            "manifest_sha256": context.manifest_sha256,
            "chunk_id": context.chunk["chunk_id"],
            "runner": {
                key: runner[key]
                for key in (
                    "pid",
                    "process_group_id",
                    "session_id",
                    "start_ticks",
                    "boot_id",
                )
            },
            "captures": [],
            "closed_by": None,
            "closure_reason": None,
        }
        write_json_exclusive_durable(path, document)
        return cls(path, _validate_registry_document(document))

    def _commit(self) -> None:
        self.document["revision"] = int(self.document["revision"]) + 1
        validated = _validate_registry_document(self.document)
        _replace_json_durable(self.path, validated)
        self.document = validated

    def register(self, active: ActiveCapture) -> None:
        if self.document["status"] != "active":
            raise ValueError("cannot register a capture in a closed registry")
        identity = process_identity(active.process_group_id)
        if identity is None:
            raise RuntimeError("capture launcher exited before durable registration")
        if not (
            identity["pid"]
            == identity["process_group_id"]
            == identity["session_id"]
            == active.process_group_id
        ):
            raise ValueError("capture launcher is not an isolated session leader")
        self.document["captures"].append(
            {
                "source_cell_id": str(active.item["source_cell_id"]),
                "pid": identity["pid"],
                "process_group_id": identity["process_group_id"],
                "session_id": identity["session_id"],
                "start_ticks": identity["start_ticks"],
                "boot_id": identity["boot_id"],
                "state": "active",
            }
        )
        self._commit()

    def mark_stopped(self, active: ActiveCapture) -> None:
        matches = [
            entry
            for entry in self.document["captures"]
            if entry["pid"] == active.process_group_id
        ]
        if len(matches) != 1:
            raise ValueError("capture registry does not contain one matching process")
        entry = matches[0]
        if entry["state"] == "stopped":
            return
        if _capture_group_members(entry):
            raise RuntimeError(
                "cannot stop registry entry while its group still exists"
            )
        entry["state"] = "stopped"
        self._commit()

    def close(self, *, closed_by: str, reason: str) -> None:
        if closed_by not in {"runner", "supervisor"}:
            raise ValueError("invalid active-capture registry closer")
        for entry in self.document["captures"]:
            if entry["state"] == "active":
                if _capture_group_members(entry):
                    raise RuntimeError("active capture group remains at registry close")
                entry["state"] = "stopped"
        self.document["status"] = "closed"
        self.document["closed_by"] = closed_by
        self.document["closure_reason"] = reason
        self._commit()

    def mark_uncertain(self, reason: str) -> None:
        self.document["status"] = "uncertain"
        self.document["closed_by"] = None
        self.document["closure_reason"] = reason
        self._commit()


def reconcile_registered_capture_groups(
    path: Path,
    *,
    expected_plan_sha256: str,
    expected_manifest_sha256: str,
    expected_chunk_id: str,
    expected_runner_pid: int,
    expected_runner_start_ticks: int,
    signum: int | None,
    wait_seconds: float,
    close_if_clear: bool,
    closure_reason: str,
) -> dict[str, Any]:
    """Validate, optionally signal, and durably reconcile registered groups."""

    if signum not in {None, signal.SIGTERM, signal.SIGKILL}:
        raise ValueError("unsupported registered capture signal")
    if wait_seconds < 0:
        raise ValueError("registered capture wait must be non-negative")
    document = load_capture_registry(
        path,
        expected_plan_sha256=expected_plan_sha256,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_chunk_id=expected_chunk_id,
        expected_runner_pid=expected_runner_pid,
        expected_runner_start_ticks=expected_runner_start_ticks,
    )
    deadline = time.monotonic() + wait_seconds
    signaled: list[int] = []
    survivors: list[int] = []
    while True:
        # A descendant can create another process group within the registered
        # capture session after an earlier /proc snapshot.  Re-enumerate and
        # signal on every bounded reconciliation pass so a newly observed
        # group cannot escape the hard-kill phase merely by racing the first
        # signal snapshot.
        if signum is not None:
            for entry in document["captures"]:
                if entry["state"] == "active":
                    signaled.extend(_signal_capture_session(entry, signum))
        survivors = []
        for entry in document["captures"]:
            if entry["state"] != "active":
                continue
            members = _capture_group_members(entry)
            if members:
                survivors.extend(int(member["process_group_id"]) for member in members)
            else:
                entry["state"] = "stopped"
        if not survivors or time.monotonic() >= deadline:
            break
        time.sleep(0.05)

    if close_if_clear and not survivors and document["status"] != "closed":
        document["status"] = "closed"
        document["closed_by"] = "supervisor"
        document["closure_reason"] = closure_reason
    document["revision"] = int(document["revision"]) + 1
    document = _validate_registry_document(
        document,
        expected_plan_sha256=expected_plan_sha256,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_chunk_id=expected_chunk_id,
        expected_runner_pid=expected_runner_pid,
        expected_runner_start_ticks=expected_runner_start_ticks,
    )
    _replace_json_durable(path, document)
    return {
        "status": document["status"],
        "signaled_process_groups": sorted(set(signaled)),
        "surviving_process_groups": sorted(set(survivors)),
        "registry_sha256": sha256_file(path),
        "document": document,
    }


def _process_group_exists(process_group_id: int) -> bool:
    try:
        os.killpg(process_group_id, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_process_group(process: Any, signum: int) -> None:
    process_group_id = int(process.pid)
    try:
        os.killpg(process_group_id, signum)
        return
    except ProcessLookupError:
        return
    except (OSError, AttributeError, TypeError, ValueError):
        pass
    try:
        if signum == signal.SIGKILL:
            process.kill()
        else:
            process.terminate()
    except (OSError, AttributeError):
        pass


def _terminate_processes(processes: list[Any], *, grace_seconds: float) -> None:
    """Terminate every owned capture process group with one shared grace window."""

    if not processes:
        return
    groups = {int(process.pid): process for process in processes}
    for process in groups.values():
        _signal_process_group(process, signal.SIGTERM)
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        remaining = []
        for process_group_id, process in groups.items():
            try:
                process.poll()
            except (OSError, AttributeError):
                pass
            if _process_group_exists(process_group_id):
                remaining.append(process_group_id)
        if not remaining:
            break
        time.sleep(0.05)
    for process_group_id, process in groups.items():
        if _process_group_exists(process_group_id):
            _signal_process_group(process, signal.SIGKILL)
    reap_deadline = time.monotonic() + grace_seconds
    for process in groups.values():
        remaining = max(0.0, reap_deadline - time.monotonic())
        try:
            process.wait(timeout=remaining)
        except (subprocess.TimeoutExpired, OSError, AttributeError):
            pass
    survivors = [
        process_group_id
        for process_group_id in groups
        if _process_group_exists(process_group_id)
    ]
    if survivors:
        raise RuntimeError(
            "capture process groups survived SIGKILL: "
            + ",".join(str(value) for value in survivors)
        )


def _terminate_process(process: Any, *, grace_seconds: float) -> None:
    """Terminate one owned capture process group, including its descendants."""

    _terminate_processes([process], grace_seconds=grace_seconds)


def _failed_outcome(
    context: RunnerContext, active: ActiveCapture, error: str
) -> dict[str, Any]:
    result_path = active.output / "capture-result.json"
    return {
        "source_cell_id": active.item["source_cell_id"],
        "status": "failed",
        "output_path": (
            _relative(active.output, context.project_root)
            if active.output.exists()
            else None
        ),
        "capture_result": (
            {
                "path": _relative(result_path, context.project_root),
                "sha256": sha256_file(result_path),
            }
            if result_path.is_file()
            else None
        ),
        "supervisor_log": {
            "path": _relative(active.log, context.project_root),
            "sha256": sha256_file(active.log),
        },
        "error": error,
    }


def _finish_failed_job(context: RunnerContext, outcome: Mapping[str, Any]) -> None:
    work.finish_job(
        context.ledger,
        str(outcome["source_cell_id"]),
        output_path=outcome.get("output_path"),
        result_sha256=(outcome.get("capture_result") or {}).get("sha256"),
        semantic_sha256=None,
        bundle_sha256=None,
        error=str(outcome["error"]),
    )


def _capture_launcher_main(arguments: list[str]) -> int:
    """Wait for the parent's durable-registration token before capture exec."""

    if len(arguments) < 3 or arguments[1] != "--":
        raise SystemExit("invalid capture-launcher invocation")
    try:
        gate_fd = int(arguments[0])
    except ValueError as error:
        raise SystemExit("invalid capture-launcher gate descriptor") from error
    try:
        token = os.read(gate_fd, 1)
    finally:
        os.close(gate_fd)
    if token != b"G":
        return 125
    command = arguments[2:]
    if not command or not Path(command[0]).is_absolute():
        raise SystemExit("capture-launcher command is not absolute")
    # The parent blocks its stop signals around Popen so it cannot be killed in
    # the spawn-to-durable-registration window.  Do not carry that temporary
    # mask into the real capture executable.
    signal.pthread_sigmask(signal.SIG_UNBLOCK, _STOP_SIGNALS)
    os.execv(command[0], command)
    raise AssertionError("capture exec unexpectedly returned")


def _spawn_capture(
    context: RunnerContext,
    job: dict[str, Any],
    ordinal: int,
    *,
    active: list[ActiveCapture],
    registry: ActiveCaptureRegistry | None,
    process_factory: Callable[..., Any],
    monotonic: Callable[[], float],
) -> None:
    item = context.work_items[str(job["source_cell_id"])]
    identity_digest = hashlib.sha256(str(item["source_cell_id"]).encode()).hexdigest()[
        :12
    ]
    output = context.chunk_output / "cells" / f"cell-{ordinal:04d}-{identity_digest}"
    if output.exists() or output.is_symlink():
        raise ValueError(f"cell output already exists: {output}")
    log = context.chunk_output / "logs" / f"cell-{ordinal:04d}-{identity_digest}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    stream = log.open("xb")
    process: Any | None = None
    capture: ActiveCapture | None = None
    read_fd: int | None = None
    write_fd: int | None = None
    registered = False
    previous_mask: set[signal.Signals] | None = None
    try:
        if registry is not None:
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
            read_fd, write_fd = os.pipe()
            os.set_inheritable(read_fd, True)
            command = [
                sys.executable,
                str(Path(__file__).resolve()),
                "--capture-launcher-fd",
                str(read_fd),
                "--",
                *capture_command(context, item, output),
            ]
            process = process_factory(
                command,
                cwd=context.project_root,
                stdout=stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                pass_fds=(read_fd,),
            )
            os.close(read_fd)
            read_fd = None
        else:
            process = process_factory(
                capture_command(context, item, output),
                cwd=context.project_root,
                stdout=stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        process_group_id = int(process.pid)
        capture = ActiveCapture(
            job,
            item,
            output,
            log,
            stream,
            process,
            process_group_id,
            monotonic(),
        )
        if registry is not None:
            registry.register(capture)
            registered = True
            if os.write(write_fd, b"G") != 1:
                raise OSError("capture-launcher gate token was not delivered")
            os.close(write_fd)
            write_fd = None
        active.append(capture)
    except BaseException:
        if read_fd is not None:
            os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)
        if process is not None:
            try:
                _terminate_process(
                    process, grace_seconds=context.termination_grace_seconds
                )
                if registered and registry is not None and capture is not None:
                    registry.mark_stopped(capture)
            except BaseException:
                if capture is not None:
                    active.append(capture)
        stream.close()
        raise
    finally:
        if previous_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def _chunk_receipt(
    context: RunnerContext, outcomes: list[dict[str, Any]], status: str
) -> dict[str, Any]:
    by_id = {row["source_cell_id"]: row for row in outcomes}
    ordered = [
        by_id[source_id]
        for source_id in context.chunk["source_cell_ids"]
        if source_id in by_id
    ]
    return {
        "schema_version": CHUNK_RECEIPT_SCHEMA,
        "status": status,
        "plan": {
            "path": _relative(context.plan_path, context.project_root),
            "sha256": context.plan_sha256,
        },
        "manifest": {
            "path": _relative(context.manifest_path, context.project_root),
            "sha256": context.manifest_sha256,
        },
        "dispatch": {
            "path": _relative(context.dispatch_path, context.project_root),
            "sha256": context.dispatch_sha256,
        },
        "worker_resolution": {
            "path": _relative(context.worker_resolution_path, context.project_root),
            "sha256": context.worker_resolution_sha256,
        },
        "chunk": {
            "chunk_id": context.chunk["chunk_id"],
            "kind": context.chunk["kind"],
            "library_id": context.chunk["library_id"],
            "library_version": context.chunk["library_version"],
            "workload_stratum_id": context.chunk["workload_stratum_id"],
            "cell_count": context.chunk["cell_count"],
            "canonical_sha256": canonical_sha256(context.chunk),
            "source_cell_list_sha256": source_cell_list_sha256(
                context.chunk["source_cell_ids"]
            ),
        },
        "resolved_workers": context.workers,
        "results": ordered,
        "unclaimed_source_cell_ids": [
            source_id
            for source_id in context.chunk["source_cell_ids"]
            if source_id not in by_id
        ],
    }


def _write_canary_qualification(
    context: RunnerContext, outcome: Mapping[str, Any], chunk_receipt_sha: str
) -> tuple[Path, str]:
    library = context.chunk["library_id"]
    stratum = context.chunk["workload_stratum_id"]
    h2_path = context.qualification_root / f"{stratum}-h2-canary-result.json"
    qualification_path = context.qualification_root / f"{stratum}.json"
    common = {
        "plan": {
            "path": _relative(context.plan_path, context.project_root),
            "sha256": context.plan_sha256,
        },
        "manifest": {
            "path": _relative(context.manifest_path, context.project_root),
            "sha256": context.manifest_sha256,
        },
        "dispatch": {
            "path": _relative(context.dispatch_path, context.project_root),
            "sha256": context.dispatch_sha256,
        },
        "chunk": {
            "chunk_id": context.chunk["chunk_id"],
            "canonical_sha256": canonical_sha256(context.chunk),
            "source_cell_list_sha256": source_cell_list_sha256(
                context.chunk["source_cell_ids"]
            ),
            "receipt": {
                "path": _relative(context.receipt_path, context.project_root),
                "sha256": chunk_receipt_sha,
            },
        },
        "capture": dict(outcome["capture_result"]),
        "worker_resolution": {
            "path": _relative(context.worker_resolution_path, context.project_root),
            "sha256": context.worker_resolution_sha256,
        },
        "library_id": library,
        "library_version": context.chunk["library_version"],
        "workload_stratum_id": stratum,
    }
    h2_document = {
        "schema_version": H2_RESULT_SCHEMA,
        "status": "pass",
        "completed": True,
        "h2_round_trip": True,
        **common,
        "semantic_sha256": outcome["semantic_sha256"],
        "h2_evidence": outcome["h2_round_trip"],
    }
    h2_sha = write_json_exclusive_durable(h2_path, h2_document)
    qualification = {
        "schema_version": QUALIFICATION_SCHEMA,
        "status": "pass",
        **common,
        "canary_result": {
            "path": _relative(h2_path, context.project_root),
            "sha256": h2_sha,
            "status": "pass",
            "completed": True,
            "h2_round_trip": True,
        },
    }
    qualification_sha = write_json_exclusive_durable(qualification_path, qualification)
    return qualification_path, qualification_sha


def _install_stop_signal_handlers() -> dict[int, Any]:
    previous: dict[int, Any] = {}

    def stop(signum: int, _frame: Any) -> None:
        raise RunnerInterrupted(signum)

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous[signum] = signal.getsignal(signum)
        signal.signal(signum, stop)
    return previous


def _ignore_stop_signals() -> None:
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, signal.SIG_IGN)


def _restore_signal_handlers(previous: Mapping[int, Any]) -> None:
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def _close_capture_log(active: ActiveCapture) -> list[str]:
    errors: list[str] = []
    if getattr(active.log_stream, "closed", False):
        return errors
    try:
        active.log_stream.flush()
        os.fsync(active.log_stream.fileno())
    except BaseException as error:
        errors.append(
            f"log flush failed for {active.log}: {type(error).__name__}: {error}"
        )
    try:
        active.log_stream.close()
    except BaseException as error:
        errors.append(
            f"log close failed for {active.log}: {type(error).__name__}: {error}"
        )
    return errors


def _safe_failed_outcome(
    context: RunnerContext, active: ActiveCapture, error: str
) -> dict[str, Any]:
    try:
        return _failed_outcome(context, active, error)
    except BaseException as evidence_error:
        return {
            "source_cell_id": active.item["source_cell_id"],
            "status": "failed",
            "output_path": (
                _relative(active.output, context.project_root)
                if active.output.exists()
                else None
            ),
            "capture_result": None,
            "supervisor_log": None,
            "error": (
                f"{error}; evidence indexing failed: "
                f"{type(evidence_error).__name__}: {evidence_error}"
            ),
        }


def _chunk_state(context: RunnerContext) -> str:
    status = work.chunk_status(context.ledger, context.chunk["chunk_id"])
    if status.get("schema_version") != "fidb-bsim-c10-work-ledger-chunk-status/v1":
        raise ValueError("unsupported C10 chunk-status schema during cleanup")
    chunk = _mapping(status.get("chunk"), "cleanup chunk status")
    if chunk.get("chunk_id") != context.chunk["chunk_id"]:
        raise ValueError("cleanup chunk status has a different identity")
    state = _string(chunk.get("state"), "cleanup chunk state")
    if state not in {"planned", "running", "complete", "failed"}:
        raise ValueError(f"unsupported cleanup chunk state: {state}")
    return state


def _abort_receipt_path(context: RunnerContext) -> Path:
    if not context.receipt_path.exists() and not context.receipt_path.is_symlink():
        return context.receipt_path
    return context.receipt_path.with_name(f"{context.receipt_path.stem}-abort.json")


def _capture_cleanup_succeeded(errors: list[str]) -> bool:
    unsafe_prefixes = (
        "capture termination failed",
        "log flush failed",
        "log close failed",
    )
    return not any(value.startswith(unsafe_prefixes) for value in errors)


def _cleanup_after_exception(
    context: RunnerContext,
    active: list[ActiveCapture],
    outcomes: list[dict[str, Any]],
    error: BaseException,
    terminate_many: Callable[[list[ActiveCapture]], None],
) -> tuple[bool, list[str]]:
    """Stop every child, close every log, and clear a possibly running chunk."""

    errors: list[str] = []
    reason = f"{type(error).__name__}: {error}"
    captures = list(active)
    try:
        terminate_many(captures)
    except BaseException as cleanup_error:
        errors.append(
            "capture termination failed: "
            f"{type(cleanup_error).__name__}: {cleanup_error}"
        )
    for running in captures:
        errors.extend(_close_capture_log(running))
    for running in captures:
        outcomes.append(
            _safe_failed_outcome(
                context,
                running,
                f"cancelled after runner exception: {reason}",
            )
        )
    active.clear()

    try:
        state: str | None = _chunk_state(context)
    except BaseException as status_error:
        state = None
        errors.append(
            "initial cleanup status failed: "
            f"{type(status_error).__name__}: {status_error}"
        )

    if state == "planned":
        try:
            context.chunk_output.rmdir()
        except OSError:
            pass
        return _capture_cleanup_succeeded(errors), errors
    if state in {"complete", "failed"}:
        return _capture_cleanup_succeeded(errors), errors

    termination_safe = _capture_cleanup_succeeded(errors)
    if state != "running":
        errors.append(
            "supported abort skipped: exact running ledger state was not proved"
        )
        return False, errors

    receipt = _chunk_receipt(context, outcomes, "failed")
    receipt["supervisor_error"] = reason
    if errors:
        receipt["cleanup_errors"] = list(errors)
    receipt_sha: str | None = None
    receipt_path = _abort_receipt_path(context)
    try:
        receipt_sha = write_json_exclusive_durable(receipt_path, receipt)
    except BaseException as receipt_error:
        errors.append(
            "abort receipt publication failed: "
            f"{type(receipt_error).__name__}: {receipt_error}"
        )

    abort_succeeded = False
    if not termination_safe:
        errors.append(
            "supported abort skipped: capture/log cleanup was not proved safe"
        )
    elif receipt_sha is None:
        errors.append(
            "supported abort skipped: durable abort receipt was not published"
        )
    else:
        try:
            result = work.abort_chunk(
                context.ledger,
                context.chunk["chunk_id"],
                reason,
                receipt_sha256=receipt_sha,
            )
            if not isinstance(result, Mapping) or result.get("state") != "failed":
                raise ValueError("supported abort did not report a failed chunk")
            if result.get("receipt_sha256") != receipt_sha:
                raise ValueError("supported abort stored a different receipt digest")
            abort_succeeded = True
        except BaseException as abort_error:
            errors.append(
                f"supported abort failed: {type(abort_error).__name__}: {abort_error}"
            )

    try:
        final_state = _chunk_state(context)
    except BaseException as status_error:
        errors.append(
            "final cleanup status failed: "
            f"{type(status_error).__name__}: {status_error}"
        )
        final_state = "failed" if abort_succeeded else None
    ledger_safe = final_state in {"planned", "complete", "failed"}
    termination_safe = _capture_cleanup_succeeded(errors)
    return ledger_safe and termination_safe, errors


def _execute_started_chunk(
    context: RunnerContext,
    *,
    active: list[ActiveCapture],
    outcomes: list[dict[str, Any]],
    process_factory: Callable[..., Any],
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    terminate_many: Callable[[list[ActiveCapture]], None],
    registry: ActiveCaptureRegistry | None,
) -> dict[str, Any]:
    """Run a chunk whose begin transition has already committed."""

    claims_exhausted = False
    stopped = False
    claim_ordinal = 0
    stop_reason: str | None = None
    while active or (not claims_exhausted and not stopped):
        while not stopped and not claims_exhausted and len(active) < context.workers:
            try:
                job = work.claim_next_job(context.ledger, context.chunk["chunk_id"])
            except Exception as error:
                raise RuntimeError(
                    f"job claim failed: {type(error).__name__}: {error}"
                ) from error
            if job is None:
                claims_exhausted = True
                break
            source_id = str(job.get("source_cell_id"))
            if source_id not in context.work_items:
                raise ValueError("ledger claimed a cell outside the manifest chunk")
            claim_ordinal += 1
            try:
                _spawn_capture(
                    context,
                    job,
                    claim_ordinal,
                    active=active,
                    registry=registry,
                    process_factory=process_factory,
                    monotonic=monotonic,
                )
            except Exception as error:
                outcome = {
                    "source_cell_id": source_id,
                    "status": "failed",
                    "output_path": None,
                    "capture_result": None,
                    "supervisor_log": None,
                    "error": f"capture spawn failed: {type(error).__name__}: {error}",
                }
                _finish_failed_job(context, outcome)
                outcomes.append(outcome)
                stopped = True
                stop_reason = outcome["error"]
                break

        observed_completion = False
        for running in list(active):
            timed_out = monotonic() - running.started >= context.outer_timeout_seconds
            returncode = running.process.poll()
            if not timed_out and returncode is None:
                continue
            observed_completion = True
            if timed_out and returncode is None:
                terminate_many([running])
                returncode = running.process.poll()
            group_survived_leader = False
            if registry is not None and returncode is not None:
                entry = next(
                    row
                    for row in registry.document["captures"]
                    if row["pid"] == running.process_group_id
                )
                if _capture_group_members(entry):
                    group_survived_leader = True
                    terminate_many([running])
                else:
                    registry.mark_stopped(running)
            close_errors = _close_capture_log(running)
            if close_errors:
                raise OSError("; ".join(close_errors))
            active.remove(running)
            try:
                if timed_out:
                    raise TimeoutError(
                        f"outer-cell timeout after {context.outer_timeout_seconds}s"
                    )
                if group_survived_leader:
                    raise RuntimeError(
                        "capture process group survived its leader and was terminated"
                    )
                if returncode != 0:
                    raise ValueError(f"capture process exited {returncode}")
                outcome = validate_capture_result(
                    context, running.item, running.output, running.log
                )
                vector = outcome["vector_index"]
                work.admit_vector_index(
                    context.ledger,
                    str(outcome["source_cell_id"]),
                    context.project_root / vector["path"],
                    expected_sha256=vector["sha256"],
                    expected_count=vector["record_count"],
                )
                work.finish_job(
                    context.ledger,
                    str(outcome["source_cell_id"]),
                    output_path=str(running.output),
                    result_sha256=outcome["capture_result"]["sha256"],
                    semantic_sha256=outcome["semantic_sha256"],
                    bundle_sha256=outcome["bundle_sha256"],
                    error=None,
                )
                outcomes.append(outcome)
            except Exception as error:
                outcome = _failed_outcome(
                    context,
                    running,
                    f"{type(error).__name__}: {error}",
                )
                _finish_failed_job(context, outcome)
                outcomes.append(outcome)
                stopped = True
                stop_reason = str(outcome["error"])
                break

        if stopped:
            cancelled = list(active)
            terminate_many(cancelled)
            close_errors: list[str] = []
            for running in cancelled:
                close_errors.extend(_close_capture_log(running))
            for running in cancelled:
                outcome = _failed_outcome(
                    context,
                    running,
                    f"cancelled after peer failure: {stop_reason}",
                )
                outcomes.append(outcome)
            if close_errors:
                raise OSError("; ".join(close_errors))
            active.clear()
            for outcome in outcomes[-len(cancelled) :] if cancelled else []:
                _finish_failed_job(context, outcome)
            break
        if active and not observed_completion:
            sleeper(0.05)

    if not stopped and len(outcomes) != int(context.chunk["cell_count"]):
        raise ValueError("passing supervisor did not complete every manifest cell")
    final_status = "failed" if stopped else "pass"
    receipt = _chunk_receipt(context, outcomes, final_status)
    receipt_sha = write_json_exclusive_durable(context.receipt_path, receipt)
    if not stopped and context.chunk["kind"] == "canary":
        if len(outcomes) != 1:
            raise ValueError("passing canary did not produce exactly one result")
        _, qualification_sha = _write_canary_qualification(
            context, outcomes[0], receipt_sha
        )
        ledger_state = work.finish_canary_and_record_qualification(
            context.ledger,
            context.chunk["chunk_id"],
            context.chunk["library_id"],
            context.chunk["workload_stratum_id"],
            receipt_sha,
            qualification_sha,
        )
    else:
        ledger_state = work.finish_chunk(
            context.ledger, context.chunk["chunk_id"], receipt_sha
        )
    if ledger_state != ("failed" if stopped else "complete"):
        raise ValueError("ledger chunk state differs from the durable receipt")
    return receipt


def execute_chunk(
    context: RunnerContext,
    *,
    active_capture_registry: Path | None = None,
    process_factory: Callable[..., Any] = subprocess.Popen,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    terminate_process: Callable[[Any], None] | None = None,
) -> dict[str, Any]:
    """Run one chunk with an all-path post-begin cleanup boundary."""

    active: list[ActiveCapture] = []
    outcomes: list[dict[str, Any]] = []
    begin_attempted = False
    registry = (
        ActiveCaptureRegistry.create(context, active_capture_registry)
        if active_capture_registry is not None
        else None
    )
    previous_handlers = _install_stop_signal_handlers()

    if terminate_process is None:

        def terminate_many(captures: list[ActiveCapture]) -> None:
            _terminate_processes(
                [capture.process for capture in captures],
                grace_seconds=context.termination_grace_seconds,
            )
            if registry is not None:
                for capture in captures:
                    registry.mark_stopped(capture)

    else:

        def terminate_many(captures: list[ActiveCapture]) -> None:
            errors: list[str] = []
            for capture in captures:
                try:
                    terminate_process(capture.process)
                except BaseException as error:
                    errors.append(f"{capture.process_group_id}: {error}")
            if errors:
                raise RuntimeError("; ".join(errors))
            if registry is not None:
                for capture in captures:
                    registry.mark_stopped(capture)

    try:
        context.chunk_output.mkdir(parents=True, exist_ok=False)
        begin_attempted = True
        if context.chunk["kind"] == "canary":
            work.begin_canary_chunk(context.ledger, context.chunk["chunk_id"])
        else:
            work.begin_production_chunk(context.ledger, context.chunk["chunk_id"])
        receipt = _execute_started_chunk(
            context,
            active=active,
            outcomes=outcomes,
            process_factory=process_factory,
            monotonic=monotonic,
            sleeper=sleeper,
            terminate_many=terminate_many,
            registry=registry,
        )
        if registry is not None:
            registry.close(
                closed_by="runner",
                reason=f"runner-finished-{receipt['status']}",
            )
        return receipt
    except BaseException as error:
        cleanup_errors: list[str] = []
        safe = True
        if begin_attempted:
            _ignore_stop_signals()
            safe, cleanup_errors = _cleanup_after_exception(
                context, active, outcomes, error, terminate_many
            )
        if registry is not None:
            try:
                if safe:
                    registry.close(
                        closed_by="runner",
                        reason=f"runner-exception-{type(error).__name__}",
                    )
                else:
                    registry.mark_uncertain(
                        f"runner cleanup failed after {type(error).__name__}: {error}"
                    )
            except BaseException as registry_error:
                safe = False
                cleanup_errors.append(
                    "active-capture registry close failed: "
                    f"{type(registry_error).__name__}: {registry_error}"
                )
        if hasattr(error, "add_note"):
            for cleanup_error in cleanup_errors:
                error.add_note(cleanup_error)
        if not safe:
            raise RuntimeError(
                "C10 runner cleanup could not prove every child stopped and "
                "the ledger non-running"
            ) from error
        raise
    finally:
        _restore_signal_handlers(previous_handlers)


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--capture-launcher-fd":
        return _capture_launcher_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--chunk-id", required=True)
    parser.add_argument("--worker-resolution", type=Path, required=True)
    parser.add_argument("--active-capture-registry", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    arguments = parser.parse_args()
    if not arguments.execute:
        raise SystemExit("refusing execution without explicit --execute")
    context = load_context(
        project_root=arguments.project_root,
        plan_path=arguments.plan,
        manifest_path=arguments.manifest,
        ledger=arguments.ledger,
        chunk_id=arguments.chunk_id,
        worker_resolution_path=arguments.worker_resolution,
    )
    registry_path = _inside(
        context.project_root,
        str(arguments.active_capture_registry),
        "active-capture registry",
    )
    try:
        receipt = execute_chunk(context, active_capture_registry=registry_path)
    except RunnerInterrupted as error:
        print(f"C10 runner interrupted by signal {error.signum}", file=sys.stderr)
        return 128 + error.signum
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
