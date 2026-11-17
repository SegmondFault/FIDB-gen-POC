#!/usr/bin/env python3
"""Fence exact stopped BSim workers and seal an already-paused cutover."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Sequence

IMPLEMENTATION_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMPLEMENTATION_ROOT / "src"))

from fidb_poc.bsim_admission import write_json_exclusive  # noqa: E402
from fidb_poc.coordinator import Coordinator  # noqa: E402

SCHEMA = "fidb-bsim-paused-successor-cutover/v1"
ACTION = "fence-stopped-workers-and-seal-successor-cutover"
RECEIPT_SCHEMA = "fidb-bsim-paused-successor-cutover-receipt/v1"
IMPLEMENTATION_PATHS = (
    "scripts/finalize_paused_bsim_successor_cutover.py",
    "scripts/snapshot_bsim_successor_population.py",
    "src/fidb_poc/coordinator.py",
)
AUTHORITY_KEYS = {
    "schema_version",
    "action",
    "implementation_commit",
    "state",
    "batch_id",
    "successor_campaign",
    "reason",
    "expected_source_pause_event_id",
    "expected_source_pause_actor",
    "expected_source_pause_reason",
    "expected_sync_generation",
    "expected_config_sha256",
    "expected_arm_authority_id",
    "expected_admission_id",
    "expected_plan_digest",
    "expected_counts",
    "expected_active_quarantines",
    "interrupted_jobs",
    "expected_inactive_services",
}
SERVICE_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "Result")
SERVICE_NAME = re.compile(r"[A-Za-z0-9_.@:-]+\.service\Z")


def _inside(root: Path, path: Path, context: str) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(f"{context} must remain under the project root") from error
    return resolved


def _git(*arguments: str) -> str:
    result = subprocess.run(
        ("git", "-C", str(IMPLEMENTATION_ROOT), *arguments),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return result.stdout.strip()


def _require_committed_implementation() -> str:
    dirty = _git(
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        *IMPLEMENTATION_PATHS,
    )
    if dirty:
        raise ValueError("paused cutover implementation has source modifications")
    return _git("rev-parse", "HEAD")


def _canonical_bytes(document: object) -> bytes:
    return (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")


def _load_authority(path: Path) -> tuple[dict[str, object], str]:
    raw = path.read_bytes()
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("paused cutover authority must be UTF-8 JSON") from error
    if not isinstance(document, dict) or set(document) != AUTHORITY_KEYS:
        raise ValueError("paused cutover authority keys differ from the schema")
    if raw != _canonical_bytes(document):
        raise ValueError("paused cutover authority must use canonical formatted JSON")
    if document["schema_version"] != SCHEMA or document["action"] != ACTION:
        raise ValueError("unsupported paused cutover authority")
    return document, hashlib.sha256(raw).hexdigest()


def _service_state(unit: str) -> dict[str, str]:
    if SERVICE_NAME.fullmatch(unit) is None:
        raise ValueError(f"invalid systemd service unit: {unit}")
    command = ["/usr/bin/systemctl", "--user", "show", "--no-pager"]
    command.extend(f"--property={name}" for name in SERVICE_PROPERTIES)
    command.append(unit)
    result = subprocess.run(
        command,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    observed: dict[str, str] = {}
    for line in result.stdout.splitlines():
        name, separator, value = line.partition("=")
        if separator and name in SERVICE_PROPERTIES:
            observed[name] = value
    if set(observed) != set(SERVICE_PROPERTIES) or observed["Id"] != unit:
        raise ValueError(f"systemd state is incomplete for {unit}")
    return observed


def _inactive_service_states(units: Sequence[str]) -> list[dict[str, str]]:
    if not units or len(set(units)) != len(units):
        raise ValueError("inactive services must be non-empty and unique")
    states = [_service_state(unit) for unit in sorted(units)]
    for state in states:
        if state["LoadState"] != "loaded":
            raise ValueError(f"worker service is not loaded: {state['Id']}")
        if state["ActiveState"] != "inactive" or state["SubState"] != "dead":
            raise ValueError(f"worker service is still active: {state['Id']}")
    return states


def _prepare(args: argparse.Namespace) -> dict[str, object]:
    project_root = args.project_root.resolve()
    state_path = _inside(project_root, args.state, "coordinator state")
    output_path = _inside(project_root, args.output, "paused cutover authority")
    implementation_commit = _require_committed_implementation()
    service_states = _inactive_service_states(args.inactive_service)

    with Coordinator(
        state_path,
        project_root=project_root,
        initialize_schema=False,
        expected_workload="bsim",
        require_durable_workload_identity=True,
    ) as coordinator:
        snapshot = coordinator.snapshot()

    block = snapshot.get("execution_block")
    if (
        snapshot.get("armed") is not True
        or snapshot.get("paused") is not True
        or not isinstance(block, dict)
        or block.get("active") is not True
        or block.get("batch_id") != args.batch
    ):
        raise ValueError("source admission is not the exact armed, paused batch")
    transitions = [
        event
        for event in snapshot.get("events", [])
        if isinstance(event, dict)
        and event.get("event_type") in {"queue.paused", "queue.resumed"}
    ]
    if not transitions or transitions[-1].get("event_type") != "queue.paused":
        raise ValueError("source pause transition is missing")
    source_pause = transitions[-1]
    source_payload = source_pause.get("payload")
    if (
        source_pause.get("batch_id") is not None
        or source_pause.get("job_id") is not None
        or not isinstance(source_payload, dict)
        or not isinstance(source_payload.get("reason"), str)
    ):
        raise ValueError("source pause is not a generic operator pause")

    batch_jobs = [
        row
        for row in snapshot.get("jobs", [])
        if isinstance(row, dict)
        and row.get("active") is True
        and row.get("batch_id") == args.batch
    ]
    plan_digests = {str(row.get("plan_digest")) for row in batch_jobs}
    if len(batch_jobs) != args.expected_batch_jobs or len(plan_digests) != 1:
        raise ValueError("paused cutover batch population or plan identity drifted")
    live_jobs = [
        row
        for row in snapshot.get("jobs", [])
        if isinstance(row, dict) and row.get("state") in {"leased", "running"}
    ]
    live_jobs.sort(key=lambda row: (int(row["position"]), str(row["job_id"])))
    if not live_jobs or any(row.get("batch_id") != args.batch for row in live_jobs):
        raise ValueError("live jobs are empty or cross the selected batch")
    interrupted_jobs = [
        {
            "job_id": str(row["job_id"]),
            "position": int(row["position"]),
            "attempt_count": int(row["attempt_count"]),
            "lease_generation": int(row["lease_generation"]),
            "leased_by": str(row["leased_by"]),
        }
        for row in live_jobs
    ]

    authority = {
        "schema_version": SCHEMA,
        "action": ACTION,
        "implementation_commit": implementation_commit,
        "state": state_path.relative_to(project_root).as_posix(),
        "batch_id": args.batch,
        "successor_campaign": args.successor_campaign,
        "reason": args.reason,
        "expected_source_pause_event_id": int(source_pause["event_id"]),
        "expected_source_pause_actor": str(source_pause["actor"]),
        "expected_source_pause_reason": str(source_payload["reason"]),
        "expected_sync_generation": int(snapshot["sync_generation"]),
        "expected_config_sha256": str(snapshot["config_sha256"]),
        "expected_arm_authority_id": str(snapshot["arm_authority_id"]),
        "expected_admission_id": str(block["admission_id"]),
        "expected_plan_digest": next(iter(plan_digests)),
        "expected_counts": dict(block["counts"]),
        "expected_active_quarantines": int(snapshot["pathological_quarantines"]),
        "interrupted_jobs": interrupted_jobs,
        "expected_inactive_services": service_states,
    }
    write_json_exclusive(output_path, authority)
    return authority


def _execute(args: argparse.Namespace) -> dict[str, object]:
    project_root = args.project_root.resolve()
    authority_path = _inside(project_root, args.authority, "paused cutover authority")
    output_path = _inside(project_root, args.output, "paused cutover receipt")
    authority, authority_sha256 = _load_authority(authority_path)
    implementation_commit = _require_committed_implementation()
    if authority["implementation_commit"] != implementation_commit:
        raise ValueError("paused cutover implementation commit differs from authority")
    state_value = authority["state"]
    if not isinstance(state_value, str):
        raise ValueError("paused cutover state must be a project-relative path")
    state_path = _inside(project_root, project_root / state_value, "coordinator state")

    expected_services = authority["expected_inactive_services"]
    if not isinstance(expected_services, list) or not expected_services:
        raise ValueError("paused cutover authority lacks inactive services")
    units = []
    for expected in expected_services:
        if not isinstance(expected, dict) or set(expected) != set(SERVICE_PROPERTIES):
            raise ValueError("inactive service authority differs from the schema")
        units.append(str(expected["Id"]))
    if _inactive_service_states(units) != expected_services:
        raise ValueError("inactive worker service state drifted")

    with Coordinator(
        state_path,
        project_root=project_root,
        initialize_schema=False,
        expected_workload="bsim",
        require_durable_workload_identity=True,
    ) as coordinator:
        before = coordinator.status()
        result = coordinator.finalize_paused_successor_cutover(
            str(authority["batch_id"]),
            str(authority["successor_campaign"]),
            str(authority["reason"]),
            authority["interrupted_jobs"],
            expected_source_pause_event_id=authority[
                "expected_source_pause_event_id"
            ],
            expected_source_pause_actor=str(
                authority["expected_source_pause_actor"]
            ),
            expected_source_pause_reason=str(
                authority["expected_source_pause_reason"]
            ),
            expected_sync_generation=authority["expected_sync_generation"],
            expected_config_sha256=str(authority["expected_config_sha256"]),
            expected_arm_authority_id=str(authority["expected_arm_authority_id"]),
            expected_admission_id=str(authority["expected_admission_id"]),
            expected_plan_digest=str(authority["expected_plan_digest"]),
            expected_counts=authority["expected_counts"],
            expected_active_quarantines=authority[
                "expected_active_quarantines"
            ],
            recovery_authority_sha256=authority_sha256,
        )
        after = coordinator.status()

    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "status": "pass",
        "implementation_commit": implementation_commit,
        "authority": authority_path.relative_to(project_root).as_posix(),
        "authority_sha256": authority_sha256,
        "state": state_path.relative_to(project_root).as_posix(),
        "before": {
            "paused": before["paused"],
            "armed": before["armed"],
            "counts": before["execution_block"]["counts"],
            "active_workers": before["active_workers"],
            "last_event_id": before["last_event_id"],
        },
        "result": result,
        "after": {
            "paused": after["paused"],
            "armed": after["armed"],
            "counts": after["execution_block"]["counts"],
            "active_workers": after["active_workers"],
            "last_event_id": after["last_event_id"],
        },
    }
    write_json_exclusive(output_path, receipt)
    return receipt


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--project-root", type=Path, required=True)
    prepare.add_argument("--state", type=Path, required=True)
    prepare.add_argument("--batch", required=True)
    prepare.add_argument("--expected-batch-jobs", type=int, required=True)
    prepare.add_argument("--successor-campaign", required=True)
    prepare.add_argument("--reason", required=True)
    prepare.add_argument(
        "--inactive-service", action="append", required=True, dest="inactive_service"
    )
    prepare.add_argument("--output", type=Path, required=True)

    execute = commands.add_parser("execute")
    execute.add_argument("--project-root", type=Path, required=True)
    execute.add_argument("--authority", type=Path, required=True)
    execute.add_argument("--output", type=Path, required=True)
    return root


def main() -> int:
    args = parser().parse_args()
    try:
        document = _prepare(args) if args.command == "prepare" else _execute(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
