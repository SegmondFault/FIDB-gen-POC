#!/usr/bin/env python3
"""Seal the unfinished population of a cleanly paused BSim predecessor."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_admission import write_json_exclusive  # noqa: E402
from fidb_poc.coordinator import Coordinator  # noqa: E402

SCHEMA = "fidb-bsim-successor-population/v1"
DOMAIN = b"fidb-bsim-successor-population\x00v1\x00"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _inside(root: Path, path: Path, context: str) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(f"{context} must remain under the project root") from error
    return resolved


def _git(*arguments: str) -> str:
    result = subprocess.run(
        ("git", "-C", str(PROJECT_ROOT), *arguments),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return result.stdout.strip()


def _load_json(path: Path, context: str) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{context} is not readable JSON") from error
    if not isinstance(value, dict):
        raise ValueError(f"{context} must be a JSON object")
    return value


def _canonical_sha256(value: object) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(DOMAIN + payload).hexdigest()


def build_successor_population(
    *,
    project_root: Path,
    state: Path,
    cutover_path: Path,
    cutover: dict[str, object],
    snapshot: dict[str, object],
    batch: str,
    expected_jobs: int,
    implementation_commit: str,
) -> dict[str, object]:
    """Build the exact successor population from one read-only snapshot."""

    block = snapshot.get("execution_block")
    if (
        snapshot.get("armed") is not True
        or snapshot.get("paused") is not True
        or snapshot.get("active_workers") != 0
        or not isinstance(block, dict)
        or block.get("batch_id") != batch
    ):
        raise ValueError("predecessor is not paused and lease-free at the cutover")
    jobs = [
        row
        for row in snapshot.get("jobs", [])
        if isinstance(row, dict)
        and row.get("active") is True
        and row.get("batch_id") == batch
    ]
    jobs.sort(key=lambda row: (int(row["position"]), str(row["job_id"])))
    if len(jobs) != expected_jobs:
        raise ValueError("predecessor batch population differs from the authority")

    state_names = {
        "complete": "complete",
        "failed": "quarantined",
        "queued": "unfinished",
    }
    if any(row.get("state") not in state_names for row in jobs):
        raise ValueError("predecessor still contains a non-terminal live state")
    counts = {"complete": 0, "quarantined": 0, "unfinished": 0}
    cells: list[dict[str, object]] = []
    for row in jobs:
        classification = state_names[str(row["state"])]
        counts[classification] += 1
        cells.append(
            {
                "position": int(row["position"]),
                "job_id": str(row["job_id"]),
                "source_cell_id": str(row["base_cell"]),
                "plan_digest": str(row["plan_digest"]),
                "predecessor_state": classification,
                "attempt_count": int(row["attempt_count"]),
                "failure_class": row.get("failure_class"),
            }
        )
    if counts["quarantined"] != snapshot.get("pathological_quarantines"):
        raise ValueError("predecessor has a failed cell outside its quarantine set")
    if counts["unfinished"] < 1:
        raise ValueError("successor population is empty")

    pause_events = [
        event
        for event in snapshot.get("events", [])
        if isinstance(event, dict) and event.get("event_type") == "queue.paused"
    ]
    if not pause_events:
        raise ValueError("predecessor cutover event is missing")
    payload = pause_events[-1].get("payload")
    authority_sha256 = cutover.get("authority_sha256")
    if (
        not isinstance(payload, dict)
        or payload.get("successor_cutover") is not True
        or payload.get("recovery_authority_sha256") != authority_sha256
    ):
        raise ValueError("latest predecessor pause is not the reviewed cutover")

    core = {
        "schema_version": SCHEMA,
        "predecessor": {
            "campaign_id": snapshot["config_name"],
            "state": state.relative_to(project_root).as_posix(),
            "config_sha256": snapshot["config_sha256"],
            "arm_authority_id": snapshot["arm_authority_id"],
            "admission_id": block["admission_id"],
            "batch_id": batch,
            "cutover_receipt": cutover_path.relative_to(project_root).as_posix(),
            "cutover_receipt_sha256": _sha256_file(cutover_path),
            "cutover_authority_sha256": authority_sha256,
            "final_event_id": snapshot["last_event_id"],
        },
        "implementation_commit": implementation_commit,
        "counts": counts,
        "cells": cells,
    }
    return {**core, "population_sha256": _canonical_sha256(core)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--cutover-receipt", type=Path, required=True)
    parser.add_argument("--batch", required=True)
    parser.add_argument("--expected-jobs", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    project_root = args.project_root.resolve()
    if args.expected_jobs < 1:
        raise SystemExit("expected jobs must be positive")
    state = _inside(project_root, args.state, "coordinator state")
    cutover_path = _inside(project_root, args.cutover_receipt, "cutover receipt")
    output = _inside(project_root, args.output, "successor population output")
    cutover = _load_json(cutover_path, "cutover receipt")
    if (
        cutover.get("schema_version") != "fidb-bsim-successor-cutover-receipt/v1"
        or cutover.get("status") != "pass"
        or cutover.get("state") != state.relative_to(project_root).as_posix()
    ):
        raise SystemExit("cutover receipt does not bind the selected predecessor")

    implementation_commit = _git("rev-parse", "HEAD")
    if _git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("successor snapshot implementation has tracked modifications")

    with Coordinator(
        state,
        project_root=project_root,
        initialize_schema=False,
        expected_workload="bsim",
        require_durable_workload_identity=True,
    ) as coordinator:
        snapshot = coordinator.snapshot()

    try:
        document = build_successor_population(
            project_root=project_root,
            state=state,
            cutover_path=cutover_path,
            cutover=cutover,
            snapshot=snapshot,
            batch=args.batch,
            expected_jobs=args.expected_jobs,
            implementation_commit=implementation_commit,
        )
    except ValueError as error:
        raise SystemExit(str(error)) from error
    write_json_exclusive(output, document)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
