#!/usr/bin/env python3
"""Pause one exact BSim admission for a separately sealed successor campaign."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

IMPLEMENTATION_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMPLEMENTATION_ROOT / "src"))

from fidb_poc.bsim_admission import write_json_exclusive  # noqa: E402
from fidb_poc.coordinator import Coordinator  # noqa: E402

SCHEMA = "fidb-bsim-successor-cutover/v1"
ACTION = "pause-new-claims-for-successor"
AUTHORITY_KEYS = {
    "schema_version",
    "action",
    "implementation_commit",
    "state",
    "batch_id",
    "successor_campaign",
    "reason",
    "expected_sync_generation",
    "expected_config_sha256",
    "expected_arm_authority_id",
    "expected_admission_id",
    "expected_plan_digest",
    "expected_batch_jobs",
    "minimum_complete",
    "expected_active_quarantines",
}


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


def _load_authority(path: Path) -> tuple[dict[str, object], str]:
    raw = path.read_bytes()
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("cutover authority must be UTF-8 JSON") from error
    if not isinstance(document, dict) or set(document) != AUTHORITY_KEYS:
        raise ValueError("cutover authority keys differ from the reviewed schema")
    canonical = (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if raw != canonical:
        raise ValueError("cutover authority must use canonical formatted JSON")
    if document["schema_version"] != SCHEMA or document["action"] != ACTION:
        raise ValueError("unsupported cutover authority")
    return document, hashlib.sha256(raw).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    project_root = args.project_root.resolve()
    authority_path = _inside(project_root, args.authority, "cutover authority")
    output_path = _inside(project_root, args.output, "cutover receipt")
    authority, authority_sha256 = _load_authority(authority_path)

    implementation_commit = _git("rev-parse", "HEAD")
    if _git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("cutover implementation worktree has tracked modifications")
    if authority["implementation_commit"] != implementation_commit:
        raise SystemExit("cutover implementation commit differs from authority")

    state_value = authority["state"]
    if not isinstance(state_value, str):
        raise SystemExit("cutover state must be a project-relative path")
    state_path = _inside(project_root, project_root / state_value, "coordinator state")
    if not state_path.is_file():
        raise SystemExit(f"coordinator state does not exist: {state_path}")

    with Coordinator(
        state_path,
        project_root=project_root,
        initialize_schema=False,
        expected_workload="bsim",
        require_durable_workload_identity=True,
    ) as coordinator:
        before = coordinator.status()
        result = coordinator.pause_armed_successor_cutover(
            str(authority["batch_id"]),
            str(authority["successor_campaign"]),
            str(authority["reason"]),
            expected_sync_generation=authority["expected_sync_generation"],
            expected_config_sha256=str(authority["expected_config_sha256"]),
            expected_arm_authority_id=str(authority["expected_arm_authority_id"]),
            expected_admission_id=str(authority["expected_admission_id"]),
            expected_plan_digest=str(authority["expected_plan_digest"]),
            expected_batch_jobs=authority["expected_batch_jobs"],
            minimum_complete=authority["minimum_complete"],
            expected_active_quarantines=authority[
                "expected_active_quarantines"
            ],
            recovery_authority_sha256=authority_sha256,
        )
        after = coordinator.status()

    receipt = {
        "schema_version": "fidb-bsim-successor-cutover-receipt/v1",
        "status": "pass",
        "implementation_commit": implementation_commit,
        "authority": str(authority_path.relative_to(project_root)),
        "authority_sha256": authority_sha256,
        "state": str(state_path.relative_to(project_root)),
        "before": {
            "paused": before["paused"],
            "armed": before["armed"],
            "counts": before["execution_block"]["counts"],
            "active_workers": before["active_workers"],
            "pathological_quarantines": before["pathological_quarantines"],
            "last_event_id": before["last_event_id"],
        },
        "result": result,
        "after": {
            "paused": after["paused"],
            "armed": after["armed"],
            "counts": after["execution_block"]["counts"],
            "active_workers": after["active_workers"],
            "pathological_quarantines": after["pathological_quarantines"],
            "last_event_id": after["last_event_id"],
        },
    }
    write_json_exclusive(output_path, receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
