#!/usr/bin/env python3
"""Initialize, inspect, and execute explicit bounded BSim work chunks."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_work import (  # noqa: E402
    abort_chunk,
    begin_chunk,
    finish_chunk,
    finish_job,
    initialize_ledger,
    ledger_status,
    sha256_file,
    verify_execution_authority,
)


def _write_json(path: Path, document: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"
    path.write_text(rendered, encoding="utf-8")
    return hashlib.sha256(rendered.encode()).hexdigest()


def _run_job(
    item: dict[str, Any],
    output: Path,
    timeout_seconds: int,
    h2_round_trip: bool,
) -> dict[str, Any]:
    command = [
        str(PROJECT_ROOT / ".venv/bin/python"),
        str(PROJECT_ROOT / "scripts/capture_bsim_project.py"),
        str(PROJECT_ROOT / item["source_project_parent"]),
        item["project_name"],
        str(PROJECT_ROOT / item["input_root"]),
        str(output),
        "--cell-seal",
        str(PROJECT_ROOT / item["cell_seal"]),
        "--timeout-seconds",
        str(timeout_seconds),
        "--prune-work-after-pass",
    ]
    if h2_round_trip:
        command.append("--h2-round-trip")
    log = output.parent / "logs" / f"{output.name}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as stream:
        completed = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            stdout=stream,
            stderr=subprocess.STDOUT,
            check=False,
        )
    result_path = output / "capture-result.json"
    result = (
        json.loads(result_path.read_text(encoding="utf-8"))
        if result_path.is_file()
        else None
    )
    error = None
    if completed.returncode != 0 or result is None or result.get("status") != "pass":
        error = json.dumps(
            (
                result.get("error")
                if result is not None
                else {"returncode": completed.returncode}
            ),
            sort_keys=True,
        )
    return {
        "source_cell_id": item["source_cell_id"],
        "output_path": str(output.relative_to(PROJECT_ROOT)),
        "result_sha256": sha256_file(result_path) if result is not None else None,
        "semantic_sha256": (
            result.get("normalized", {}).get("semantic_sha256")
            if result is not None
            else None
        ),
        "bundle_sha256": (
            result.get("bundle", {}).get("bundle", {}).get("sha256")
            if result is not None
            else None
        ),
        "error": error,
        "log_sha256": sha256_file(log),
    }


def _run_chunk(args: argparse.Namespace) -> int:
    if not args.execute:
        raise ValueError("run requires the explicit --execute switch")
    authority = verify_execution_authority(args.manifest)
    manifest = authority["manifest"]
    plan = authority["plan"]
    status = ledger_status(args.ledger)
    if status["campaign"]["manifest_sha256"] != sha256_file(args.manifest):
        raise ValueError("work ledger and manifest digests differ")
    chunk_rows = {
        row["chunk_id"]: {**row, "kind": key.removesuffix("_chunks")}
        for key in ("canary_chunks", "production_chunks")
        for row in manifest["chunks"][key]
    }
    if args.chunk_id not in chunk_rows:
        raise ValueError(f"chunk is not in the manifest: {args.chunk_id}")
    if chunk_rows[args.chunk_id]["kind"] == "canary" and not args.h2_round_trip:
        raise ValueError("canary chunks require --h2-round-trip")
    resolution = None
    if args.worker_resolution is not None:
        resolution = json.loads(args.worker_resolution.read_text(encoding="utf-8"))
        if (
            resolution.get("schema_version")
            != "fidb-bsim-hardware-worker-resolution/v1"
            or resolution.get("status") != "pass"
        ):
            raise ValueError("worker-resolution receipt did not pass")
        if (
            resolution.get("limits", {}).get("chunk_cells")
            != chunk_rows[args.chunk_id]["cell_count"]
        ):
            raise ValueError("worker-resolution receipt has the wrong chunk size")
        if (
            resolution.get("policy", {}).get("sha256")
            != plan["execution"]["hardware_worker_policy_sha256"]
        ):
            raise ValueError("worker-resolution policy is not the planned authority")
        if args.workers is not None and args.workers != resolution["resolved_workers"]:
            raise ValueError("requested workers differ from hardware resolution")
        requested_workers = int(resolution["resolved_workers"])
    else:
        requested_workers = args.workers
    if chunk_rows[args.chunk_id]["kind"] == "production" and resolution is None:
        raise ValueError("production chunks require --worker-resolution")
    if requested_workers is None or requested_workers <= 0:
        raise ValueError("a positive worker count is required")
    work_items = {item["source_cell_id"]: item for item in manifest["work_items"]}
    chunk_output = (args.output_root / args.chunk_id).resolve()
    try:
        chunk_output.relative_to(PROJECT_ROOT)
    except ValueError as error:
        raise ValueError("chunk output must be inside the project") from error
    if chunk_output.exists():
        raise ValueError(f"chunk output already exists: {chunk_output}")
    chunk_output.mkdir(parents=True)
    try:
        source_ids = begin_chunk(
            args.ledger,
            args.chunk_id,
            allow_disarmed_canary=args.allow_disarmed_canary,
        )
    except BaseException:
        chunk_output.rmdir()
        raise
    workers = min(requested_workers, len(source_ids))
    rows: list[dict[str, Any]] = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(
                    _run_job,
                    work_items[source_id],
                    chunk_output / f"cell-{ordinal:03d}",
                    args.timeout_seconds,
                    args.h2_round_trip,
                ): source_id
                for ordinal, source_id in enumerate(source_ids, start=1)
            }
            for future in concurrent.futures.as_completed(futures):
                source_id = futures[future]
                try:
                    row = future.result()
                except Exception as error:
                    row = {
                        "source_cell_id": source_id,
                        "output_path": "",
                        "result_sha256": None,
                        "semantic_sha256": None,
                        "bundle_sha256": None,
                        "error": f"{type(error).__name__}: {error}",
                        "log_sha256": None,
                    }
                finish_job(
                    args.ledger,
                    **{
                        key: row[key]
                        for key in (
                            "source_cell_id",
                            "output_path",
                            "result_sha256",
                            "semantic_sha256",
                            "bundle_sha256",
                            "error",
                        )
                    },
                )
                rows.append(row)
        receipt = {
            "schema_version": "fidb-bsim-chunk-receipt/v1",
            "chunk_id": args.chunk_id,
            "workers": workers,
            "timeout_seconds": args.timeout_seconds,
            "h2_round_trip": args.h2_round_trip,
            "worker_resolution_sha256": (
                sha256_file(args.worker_resolution)
                if args.worker_resolution is not None
                else None
            ),
            "auto_advance": False,
            "jobs": sorted(rows, key=lambda row: row["source_cell_id"]),
        }
        receipt_path = chunk_output / "chunk-receipt.json"
        receipt_sha256 = _write_json(receipt_path, receipt)
        state = finish_chunk(args.ledger, args.chunk_id, receipt_sha256)
    except BaseException as error:
        abort_chunk(
            args.ledger,
            args.chunk_id,
            f"{type(error).__name__}: {error}",
        )
        raise
    print(
        json.dumps(
            {
                "chunk_id": args.chunk_id,
                "state": state,
                "workers": workers,
                "jobs": len(rows),
                "receipt": str(receipt_path),
                "receipt_sha256": receipt_sha256,
                "next_chunk_started": False,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if state == "complete" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init")
    init.add_argument("ledger", type=Path)
    init.add_argument("manifest", type=Path)
    init.add_argument("--campaign-id", default="c53-bsim-backfill-v1")
    init.add_argument("--schema", type=Path, default=Path("bsim/work-ledger-v1.sql"))

    status = subparsers.add_parser("status")
    status.add_argument("ledger", type=Path)

    run = subparsers.add_parser("run")
    run.add_argument("ledger", type=Path)
    run.add_argument("manifest", type=Path)
    run.add_argument("chunk_id")
    run.add_argument("output_root", type=Path)
    run.add_argument("--workers", type=int)
    run.add_argument("--worker-resolution", type=Path)
    run.add_argument("--timeout-seconds", type=int, required=True)
    run.add_argument("--h2-round-trip", action="store_true")
    run.add_argument("--allow-disarmed-canary", action="store_true")
    run.add_argument("--execute", action="store_true")

    args = parser.parse_args()
    try:
        if args.command == "init":
            result = initialize_ledger(
                args.ledger, args.schema, args.manifest, args.campaign_id
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.command == "status":
            print(json.dumps(ledger_status(args.ledger), indent=2, sort_keys=True))
            return 0
        if args.workers is not None and args.workers <= 0:
            parser.error("workers must be positive")
        if args.timeout_seconds <= 0:
            parser.error("timeout must be positive")
        return _run_chunk(args)
    except ValueError as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
