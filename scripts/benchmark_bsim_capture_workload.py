#!/usr/bin/env python3
"""Benchmark a bounded explicit BSim workload class with existing capture machinery."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from benchmark_bsim_capture_concurrency import _run_cohort, _sha256


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--library", required=True)
    parser.add_argument("--workers", type=int, nargs="+", required=True)
    parser.add_argument("--cells", type=int, default=32)
    parser.add_argument("--minimum-programs", type=int, default=1)
    parser.add_argument("--maximum-programs", type=int)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    candidates = [
        item
        for item in manifest["work_items"]
        if item["library_id"] == args.library
        and item["input_files"] >= args.minimum_programs
        and (
            args.maximum_programs is None
            or item["input_files"] <= args.maximum_programs
        )
    ]
    candidates.sort(
        key=lambda item: (
            item["project_apparent_bytes"],
            item["exact_identity"],
            item["source_cell_id"],
        )
    )
    if len(candidates) < args.cells:
        parser.error("not enough matching cells")
    selected = candidates[: args.cells]
    args.output.mkdir(parents=True)
    selection = {
        "schema_version": "fidb-bsim-capture-workload-selection/v1",
        "manifest": str(args.manifest),
        "manifest_sha256": _sha256(args.manifest),
        "library": args.library,
        "minimum_programs": args.minimum_programs,
        "maximum_programs": args.maximum_programs,
        "selection_rule": "smallest-project-apparent-bytes-then-exact-identity",
        "cells": selected,
    }
    selection_path = args.output / "selection.json"
    selection_path.write_text(
        json.dumps(selection, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    cohorts = [
        _run_cohort(selected, workers, args.output, args.timeout_seconds)
        for workers in args.workers
    ]
    semantics_equal = all(
        cohort["semantic_by_source_cell"] == cohorts[0]["semantic_by_source_cell"]
        for cohort in cohorts
    )
    result = {
        "schema_version": "fidb-bsim-capture-workload-benchmark/v1",
        "state": "diagnostic-not-production-authority",
        "manifest_sha256": _sha256(args.manifest),
        "selection_sha256": _sha256(selection_path),
        "library": args.library,
        "workers": args.workers,
        "cells": len(selected),
        "programs": sum(item["input_files"] for item in selected),
        "fid_attempted_functions": sum(
            item["fid_attempted_functions"] for item in selected
        ),
        "project_apparent_bytes": sum(
            item["project_apparent_bytes"] for item in selected
        ),
        "semantics_equal_across_cohorts": semantics_equal,
        "cohorts": cohorts,
    }
    result_path = args.output / "benchmark-result.json"
    result_path.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if all(cohort["failed"] == 0 for cohort in cohorts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
