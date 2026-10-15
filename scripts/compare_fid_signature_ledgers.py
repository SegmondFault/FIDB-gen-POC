#!/usr/bin/env python3
"""Compare two or more current-schema FID signature JSONL ledgers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fidb_poc.fid_reproducibility import (
    compare_signature_ledgers,
    load_result_evidence,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Report tuple-set, tuple-multiset, full-row, count, and raw-container "
            "repeatability without treating any one layer as a semantic proxy."
        )
    )
    parser.add_argument("ledgers", nargs="+", type=Path)
    parser.add_argument(
        "--label",
        action="append",
        dest="labels",
        help="run label; repeat once per ledger",
    )
    parser.add_argument(
        "--result",
        action="append",
        type=Path,
        dest="results",
        help=(
            "optional result JSON or directory containing result.json; repeat "
            "once per ledger to compare counts and .fidb/.fidbf digests"
        ),
    )
    parser.add_argument("--sample-limit", type=int, default=20)
    arguments = parser.parse_args()
    if len(arguments.ledgers) < 2:
        parser.error("at least two ledgers are required")
    if arguments.labels is not None and len(arguments.labels) != len(arguments.ledgers):
        parser.error("--label must be repeated once per ledger")
    if arguments.results is not None and len(arguments.results) != len(
        arguments.ledgers
    ):
        parser.error("--result must be repeated once per ledger")
    try:
        evidence = (
            [load_result_evidence(path) for path in arguments.results]
            if arguments.results is not None
            else None
        )
        report = compare_signature_ledgers(
            arguments.ledgers,
            labels=arguments.labels,
            result_evidence=evidence,
            sample_limit=arguments.sample_limit,
        )
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
