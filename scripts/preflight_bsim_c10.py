#!/usr/bin/env python3
"""Run the create-only pre-arm C10 BSim safety preflight."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fidb_poc.bsim_c10_preflight import run_preflight


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--c10-ledger", type=Path, required=True)
    parser.add_argument("--c53-ledger", type=Path, required=True)
    parser.add_argument("--fid-ledger", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        receipt = run_preflight(
            project_root=arguments.project_root,
            plan_path=arguments.plan,
            manifest_path=arguments.manifest,
            c10_ledger=arguments.c10_ledger,
            c53_ledger=arguments.c53_ledger,
            fid_ledger=arguments.fid_ledger,
            output=arguments.output,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
