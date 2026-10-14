#!/usr/bin/env python3
"""Issue one short-lived, digest-bound worker receipt for a C10 production chunk."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_c10_resources import (  # noqa: E402
    resolve_from_files,
    write_receipt_exclusive,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--chunk-id", required=True)
    parser.add_argument(
        "--qualification",
        type=Path,
        help="Required for production chunks and forbidden for canary chunks",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    root = args.project_root.resolve()
    receipt = resolve_from_files(
        project_root=root,
        plan_path=args.plan,
        manifest_path=args.manifest,
        chunk_id=args.chunk_id,
        qualification_path=args.qualification,
    )
    output = args.output if args.output.is_absolute() else root / args.output
    try:
        output.resolve().relative_to(root)
    except ValueError as error:
        raise SystemExit(
            "worker-resolution output must remain under the project root"
        ) from error
    write_receipt_exclusive(output, receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
