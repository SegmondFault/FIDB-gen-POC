#!/usr/bin/env python3
"""Materialize an explicit analysis-policy bridge for legacy sealed C53 cells."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "fidb-bsim-analysis-policy-bridge/v1"
INFERRED_SOURCE = "sealed-profile-plus-current-default-policy-authority"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_atomic(path: Path, document: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work_plan", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--policy-authority",
        type=Path,
        default=Path("performance/fid-build-analysis.toml"),
    )
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    work_plan = json.loads(args.work_plan.read_text(encoding="utf-8"))
    policy = tomllib.loads(args.policy_authority.read_text(encoding="utf-8"))
    policy_id = (
        policy["defaults"]["default_analysis_policy"]
        if "defaults" in policy
        else policy["default_analysis_policy"]
    )
    entries: list[dict[str, object]] = []
    for item in work_plan["work_items"]:
        if item["analysis_policy_source"] != INFERRED_SOURCE:
            continue
        seal_path = PROJECT_ROOT / item["cell_seal"]
        if _sha256(seal_path) != item["cell_seal_sha256"]:
            raise RuntimeError(f"cell-seal digest mismatch: {item['source_cell_id']}")
        seal = json.loads(seal_path.read_text(encoding="utf-8"))
        analysis = seal["pins"]["analysis"]
        if analysis.get("analysis_profile") != "fid-safe-default":
            raise RuntimeError(
                f"unsupported inferred analysis profile: {item['source_cell_id']}"
            )
        if (
            analysis.get("ghidra_language") != item["language_id"]
            or analysis.get("ghidra_compiler_spec") != item["compiler_spec_id"]
        ):
            raise RuntimeError(f"analysis pins disagree: {item['source_cell_id']}")
        entries.append(
            {
                "source_cell_id": item["source_cell_id"],
                "exact_identity": item["exact_identity"],
                "cell_seal_sha256": item["cell_seal_sha256"],
                "analysis_profile": "fid-safe-default",
                "analysis_policy_id": policy_id,
                "language_id": item["language_id"],
                "compiler_spec_id": item["compiler_spec_id"],
                "admission_basis": INFERRED_SOURCE,
            }
        )
    entries.sort(key=lambda entry: str(entry["source_cell_id"]).encode())
    if len(entries) != work_plan["counts"]["work_items"] - 7704 or len(entries) != 2046:
        raise RuntimeError(f"unexpected inferred-policy population: {len(entries)}")
    document: dict[str, object] = {
        "schema_version": SCHEMA,
        "state": "explicit-compatibility-admission-not-historical-timing-proof",
        "source_work_plan": {
            "path": str(args.work_plan),
            "sha256": _sha256(args.work_plan),
            "source_population_sha256": work_plan["source_population_sha256"],
        },
        "policy_authority": {
            "path": str(args.policy_authority),
            "sha256": _sha256(args.policy_authority),
            "default_analysis_policy": policy_id,
        },
        "rule": {
            "required_analysis_profile": "fid-safe-default",
            "mapped_analysis_policy": policy_id,
            "basis": INFERRED_SOURCE,
        },
        "entry_count": len(entries),
        "entries": entries,
    }
    _write_atomic(args.output, document)
    print(
        json.dumps(
            {
                "output": str(args.output.resolve()),
                "sha256": _sha256(args.output),
                "entries": len(entries),
                "state": document["state"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
