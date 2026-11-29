#!/usr/bin/env python3
"""Materialize a read-only C53 BSim work and stratified-canary inventory."""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import math
import os
from pathlib import Path
import stat
import tomllib

from fidb_poc.bsim_evidence import BSimEvidenceError, sha256_file, write_json_atomic

SCHEMA = "fidb-bsim-materialized-work-plan/v1"


def _tree_size(root: Path) -> tuple[int, int, int]:
    files = 0
    directories = 0
    total_bytes = 0
    pending = [root]
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                metadata = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(metadata.st_mode):
                    raise BSimEvidenceError(
                        f"retained project has a symlink: {entry.path}"
                    )
                if stat.S_ISDIR(metadata.st_mode):
                    directories += 1
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(metadata.st_mode):
                    files += 1
                    total_bytes += metadata.st_size
                else:
                    raise BSimEvidenceError(
                        f"retained project has a special entry: {entry.path}"
                    )
    return files, directories, total_bytes


def _analysis_policies(
    seal: dict[str, object], default_policy: str
) -> tuple[list[str], str]:
    policies = {
        str(span.get("metrics", {}).get("analysis_policy"))
        for span in seal.get("timing", {}).get("spans", [])
        if isinstance(span, dict)
        and isinstance(span.get("metrics"), dict)
        and span["metrics"].get("analysis_policy")
    }
    if policies:
        return sorted(policies), "sealed-timing"
    analysis_profile = seal.get("pins", {}).get("analysis", {}).get("analysis_profile")
    if analysis_profile != "fid-safe-default":
        raise BSimEvidenceError(
            "cell seal lacks analysis-policy evidence for a non-default profile"
        )
    return [default_policy], "sealed-profile-plus-current-default-policy-authority"


def _select_canaries(work_items: list[dict[str, object]]) -> list[dict[str, object]]:
    lanes: dict[str, list[dict[str, object]]] = defaultdict(list)
    for row in work_items:
        lanes[str(row["compatibility_lane"])].append(row)
    selections: dict[str, dict[str, object]] = {}
    for lane, rows in sorted(lanes.items()):
        ordered = sorted(
            rows,
            key=lambda row: (
                int(row["project_apparent_bytes"]),
                str(row["exact_identity"]),
            ),
        )
        indexes = {
            "small": 0,
            "median": len(ordered) // 2,
            "p95": min(len(ordered) - 1, math.ceil(len(ordered) * 0.95) - 1),
        }
        for role, index in indexes.items():
            selected = ordered[index]
            key = str(selected["source_cell_id"])
            entry = selections.setdefault(
                key,
                {
                    "source_cell_id": key,
                    "exact_identity": selected["exact_identity"],
                    "compatibility_lane": lane,
                    "project_apparent_bytes": selected["project_apparent_bytes"],
                    "roles": [],
                },
            )
            entry["roles"].append(f"{lane}:{role}")
    for row in work_items:
        library = str(row["library_id"])
        route = str(row["route_id"])
        treatment = str(row["treatment_id"])
        special = None
        if library == "expat" and treatment == "baseline_o2" and "x86-64" in route:
            special = "known-fid-repeatability-tail-expat"
        elif library == "openssl" and treatment == "baseline_o2" and "sh32" in route:
            special = "known-fid-repeatability-tail-openssl-sh4"
        if special is None:
            continue
        key = str(row["source_cell_id"])
        entry = selections.setdefault(
            key,
            {
                "source_cell_id": key,
                "exact_identity": row["exact_identity"],
                "compatibility_lane": row["compatibility_lane"],
                "project_apparent_bytes": row["project_apparent_bytes"],
                "roles": [],
            },
        )
        entry["roles"].append(special)
    result = list(selections.values())
    for row in result:
        row["roles"] = sorted(set(row["roles"]))
    result.sort(key=lambda row: str(row["source_cell_id"]))
    return result


def _chunk_rows(
    rows: list[dict[str, object]],
    *,
    prefix: str,
    max_cells: int,
    max_project_bytes: int | None = None,
    max_fid_attempted: int | None = None,
) -> list[dict[str, object]]:
    chunks = []
    current: list[dict[str, object]] = []

    def totals(values: list[dict[str, object]]) -> tuple[int, int]:
        return (
            sum(int(row["project_apparent_bytes"]) for row in values),
            sum(int(row["fid_attempted_functions"]) for row in values),
        )

    def finish() -> None:
        if not current:
            return
        project_bytes, attempted = totals(current)
        ordinal = len(chunks) + 1
        chunks.append(
            {
                "chunk_id": f"{prefix}-{ordinal:04d}",
                "state": "planned-not-authorized",
                "cell_count": len(current),
                "project_apparent_bytes": project_bytes,
                "fid_attempted_functions": attempted,
                "oversized_single_cell": (
                    len(current) == 1
                    and (
                        (
                            max_project_bytes is not None
                            and project_bytes > max_project_bytes
                        )
                        or (
                            max_fid_attempted is not None
                            and attempted > max_fid_attempted
                        )
                    )
                ),
                "source_cell_ids": [row["source_cell_id"] for row in current],
                "exact_identities": [row["exact_identity"] for row in current],
            }
        )
        current.clear()

    for row in rows:
        candidate = [*current, row]
        project_bytes, attempted = totals(candidate)
        exceeds = (
            len(candidate) > max_cells
            or (max_project_bytes is not None and project_bytes > max_project_bytes)
            or (max_fid_attempted is not None and attempted > max_fid_attempted)
        )
        if current and exceeds:
            finish()
        current.append(row)
    finish()
    return chunks


def _materialize_chunks(
    work_items: list[dict[str, object]],
    canaries: list[dict[str, object]],
    chunking: dict[str, object],
) -> dict[str, object]:
    by_id = {str(row["source_cell_id"]): row for row in work_items}
    canary_rows = [by_id[str(row["source_cell_id"])] for row in canaries]
    canary_rows.sort(
        key=lambda row: (
            int(row["project_apparent_bytes"]),
            str(row["exact_identity"]),
        )
    )
    canary_ids = {str(row["source_cell_id"]) for row in canary_rows}
    production_rows = [
        row for row in work_items if str(row["source_cell_id"]) not in canary_ids
    ]
    production_rows.sort(
        key=lambda row: (
            -int(row["project_apparent_bytes"]),
            str(row["exact_identity"]),
        )
    )
    canary_chunks = _chunk_rows(
        canary_rows,
        prefix="canary",
        max_cells=int(chunking["canary_max_cells_per_chunk"]),
        max_project_bytes=int(chunking["canary_max_project_apparent_bytes_per_chunk"]),
        max_fid_attempted=int(chunking["canary_max_fid_attempted_functions_per_chunk"]),
    )
    production_chunks = _chunk_rows(
        production_rows,
        prefix="production",
        max_cells=int(chunking["production_max_cells_per_chunk"]),
        max_project_bytes=int(
            chunking["production_max_project_apparent_bytes_per_chunk"]
        ),
        max_fid_attempted=int(
            chunking["production_max_fid_attempted_functions_per_chunk"]
        ),
    )
    return {
        "policy": chunking,
        "canary_chunks": canary_chunks,
        "production_chunks": production_chunks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--plan", type=Path, default=Path("bsim/backfill-c53-v1.toml"))
    arguments = parser.parse_args()
    project_root = Path(__file__).resolve().parents[1]
    plan_path = arguments.plan.expanduser().resolve()
    plan = tomllib.loads(plan_path.read_text(encoding="utf-8"))
    if plan.get("state") != "proposed-disarmed":
        raise BSimEvidenceError("work planning requires the disarmed proposal")
    population = plan["source_population"]
    receipt_path = (project_root / population["safeguard_receipt"]).resolve()
    if sha256_file(receipt_path) != population["safeguard_receipt_sha256"]:
        raise BSimEvidenceError("frozen C53 safeguard receipt digest mismatch")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if (
        receipt.get("population_sha256") != population["population_sha256"]
        or receipt.get("artifact_count") != population["expected_exact_cells"]
    ):
        raise BSimEvidenceError("frozen C53 population differs from the plan")
    policy_authority_path = project_root / "performance/fid-build-analysis.toml"
    policy_authority = tomllib.loads(policy_authority_path.read_text(encoding="utf-8"))
    default_analysis_policy = str(policy_authority["default_analysis_policy"])

    work_items = []
    for ordinal, artifact in enumerate(receipt["artifacts"], start=1):
        seal_path = (project_root / artifact["seal_path"]).resolve()
        if sha256_file(seal_path) != artifact["seal_sha256"]:
            raise BSimEvidenceError(f"cell seal changed: {seal_path}")
        seal = json.loads(seal_path.read_text(encoding="utf-8"))
        attempt_root = seal_path.parent.parent
        project_root_path = attempt_root / "work/ghidra/projects"
        project_files = sorted(project_root_path.rglob("*.gpr"))
        if len(project_files) != 1:
            raise BSimEvidenceError(
                f"expected one retained project for {artifact['identity']}, found {len(project_files)}"
            )
        project_file = project_files[0]
        repository = project_file.with_suffix(".rep")
        if not repository.is_dir() or repository.is_symlink():
            raise BSimEvidenceError(f"project repository is unavailable: {repository}")
        input_root = attempt_root / "work/ghidra/references"
        if not input_root.is_dir() or input_root.is_symlink():
            raise BSimEvidenceError(f"Program input root is unavailable: {input_root}")
        files, directories, project_bytes = _tree_size(repository)
        project_bytes += project_file.stat().st_size
        files += 1
        input_files, _, input_bytes = _tree_size(input_root)
        pins = seal["pins"]
        analysis = pins["analysis"]
        binary_format = pins["target"]["binary_format"]
        language_id = analysis["ghidra_language"]
        compiler_spec_id = analysis["ghidra_compiler_spec"]
        policies, policy_source = _analysis_policies(seal, default_analysis_policy)
        compatibility_lane = "|".join(
            (binary_format, language_id, compiler_spec_id, "+".join(policies))
        )
        work_items.append(
            {
                "ordinal": ordinal,
                "source_cell_id": f"{artifact['job_id']}/{attempt_root.name}",
                "exact_identity": artifact["identity"],
                "library_id": pins["recipe"]["name"],
                "library_version": pins["recipe"]["version"],
                "route_id": pins["toolchain"]["route"],
                "treatment_id": pins["build"]["treatment"],
                "cell_seal": artifact["seal_path"],
                "cell_seal_sha256": artifact["seal_sha256"],
                "source_project_parent": project_file.parent.relative_to(
                    project_root
                ).as_posix(),
                "project_name": project_file.stem,
                "input_root": input_root.relative_to(project_root).as_posix(),
                "project_files": files,
                "project_directories": directories,
                "project_apparent_bytes": project_bytes,
                "input_files": input_files,
                "input_apparent_bytes": input_bytes,
                "fid_attempted_functions": int(seal["counts"]["attempted"]),
                "fid_added_functions": int(seal["counts"]["added"]),
                "binary_format": binary_format,
                "language_id": language_id,
                "compiler_spec_id": compiler_spec_id,
                "analysis_policy_ids": policies,
                "analysis_policy_source": policy_source,
                "compatibility_lane": compatibility_lane,
            }
        )
    if len(work_items) != int(population["expected_exact_cells"]):
        raise BSimEvidenceError("materialized work count differs from C53")
    canaries = _select_canaries(work_items)
    chunks = _materialize_chunks(work_items, canaries, plan["chunking"])
    statvfs = os.statvfs(project_root)
    document = {
        "schema_version": SCHEMA,
        "state": "preview-only-disarmed",
        "plan": {"path": str(plan_path), "sha256": sha256_file(plan_path)},
        "source_population_sha256": population["population_sha256"],
        "counts": {
            "work_items": len(work_items),
            "compatibility_lanes": len(
                {str(row["compatibility_lane"]) for row in work_items}
            ),
            "canary_cells": len(canaries),
            "canary_chunks": len(chunks["canary_chunks"]),
            "production_chunks": len(chunks["production_chunks"]),
            "project_apparent_bytes": sum(
                int(row["project_apparent_bytes"]) for row in work_items
            ),
            "input_apparent_bytes": sum(
                int(row["input_apparent_bytes"]) for row in work_items
            ),
        },
        "capacity_snapshot": {
            "filesystem_free_bytes": statvfs.f_bavail * statvfs.f_frsize,
            "filesystem_total_bytes": statvfs.f_blocks * statvfs.f_frsize,
        },
        "canaries": canaries,
        "chunks": chunks,
        "work_items": work_items,
    }
    output = arguments.output.expanduser().resolve()
    if output.exists():
        raise BSimEvidenceError(f"materialized plan already exists: {output}")
    write_json_atomic(output, document)
    print(json.dumps({**document["counts"], "output": str(output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
