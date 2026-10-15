#!/usr/bin/env python3
"""Verify the compact study offline, or perform a stronger raw-evidence rebuild."""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path
import statistics
import tempfile
from typing import Mapping, Sequence

from build_release import (
    COHORT_SPECS,
    DEFAULT_REPO_ROOT,
    PAIRWISE_FIELDS,
    REPRODUCIBILITY_MODULE_ORIGIN,
    SOURCE_STUDY_ROOT,
    build_release,
    deterministic_gzip,
    pairwise_rows,
    profile_signature_ledger,
    sha256_file,
    tuple_set_metrics,
    write_csv,
)


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def _contained_path(root: Path, relative: str) -> Path:
    supplied = Path(relative)
    if supplied.is_absolute():
        raise ValueError(f"release path is absolute: {relative}")
    resolved = (root / supplied).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as error:
        raise ValueError(f"release path escapes study root: {relative}") from error
    return resolved


def _integer(value: str, label: str) -> int:
    try:
        return int(value)
    except ValueError as error:
        raise ValueError(f"{label} is not an integer: {value!r}") from error


def _floating(value: str, label: str) -> float:
    try:
        return float(value)
    except ValueError as error:
        raise ValueError(f"{label} is not numeric: {value!r}") from error


def _equal_float(actual: float, expected: str, label: str) -> None:
    if not math.isclose(actual, _floating(expected, label), rel_tol=0.0, abs_tol=1e-15):
        raise ValueError(f"offline L3 metric mismatch: {label}")


def verify_embedded_signature_evidence(study_root: Path) -> dict[str, object]:
    """Recompute all primary L3 facts using only committed gzip ledgers."""

    study_root = study_root.resolve()
    index_rows = _rows(study_root / "data/evidence/signatures/index.csv")
    run_rows = _rows(study_root / "data/canonical/run_summary.csv")
    primary_runs = [row for row in run_rows if row["in_primary_comparison"] == "true"]
    index_by_sha = {row["ledger_sha256"]: row for row in index_rows}
    if len(index_rows) != 15 or len(index_by_sha) != len(index_rows):
        raise ValueError("embedded signature index must contain 15 unique ledgers")
    required = {row["ledger_sha256"] for row in primary_runs}
    if required != set(index_by_sha):
        raise ValueError("embedded signature index does not exactly cover primary runs")

    profiles = {}
    with tempfile.TemporaryDirectory(prefix="fid-repeatability-ledgers-") as temporary:
        profile_root = Path(temporary)
        for ledger_sha256, index in sorted(index_by_sha.items()):
            compressed_path = _contained_path(study_root, index["gzip_path"])
            compressed = compressed_path.read_bytes()
            if len(compressed) != _integer(index["gzip_bytes"], "gzip_bytes"):
                raise ValueError(f"gzip size mismatch: {index['gzip_path']}")
            if hashlib.sha256(compressed).hexdigest() != index["gzip_sha256"]:
                raise ValueError(f"gzip SHA-256 mismatch: {index['gzip_path']}")
            payload = gzip.decompress(compressed)
            if deterministic_gzip(payload) != compressed:
                raise ValueError(
                    f"gzip encoding is not deterministic: {index['gzip_path']}"
                )
            if len(payload) != _integer(
                index["uncompressed_bytes"], "uncompressed_bytes"
            ):
                raise ValueError(f"ledger size mismatch: {ledger_sha256}")
            if hashlib.sha256(payload).hexdigest() != ledger_sha256:
                raise ValueError(f"ledger SHA-256 mismatch: {ledger_sha256}")
            ledger = profile_root / f"{ledger_sha256}.jsonl"
            ledger.write_bytes(payload)
            profile = profile_signature_ledger(ledger)
            for field, actual in (
                ("records", profile.records),
                ("tuple_set_sha256", profile.tuple_set_sha256),
                ("tuple_multiset_sha256", profile.tuple_multiset_sha256),
                ("full_row_multiset_sha256", profile.full_row_multiset_sha256),
            ):
                if str(actual) != index[field]:
                    raise ValueError(
                        f"signature index mismatch: {ledger_sha256}.{field}"
                    )
            profiles[ledger_sha256] = profile

        for row in primary_runs:
            profile = profiles[row["ledger_sha256"]]
            for field, actual in (
                ("ledger_records", profile.records),
                ("unique_tuples", len(profile.tuple_counts)),
                ("tuple_set_sha256", profile.tuple_set_sha256),
                ("tuple_multiset_sha256", profile.tuple_multiset_sha256),
                ("full_row_multiset_sha256", profile.full_row_multiset_sha256),
            ):
                if str(actual) != row[field]:
                    raise ValueError(
                        f"run-to-ledger mapping mismatch: {row['cohort_id']}:{row['run_id']}.{field}"
                    )

        for ledger_sha256, index in index_by_sha.items():
            matching = [
                row for row in primary_runs if row["ledger_sha256"] == ledger_sha256
            ]
            expected_runs = ";".join(
                sorted(f"{row['cohort_id']}:{row['run_id']}" for row in matching)
            )
            expected_cohorts = ";".join(sorted({row["cohort_id"] for row in matching}))
            if index["runs"] != expected_runs or index["cohorts"] != expected_cohorts:
                raise ValueError(f"signature association mismatch: {ledger_sha256}")

        spec_by_id = {spec.cohort_id: spec for spec in COHORT_SPECS}
        computed_pairwise = []
        cohort_rows = {
            row["cohort_id"]: row
            for row in _rows(study_root / "data/canonical/cohort_summary.csv")
        }
        for cohort_id in sorted({row["cohort_id"] for row in primary_runs}):
            matching_runs = [
                row for row in primary_runs if row["cohort_id"] == cohort_id
            ]
            matching_profiles = [
                profiles[row["ledger_sha256"]] for row in matching_runs
            ]
            computed_pairwise.extend(
                pairwise_rows(spec_by_id[cohort_id], matching_runs, matching_profiles)
            )
            summary = cohort_rows[cohort_id]
            metrics = tuple_set_metrics(matching_profiles)
            integer_checks = {
                "ledger_records": matching_profiles[0].records,
                "unique_tuples": len(matching_profiles[0].tuple_counts),
                "distinct_ledger_files": len(
                    {profile.file_sha256 for profile in matching_profiles}
                ),
                "distinct_tuple_sets": len(
                    {profile.tuple_set_sha256 for profile in matching_profiles}
                ),
                "distinct_tuple_multisets": len(
                    {profile.tuple_multiset_sha256 for profile in matching_profiles}
                ),
                "distinct_full_row_multisets": len(
                    {profile.full_row_multiset_sha256 for profile in matching_profiles}
                ),
                "all_run_tuple_intersection": metrics["intersection"],
                "all_run_tuple_union": metrics["union"],
            }
            for field, actual in integer_checks.items():
                if actual != _integer(summary[field], f"{cohort_id}.{field}"):
                    raise ValueError(f"offline L3 metric mismatch: {cohort_id}.{field}")
            _equal_float(
                float(metrics["jaccard"]),
                summary["all_run_tuple_jaccard"],
                f"{cohort_id}.all_run_tuple_jaccard",
            )
            pair_values = list(metrics["pairwise"])
            for field, actual in (
                ("pairwise_tuple_jaccard_min", min(pair_values)),
                ("pairwise_tuple_jaccard_median", statistics.median(pair_values)),
                ("pairwise_tuple_jaccard_mean", statistics.fmean(pair_values)),
                ("pairwise_tuple_jaccard_max", max(pair_values)),
            ):
                _equal_float(actual, summary[field], f"{cohort_id}.{field}")

        computed_pairwise.sort(
            key=lambda row: (
                str(row["cohort_id"]),
                str(row["left_run_id"]),
                str(row["right_run_id"]),
            )
        )
        expected_pairwise = study_root / "data/canonical/pairwise_l3.csv"
        recomputed_pairwise = profile_root / "pairwise_l3.csv"
        write_csv(recomputed_pairwise, computed_pairwise, PAIRWISE_FIELDS)
        if recomputed_pairwise.read_bytes() != expected_pairwise.read_bytes():
            raise ValueError("canonical pairwise_l3.csv differs from embedded evidence")

    return {
        "status": "verified",
        "mode": "embedded-only",
        "primary_runs": len(primary_runs),
        "distinct_ledgers": len(index_rows),
        "pairwise_rows": len(computed_pairwise),
        "profile_module": REPRODUCIBILITY_MODULE_ORIGIN,
    }


def _verify_manifest(repository: Path, study_root: Path) -> None:
    manifest_path = study_root / "provenance/release_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for section in (
        "data_release_files",
        "analysis_files",
        "presentation_files",
        "study_documents",
        "reproduction_files",
        "metadata_files",
    ):
        for record in manifest[section]:
            path = _contained_path(study_root, record["path"])
            if (
                path.stat().st_size != record["bytes"]
                or sha256_file(path) != record["sha256"]
            ):
                raise ValueError(f"{section} manifest mismatch: {record['path']}")
    for record in manifest["source_documents"]:
        path = _contained_path(repository, record["path"])
        if (
            path.stat().st_size != record["bytes"]
            or sha256_file(path) != record["sha256"]
        ):
            raise ValueError(f"source-document manifest mismatch: {record['path']}")


def verify_release(repository: Path, study_root: Path) -> dict[str, object]:
    """Rebuild from ignored raw evidence, then verify the embedded capsule too."""

    repository = repository.resolve()
    study_root = study_root.resolve()
    with tempfile.TemporaryDirectory(prefix="fid-repeatability-release-") as temporary:
        rebuilt_root = Path(temporary) / "study"
        rebuilt = build_release(
            repository,
            rebuilt_root,
            source_study_root=study_root,
        )
        verified = []
        for rebuilt_path in rebuilt:
            relative = rebuilt_path.relative_to(rebuilt_root)
            committed = study_root / relative
            if not committed.is_file():
                raise ValueError(f"committed release file is missing: {relative}")
            if rebuilt_path.read_bytes() != committed.read_bytes():
                raise ValueError(f"committed release differs from rebuild: {relative}")
            verified.append(relative.as_posix())
        forbidden = (str(repository), "/home/")
        for rebuilt_path in rebuilt:
            if rebuilt_path.suffix not in {".csv", ".json"}:
                continue
            text = rebuilt_path.read_text(encoding="utf-8")
            for value in forbidden:
                if value in text:
                    raise ValueError(
                        f"absolute host path leaked into {rebuilt_path.name}: {value}"
                    )
    embedded = verify_embedded_signature_evidence(study_root)
    _verify_manifest(repository, study_root)
    return {
        "status": "verified",
        "mode": "raw-rebuild-plus-embedded",
        "files": verified,
        "embedded": embedded,
        "fidb_fidbf_project_or_object_payloads_embedded": False,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=DEFAULT_REPO_ROOT)
    parser.add_argument("--study-root", type=Path, default=SOURCE_STUDY_ROOT)
    parser.add_argument(
        "--embedded-only",
        action="store_true",
        help="verify committed L3 evidence without the ignored var/ packet",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    if arguments.embedded_only:
        result = verify_embedded_signature_evidence(arguments.study_root)
    else:
        result = verify_release(arguments.repo_root, arguments.study_root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
