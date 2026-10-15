#!/usr/bin/env python3
"""Build the compact, path-sanitized repeatability-study data release.

The retained diagnostic workspace is deliberately not copied into the study.
This builder validates it in place, recomputes every L3 comparison, and emits
small canonical tables plus a manifest of the evidence identities used.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import gzip
import hashlib
from io import BytesIO
import json
import math
from pathlib import Path
import re
import stat
import statistics
import sys
from typing import Iterable, Mapping, Sequence

SOURCE_STUDY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[3]
REPOSITORY_REPRODUCIBILITY_MODULE = (
    DEFAULT_REPO_ROOT / "src/fidb_poc/fid_reproducibility.py"
)
if REPOSITORY_REPRODUCIBILITY_MODULE.is_file():
    sys.path.insert(0, str(DEFAULT_REPO_ROOT / "src"))
    from fidb_poc.fid_reproducibility import LedgerProfile, profile_signature_ledger

    REPRODUCIBILITY_MODULE_ORIGIN = "repository"
else:
    sys.path.insert(0, str(SOURCE_STUDY_ROOT / "reproduction"))
    from fid_reproducibility import LedgerProfile, profile_signature_ledger

    REPRODUCIBILITY_MODULE_ORIGIN = "vendored"

SCHEMA_VERSION = "fidb-production-repeatability-study-result/v1"
EVIDENCE_SCHEMA_VERSION = "fidb-production-repeatability-evidence-manifest/v1"
RELEASE_SCHEMA_VERSION = "fidb-production-repeatability-data-release/v1"
RECORDED_AT = "2026-10-03"
EVIDENCE_RELATIVE_ROOT = Path("var/diagnostics/fid-repeatability-pilot-20261003")

LEVEL_FIELDS = (
    "l0_declared_intent",
    "l1_build_inputs",
    "l2_analyzed_program",
    "l3_signature_population",
    "l4_native_fid_semantics",
    "l5_storage_container",
    "l6_detector_outcome",
    "l7_truth_quality",
)

RUN_FIELDS = (
    "cohort_id",
    "run_id",
    "fixture",
    "execution_stage",
    "evidence_result",
    "evidence_ledger",
    "effective_pool_size",
    "effective_pool_size_basis",
    "counts_programs",
    "counts_attempted",
    "counts_added",
    "counts_excluded",
    "ledger_records",
    "unique_tuples",
    "ledger_sha256",
    "tuple_set_sha256",
    "tuple_multiset_sha256",
    "full_row_multiset_sha256",
    "fidb_sha256",
    "fidbf_sha256",
    "wall_seconds",
    "in_primary_comparison",
    *LEVEL_FIELDS,
    "operational_action",
)

COHORT_FIELDS = (
    "cohort_id",
    "fixture",
    "execution_stage",
    "runs",
    "independent_unit",
    "in_primary_comparison",
    "effective_pool_size",
    "effective_pool_size_basis",
    "counts_consistent",
    "counts_programs",
    "counts_attempted",
    "counts_added",
    "counts_excluded",
    "ledger_records_consistent",
    "ledger_records",
    "unique_tuples_consistent",
    "unique_tuples",
    "distinct_ledger_files",
    "distinct_tuple_sets",
    "distinct_tuple_multisets",
    "distinct_full_row_multisets",
    "distinct_fidb",
    "distinct_fidbf",
    "all_run_tuple_intersection",
    "all_run_tuple_union",
    "all_run_tuple_jaccard",
    "pairwise_tuple_jaccard_min",
    "pairwise_tuple_jaccard_median",
    "pairwise_tuple_jaccard_mean",
    "pairwise_tuple_jaccard_max",
    "mean_wall_seconds",
    *LEVEL_FIELDS,
    "operational_action",
)

EVIDENCE_FIELDS = (
    "cohort_id",
    "run_id",
    "identity_kind",
    "role",
    "repository_relative_path",
    "release_relative_path",
    "sha256",
    "bytes",
    "files",
    "payload_in_release",
    "notes",
)

PAIRWISE_FIELDS = (
    "cohort_id",
    "left_run_id",
    "right_run_id",
    "in_primary_comparison",
    "tuple_set_equal",
    "tuple_set_intersection_items",
    "tuple_set_union_items",
    "tuple_set_jaccard",
    "tuple_multiset_equal",
    "tuple_multiset_intersection_records",
    "tuple_multiset_union_records",
    "tuple_multiset_jaccard",
    "full_row_multiset_equal",
    "full_row_multiset_intersection_records",
    "full_row_multiset_union_records",
    "full_row_multiset_jaccard",
)

SIGNATURE_INDEX_FIELDS = (
    "ledger_sha256",
    "gzip_path",
    "gzip_sha256",
    "gzip_bytes",
    "uncompressed_bytes",
    "records",
    "tuple_set_sha256",
    "tuple_multiset_sha256",
    "full_row_multiset_sha256",
    "cohorts",
    "runs",
)

INCOMPLETE_ATTEMPT_FIELDS = (
    "attempt_id",
    "fixture",
    "execution_stage",
    "completed",
    "censored",
    "censoring_reason",
    "timeout_seconds",
    "operator_observed_exit_code",
    "result_receipt_present",
    "signature_ledger_present",
    "fidb_present",
    "fidbf_present",
    "requested_vm_argument",
    "effective_property_independently_sealed",
    "log_path",
    "log_sha256",
    "log_bytes",
    "log_lines",
    "log_first_timestamp_utc",
    "log_last_timestamp_utc",
    *LEVEL_FIELDS,
    "operational_action",
)

_LOG_TIMESTAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})")


@dataclass(frozen=True)
class CohortSpec:
    cohort_id: str
    fixture: str
    execution_stage: str
    source_directories: tuple[str, ...]
    effective_pool_size: int | None
    effective_pool_size_basis: str
    in_primary_comparison: bool
    levels: Mapping[str, str]
    operational_action: str


def _levels(*, l2: str, l3: str, l5: str) -> dict[str, str]:
    return {
        "l0_declared_intent": "held_equal",
        "l1_build_inputs": "held_equal",
        "l2_analyzed_program": l2,
        "l3_signature_population": l3,
        "l4_native_fid_semantics": "unmeasured",
        "l5_storage_container": l5,
        "l6_detector_outcome": "unmeasured",
        "l7_truth_quality": "unmeasured",
    }


COHORT_SPECS = (
    CohortSpec(
        cohort_id="mips_negative_control",
        fixture="protobuf_mips32le_single_object",
        execution_stage="fresh_import_analysis_and_population",
        source_directories=("mips-control",),
        effective_pool_size=None,
        effective_pool_size_basis="not_instrumented",
        in_primary_comparison=True,
        levels=_levels(
            l2="unmeasured",
            l3="repeatable_10_of_10",
            l5="nonrepeatable_fidb",
        ),
        operational_action="retain_as_stable_negative_control",
    ),
    CohortSpec(
        cohort_id="expat_fresh_analysis_default_pool",
        fixture="expat_2_8_4_eight_objects_x86_64_gcc_o2",
        execution_stage="fresh_import_analysis_and_population",
        source_directories=("expat-fixed-object-set", "expat-core1"),
        effective_pool_size=10,
        effective_pool_size_basis=(
            "post_hoc_launcher_precedence_plus_instrumented_same_path"
        ),
        in_primary_comparison=True,
        levels=_levels(
            l2="unmeasured",
            l3="nonrepeatable_8_distinct_of_8",
            l5="nonrepeatable_fidb_and_fidbf",
        ),
        operational_action=(
            "quarantine_fresh_reanalysis_and_reuse_exact_sealed_artifact"
        ),
    ),
    CohortSpec(
        cohort_id="xmltok_fresh_analysis_default_pool",
        fixture="expat_2_8_4_xmltok_single_object_x86_64_gcc_o2",
        execution_stage="fresh_import_analysis_and_population",
        source_directories=("xmltok-isolated-core4",),
        effective_pool_size=10,
        effective_pool_size_basis=(
            "launcher_precedence_audit_plus_instrumented_trial_03"
        ),
        in_primary_comparison=True,
        levels=_levels(
            l2="unmeasured",
            l3="nonrepeatable_3_distinct_of_3",
            l5="nonrepeatable_fidb_and_fidbf",
        ),
        operational_action=(
            "prioritize_analyzer_ablation_and_do_not_use_counts_as_equivalence"
        ),
    ),
    CohortSpec(
        cohort_id="expat_frozen_project_population",
        fixture="expat_2_8_4_frozen_analyzed_project",
        execution_stage="population_only_from_deep_copied_frozen_project",
        source_directories=("expat-population-only",),
        effective_pool_size=10,
        effective_pool_size_basis="instrumented_each_run",
        in_primary_comparison=True,
        levels=_levels(
            l2="held_equal_by_frozen_project_tree",
            l3="repeatable_10_of_10",
            l5="nonrepeatable_fidb_and_fidbf",
        ),
        operational_action=(
            "retain_frozen_project_as_diagnostic_only_and_reuse_exact_sealed_artifact"
        ),
    ),
    CohortSpec(
        cohort_id="xmltok_fresh_analysis_pool2",
        fixture="expat_2_8_4_xmltok_single_object_x86_64_gcc_o2",
        execution_stage="fresh_import_analysis_and_population",
        source_directories=("xmltok-isolated-vmoverride2",),
        effective_pool_size=2,
        effective_pool_size_basis="instrumented_each_run",
        in_primary_comparison=True,
        levels=_levels(
            l2="unmeasured",
            l3="nonrepeatable_3_distinct_of_3",
            l5="nonrepeatable_fidb_and_fidbf",
        ),
        operational_action="reject_pool2_as_repeatability_mitigation",
    ),
    CohortSpec(
        cohort_id="expat_frozen_project_population_pool1_check",
        fixture="expat_2_8_4_frozen_analyzed_project",
        execution_stage="population_only_from_deep_copied_frozen_project",
        source_directories=("expat-population-only-override1",),
        effective_pool_size=1,
        effective_pool_size_basis="instrumented_single_check",
        in_primary_comparison=False,
        levels=_levels(
            l2="held_equal_by_frozen_project_tree",
            l3="single_run_matches_frozen_reference",
            l5="single_run_not_comparable",
        ),
        operational_action="use_as_launcher_control_validation_only",
    ),
)


EXPECTED = {
    "mips_negative_control": {
        "runs": 10,
        "counts": (1, 103, 87, 16),
        "records": 83,
        "unique_tuples": 61,
        "distinct_ledger_files": 1,
        "distinct_tuple_sets": 1,
        "distinct_fidb": 10,
        "distinct_fidbf": None,
        "intersection": 61,
        "union": 61,
        "jaccard": 1.0,
        "mean_wall_seconds": 5.090978125,
    },
    "expat_fresh_analysis_default_pool": {
        "runs": 8,
        "counts": (8, 342, 307, 35),
        "records": 307,
        "unique_tuples": 284,
        "distinct_ledger_files": 8,
        "distinct_tuple_sets": 8,
        "distinct_fidb": 8,
        "distinct_fidbf": 8,
        "intersection": 247,
        "union": 409,
        "jaccard": 0.6039119804400978,
        "mean_wall_seconds": 99.987129511875,
    },
    "xmltok_fresh_analysis_default_pool": {
        "runs": 3,
        "counts": (1, 110, 97, 13),
        "records": 97,
        "unique_tuples": 89,
        "distinct_ledger_files": 3,
        "distinct_tuple_sets": 3,
        "distinct_fidb": 3,
        "distinct_fidbf": 3,
        "intersection": 68,
        "union": 113,
        "jaccard": 0.6017699115044248,
        "mean_wall_seconds": 88.47418129933332,
    },
    "expat_frozen_project_population": {
        "runs": 10,
        "counts": (8, 342, 307, 35),
        "records": 307,
        "unique_tuples": 284,
        "distinct_ledger_files": 1,
        "distinct_tuple_sets": 1,
        "distinct_fidb": 10,
        "distinct_fidbf": 10,
        "intersection": 284,
        "union": 284,
        "jaccard": 1.0,
        "mean_wall_seconds": 1.1957281,
    },
    "xmltok_fresh_analysis_pool2": {
        "runs": 3,
        "counts": (1, 110, 97, 13),
        "records": 97,
        "unique_tuples": 89,
        "distinct_ledger_files": 3,
        "distinct_tuple_sets": 3,
        "distinct_fidb": 3,
        "distinct_fidbf": 3,
        "intersection": 52,
        "union": 146,
        "jaccard": 0.3561643835616438,
        "mean_wall_seconds": 250.436428261,
    },
    "expat_frozen_project_population_pool1_check": {
        "runs": 1,
        "counts": (8, 342, 307, 35),
        "records": 307,
        "unique_tuples": 284,
        "distinct_ledger_files": 1,
        "distinct_tuple_sets": 1,
        "distinct_fidb": 1,
        "distinct_fidbf": 1,
        "intersection": 284,
        "union": 284,
        "jaccard": 1.0,
        "mean_wall_seconds": 1.210658798,
    },
}


LEVEL_DEFINITIONS = {
    "L0": "declared intent and pinned execution identities",
    "L1": "retained build inputs and their ordered byte identities",
    "L2": "analyzed Ghidra Program recovery state",
    "L3": "exported five-field signature tuple set and multiset",
    "L4": "relationship-complete native FID logical semantics",
    "L5": "serialized FIDB/FIDBF container bytes",
    "L6": "frozen native-query candidates, scores, and decisions",
    "L7": "independent truth-based coverage, precision, and recall",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def repository_relative(path: Path, repository: Path) -> str:
    resolved_repository = repository.resolve()
    resolved_path = path.resolve()
    try:
        return resolved_path.relative_to(resolved_repository).as_posix()
    except ValueError as error:
        raise ValueError(f"evidence escapes repository: {resolved_path}") from error


def load_json(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON evidence: {path}") from error
    if not isinstance(value, dict):
        raise ValueError(f"JSON evidence is not an object: {path}")
    return value


def declared_artifact(
    result: Mapping[str, object], kind: str
) -> tuple[str | None, int | None]:
    artifacts = result.get("artifacts")
    if isinstance(artifacts, Mapping):
        record = artifacts.get(kind)
        if isinstance(record, Mapping) and isinstance(record.get("sha256"), str):
            size = record.get("bytes")
            return record["sha256"], size if type(size) is int else None
    digest = result.get(f"{kind}_sha256")
    size = result.get(f"{kind}_bytes")
    return (
        digest if isinstance(digest, str) else None,
        size if type(size) is int else None,
    )


def evidence_entry(
    *,
    repository: Path,
    cohort_id: str,
    run_id: str,
    identity_kind: str,
    role: str,
    path: Path,
    digest: str,
    size: int,
    files: int | None = None,
    notes: str = "",
) -> dict[str, object]:
    return {
        "cohort_id": cohort_id,
        "run_id": run_id,
        "identity_kind": identity_kind,
        "role": role,
        "repository_relative_path": repository_relative(path, repository),
        "release_relative_path": "",
        "sha256": digest,
        "bytes": size,
        "files": files,
        "payload_in_release": False,
        "notes": notes,
    }


def _frame(digest: object, payload: bytes) -> None:
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)


def _safe_tree(path: Path, relative: Path) -> Iterable[tuple[Path, Path, str]]:
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode):
        raise ValueError(f"project tree contains a symlink: {path}")
    if stat.S_ISREG(metadata.st_mode):
        yield path, relative, "file"
        return
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError(f"project tree contains a special file: {path}")
    yield path, relative, "directory"
    for child in sorted(path.iterdir(), key=lambda item: item.name):
        yield from _safe_tree(child, relative / child.name)


def project_snapshot(parent: Path, project_name: str) -> dict[str, object]:
    gpr = parent / f"{project_name}.gpr"
    repository = parent / f"{project_name}.rep"
    if not gpr.is_file() or gpr.is_symlink():
        raise ValueError(f"missing or unsafe Ghidra project file: {gpr}")
    if not repository.is_dir() or repository.is_symlink():
        raise ValueError(f"missing or unsafe Ghidra project repository: {repository}")
    entries = list(_safe_tree(gpr, Path(gpr.name)))
    entries.extend(_safe_tree(repository, Path(repository.name)))
    entries.sort(key=lambda entry: entry[1].as_posix())
    digest = hashlib.sha256()
    digest.update(b"fidb-frozen-ghidra-project-tree\x00v1\x00")
    file_count = 0
    directory_count = 0
    file_bytes = 0
    for absolute, relative, kind in entries:
        _frame(digest, kind.encode("ascii"))
        _frame(digest, relative.as_posix().encode("utf-8"))
        if kind == "directory":
            directory_count += 1
            continue
        size = absolute.stat().st_size
        digest.update(size.to_bytes(8, "big"))
        with absolute.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        file_count += 1
        file_bytes += size
    return {
        "algorithm": "sha256-length-framed-project-tree-v1",
        "sha256": digest.hexdigest(),
        "files": file_count,
        "directories": directory_count,
        "bytes": file_bytes,
    }


def _trial_directories(evidence_root: Path, spec: CohortSpec) -> list[Path]:
    trials: list[Path] = []
    for directory in spec.source_directories:
        trials.extend(sorted((evidence_root / directory).glob("trial-*")))
    complete = [trial for trial in trials if (trial / "result.json").is_file()]
    if len(complete) != len(trials):
        incomplete = [trial for trial in trials if trial not in complete]
        raise ValueError(
            f"unexpected incomplete trial in declared cohort {spec.cohort_id}: "
            + ", ".join(str(path) for path in incomplete)
        )
    return complete


def _direct_pool_size(result: Mapping[str, object]) -> int | None:
    environment = result.get("execution_environment")
    if not isinstance(environment, Mapping):
        return None
    value = environment.get("ghidra_default_thread_pool_size")
    return value if type(value) is int else None


def _validate_pool(result: Mapping[str, object], spec: CohortSpec) -> None:
    observed = _direct_pool_size(result)
    if observed is not None and observed != spec.effective_pool_size:
        raise ValueError(
            f"effective pool mismatch in {spec.cohort_id}: "
            f"expected {spec.effective_pool_size}, observed {observed}"
        )


def _validate_actual_artifact(
    trial: Path,
    kind: str,
    declared_sha256: str | None,
    declared_bytes: int | None,
) -> tuple[Path | None, str | None, int | None]:
    path = trial / ("signatures.jsonl" if kind == "signatures" else f"oracle.{kind}")
    if declared_sha256 is None:
        if path.exists():
            raise ValueError(f"unbound {kind} artifact exists: {path}")
        return None, None, None
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"declared {kind} artifact is unavailable or unsafe: {path}")
    actual_size = path.stat().st_size
    actual_sha256 = sha256_file(path)
    if actual_sha256 != declared_sha256:
        raise ValueError(f"{kind} SHA-256 mismatch: {path}")
    if declared_bytes is not None and actual_size != declared_bytes:
        raise ValueError(f"{kind} byte-size mismatch: {path}")
    return path, actual_sha256, actual_size


def build_run(
    repository: Path,
    spec: CohortSpec,
    run_id: str,
    trial: Path,
) -> tuple[dict[str, object], LedgerProfile, list[dict[str, object]]]:
    result_path = trial / "result.json"
    result = load_json(result_path)
    _validate_pool(result, spec)

    counts = result.get("counts")
    if not isinstance(counts, Mapping):
        raise ValueError(f"missing counts: {result_path}")
    expected_count_fields = ("programs", "attempted", "added", "excluded")
    if any(type(counts.get(field)) is not int for field in expected_count_fields):
        raise ValueError(f"invalid counts: {result_path}")

    signature_identity = declared_artifact(result, "signatures")
    ledger_path, ledger_sha256, ledger_bytes = _validate_actual_artifact(
        trial, "signatures", *signature_identity
    )
    if ledger_path is None or ledger_sha256 is None or ledger_bytes is None:
        raise ValueError(f"result does not bind a signature ledger: {result_path}")
    profile = profile_signature_ledger(ledger_path)
    if profile.file_sha256 != ledger_sha256 or profile.file_bytes != ledger_bytes:
        raise ValueError(f"profile identity mismatch: {ledger_path}")

    signature_counts = result.get("signature_counts")
    if not isinstance(signature_counts, Mapping):
        raise ValueError(f"missing signature counts: {result_path}")
    if signature_counts.get("records") != profile.records:
        raise ValueError(f"signature record count mismatch: {result_path}")
    if signature_counts.get("unique_signatures") != len(profile.tuple_counts):
        raise ValueError(f"unique signature count mismatch: {result_path}")

    artifacts: dict[str, tuple[Path | None, str | None, int | None]] = {
        "signatures": (ledger_path, ledger_sha256, ledger_bytes)
    }
    for kind in ("fidb", "fidbf"):
        artifacts[kind] = _validate_actual_artifact(
            trial, kind, *declared_artifact(result, kind)
        )

    wall_time_ns = result.get("wall_time_ns")
    if type(wall_time_ns) is not int or wall_time_ns < 0:
        raise ValueError(f"invalid wall time: {result_path}")

    row: dict[str, object] = {
        "cohort_id": spec.cohort_id,
        "run_id": run_id,
        "fixture": spec.fixture,
        "execution_stage": spec.execution_stage,
        "evidence_result": repository_relative(result_path, repository),
        "evidence_ledger": repository_relative(ledger_path, repository),
        "effective_pool_size": spec.effective_pool_size,
        "effective_pool_size_basis": spec.effective_pool_size_basis,
        "counts_programs": counts["programs"],
        "counts_attempted": counts["attempted"],
        "counts_added": counts["added"],
        "counts_excluded": counts["excluded"],
        "ledger_records": profile.records,
        "unique_tuples": len(profile.tuple_counts),
        "ledger_sha256": profile.file_sha256,
        "tuple_set_sha256": profile.tuple_set_sha256,
        "tuple_multiset_sha256": profile.tuple_multiset_sha256,
        "full_row_multiset_sha256": profile.full_row_multiset_sha256,
        "fidb_sha256": artifacts["fidb"][1],
        "fidbf_sha256": artifacts["fidbf"][1],
        "wall_seconds": wall_time_ns / 1_000_000_000,
        "in_primary_comparison": spec.in_primary_comparison,
        **spec.levels,
        "operational_action": spec.operational_action,
    }

    evidence = [
        evidence_entry(
            repository=repository,
            cohort_id=spec.cohort_id,
            run_id=run_id,
            identity_kind="file",
            role="result_receipt",
            path=result_path,
            digest=sha256_file(result_path),
            size=result_path.stat().st_size,
        )
    ]
    for kind, (path, digest, size) in artifacts.items():
        if path is None or digest is None or size is None:
            continue
        evidence.append(
            evidence_entry(
                repository=repository,
                cohort_id=spec.cohort_id,
                run_id=run_id,
                identity_kind="file",
                role=kind,
                path=path,
                digest=digest,
                size=size,
                notes=(
                    "identity_only_raw_binary_not_copied"
                    if kind in {"fidb", "fidbf"}
                    else "identity_only_ledger_not_copied"
                ),
            )
        )
    return row, profile, evidence


def tuple_set_metrics(profiles: Sequence[LedgerProfile]) -> dict[str, object]:
    if not profiles:
        raise ValueError("at least one profile is required")
    sets = [set(profile.tuple_counts) for profile in profiles]
    intersection = set.intersection(*sets)
    union = set.union(*sets)
    pairwise = []
    for left_index in range(len(sets)):
        for right_index in range(left_index + 1, len(sets)):
            pair_intersection = sets[left_index] & sets[right_index]
            pair_union = sets[left_index] | sets[right_index]
            pairwise.append(
                len(pair_intersection) / len(pair_union) if pair_union else 1.0
            )
    return {
        "intersection": len(intersection),
        "union": len(union),
        "jaccard": len(intersection) / len(union) if union else 1.0,
        "pairwise": pairwise,
    }


def _multiset_pair(
    left: Mapping[object, int], right: Mapping[object, int]
) -> tuple[bool, int, int, float]:
    values = set(left) | set(right)
    intersection = sum(min(left.get(value, 0), right.get(value, 0)) for value in values)
    union = sum(max(left.get(value, 0), right.get(value, 0)) for value in values)
    return left == right, intersection, union, intersection / union if union else 1.0


def pairwise_rows(
    spec: CohortSpec,
    rows: Sequence[Mapping[str, object]],
    profiles: Sequence[LedgerProfile],
) -> list[dict[str, object]]:
    if len(rows) != len(profiles):
        raise ValueError(f"invalid pairwise cohort inputs: {spec.cohort_id}")
    result: list[dict[str, object]] = []
    for left_index in range(len(rows)):
        for right_index in range(left_index + 1, len(rows)):
            left = profiles[left_index]
            right = profiles[right_index]
            left_set = set(left.tuple_counts)
            right_set = set(right.tuple_counts)
            set_intersection = len(left_set & right_set)
            set_union = len(left_set | right_set)
            tuple_multiset = _multiset_pair(left.tuple_counts, right.tuple_counts)
            full_row_multiset = _multiset_pair(
                left.full_row_counts, right.full_row_counts
            )
            result.append(
                {
                    "cohort_id": spec.cohort_id,
                    "left_run_id": rows[left_index]["run_id"],
                    "right_run_id": rows[right_index]["run_id"],
                    "in_primary_comparison": spec.in_primary_comparison,
                    "tuple_set_equal": left_set == right_set,
                    "tuple_set_intersection_items": set_intersection,
                    "tuple_set_union_items": set_union,
                    "tuple_set_jaccard": (
                        set_intersection / set_union if set_union else 1.0
                    ),
                    "tuple_multiset_equal": tuple_multiset[0],
                    "tuple_multiset_intersection_records": tuple_multiset[1],
                    "tuple_multiset_union_records": tuple_multiset[2],
                    "tuple_multiset_jaccard": tuple_multiset[3],
                    "full_row_multiset_equal": full_row_multiset[0],
                    "full_row_multiset_intersection_records": full_row_multiset[1],
                    "full_row_multiset_union_records": full_row_multiset[2],
                    "full_row_multiset_jaccard": full_row_multiset[3],
                }
            )
    return result


def summarize_cohort(
    spec: CohortSpec,
    rows: Sequence[Mapping[str, object]],
    profiles: Sequence[LedgerProfile],
) -> dict[str, object]:
    if not rows or len(rows) != len(profiles):
        raise ValueError(f"invalid cohort inputs: {spec.cohort_id}")
    count_tuples = {
        (
            row["counts_programs"],
            row["counts_attempted"],
            row["counts_added"],
            row["counts_excluded"],
        )
        for row in rows
    }
    record_counts = {row["ledger_records"] for row in rows}
    unique_tuple_counts = {row["unique_tuples"] for row in rows}
    if (
        len(count_tuples) != 1
        or len(record_counts) != 1
        or len(unique_tuple_counts) != 1
    ):
        raise ValueError(f"reported invariant counts drifted: {spec.cohort_id}")
    counts = next(iter(count_tuples))
    metrics = tuple_set_metrics(profiles)
    pairwise = metrics["pairwise"]
    fidb_hashes = [row["fidb_sha256"] for row in rows]
    fidbf_hashes = [row["fidbf_sha256"] for row in rows]
    if any(value is None for value in fidb_hashes):
        raise ValueError(f"FIDB evidence is incomplete: {spec.cohort_id}")
    distinct_fidbf = (
        None if all(value is None for value in fidbf_hashes) else len(set(fidbf_hashes))
    )
    if any(value is None for value in fidbf_hashes) and distinct_fidbf is not None:
        raise ValueError(f"FIDBF evidence is only partly available: {spec.cohort_id}")
    return {
        "cohort_id": spec.cohort_id,
        "fixture": spec.fixture,
        "execution_stage": spec.execution_stage,
        "runs": len(rows),
        "independent_unit": "fresh_jvm_trial",
        "in_primary_comparison": spec.in_primary_comparison,
        "effective_pool_size": spec.effective_pool_size,
        "effective_pool_size_basis": spec.effective_pool_size_basis,
        "counts_consistent": True,
        "counts_programs": counts[0],
        "counts_attempted": counts[1],
        "counts_added": counts[2],
        "counts_excluded": counts[3],
        "ledger_records_consistent": True,
        "ledger_records": next(iter(record_counts)),
        "unique_tuples_consistent": True,
        "unique_tuples": next(iter(unique_tuple_counts)),
        "distinct_ledger_files": len({row["ledger_sha256"] for row in rows}),
        "distinct_tuple_sets": len({row["tuple_set_sha256"] for row in rows}),
        "distinct_tuple_multisets": len({row["tuple_multiset_sha256"] for row in rows}),
        "distinct_full_row_multisets": len(
            {row["full_row_multiset_sha256"] for row in rows}
        ),
        "distinct_fidb": len(set(fidb_hashes)),
        "distinct_fidbf": distinct_fidbf,
        "all_run_tuple_intersection": metrics["intersection"],
        "all_run_tuple_union": metrics["union"],
        "all_run_tuple_jaccard": metrics["jaccard"],
        "pairwise_tuple_jaccard_min": min(pairwise) if pairwise else None,
        "pairwise_tuple_jaccard_median": (
            statistics.median(pairwise) if pairwise else None
        ),
        "pairwise_tuple_jaccard_mean": (
            statistics.fmean(pairwise) if pairwise else None
        ),
        "pairwise_tuple_jaccard_max": max(pairwise) if pairwise else None,
        "mean_wall_seconds": statistics.fmean(
            float(row["wall_seconds"]) for row in rows
        ),
        **spec.levels,
        "operational_action": spec.operational_action,
    }


def validate_expected(summary: Mapping[str, object]) -> None:
    cohort_id = str(summary["cohort_id"])
    expected = EXPECTED[cohort_id]
    direct = {
        "runs": summary["runs"],
        "counts": (
            summary["counts_programs"],
            summary["counts_attempted"],
            summary["counts_added"],
            summary["counts_excluded"],
        ),
        "records": summary["ledger_records"],
        "unique_tuples": summary["unique_tuples"],
        "distinct_ledger_files": summary["distinct_ledger_files"],
        "distinct_tuple_sets": summary["distinct_tuple_sets"],
        "distinct_fidb": summary["distinct_fidb"],
        "distinct_fidbf": summary["distinct_fidbf"],
        "intersection": summary["all_run_tuple_intersection"],
        "union": summary["all_run_tuple_union"],
    }
    for key, actual in direct.items():
        if actual != expected[key]:
            raise ValueError(
                f"canonical fact mismatch for {cohort_id}.{key}: "
                f"expected {expected[key]!r}, observed {actual!r}"
            )
    for key, field in (
        ("jaccard", "all_run_tuple_jaccard"),
        ("mean_wall_seconds", "mean_wall_seconds"),
    ):
        if not math.isclose(
            float(summary[field]), float(expected[key]), rel_tol=0.0, abs_tol=1e-12
        ):
            raise ValueError(
                f"canonical fact mismatch for {cohort_id}.{key}: "
                f"expected {expected[key]!r}, observed {summary[field]!r}"
            )


def _input_evidence(repository: Path) -> list[dict[str, object]]:
    root = repository / EVIDENCE_RELATIVE_ROOT / "input"
    entries: list[dict[str, object]] = []
    for relative in (
        Path("objects.json"),
        Path("xmltok.json"),
        Path("objects/random_arc4random.o"),
        Path("objects/random_arc4random_buf.o"),
        Path("objects/random_dev_urandom.o"),
        Path("objects/random_getentropy.o"),
        Path("objects/random_getrandom.o"),
        Path("objects/xmlparse.o"),
        Path("objects/xmlrole.o"),
        Path("objects/xmltok.o"),
        Path("staged/0008-xmltok.o"),
    ):
        path = root / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"input evidence is unavailable or unsafe: {path}")
        entries.append(
            evidence_entry(
                repository=repository,
                cohort_id="shared_expat_input",
                run_id="",
                identity_kind="file",
                role="object_manifest" if path.suffix == ".json" else "input_object",
                path=path,
                digest=sha256_file(path),
                size=path.stat().st_size,
                notes="identity_only_input_not_copied",
            )
        )

    first_mips_result = load_json(
        repository / EVIDENCE_RELATIVE_ROOT / "mips-control/trial-01/result.json"
    )
    mips_object_value = first_mips_result.get("object")
    if not isinstance(mips_object_value, str):
        raise ValueError("MIPS control result does not name its input object")
    mips_object = Path(mips_object_value)
    expected_digest = first_mips_result.get("object_sha256")
    expected_bytes = first_mips_result.get("object_bytes")
    if (
        not mips_object.is_file()
        or mips_object.is_symlink()
        or sha256_file(mips_object) != expected_digest
        or mips_object.stat().st_size != expected_bytes
    ):
        raise ValueError("MIPS control input object identity mismatch")
    entries.append(
        evidence_entry(
            repository=repository,
            cohort_id="mips_negative_control",
            run_id="",
            identity_kind="file",
            role="input_object",
            path=mips_object,
            digest=str(expected_digest),
            size=int(expected_bytes),
            notes="identity_only_retained_attempt_object_not_copied",
        )
    )
    return entries


def _source_project_identity(repository: Path) -> dict[str, object]:
    project_parent = (
        repository / EVIDENCE_RELATIVE_ROOT / "expat-fixed-object-set/trial-01/project"
    )
    project_name = "fid_build_object_set_oracle"
    snapshot = project_snapshot(project_parent, project_name)
    expected = {
        "algorithm": "sha256-length-framed-project-tree-v1",
        "sha256": "da86ef3da42e83ae8755360df608be888f08fd574e4f9797a6e744b35d6fc756",
        "files": 24,
        "directories": 13,
        "bytes": 15_995_977,
    }
    if snapshot != expected:
        raise ValueError(
            f"frozen source project identity mismatch: {snapshot!r} != {expected!r}"
        )
    return {
        "cohort_id": "expat_frozen_project_population",
        "run_id": "",
        "identity_kind": "project_tree",
        "role": "frozen_analyzed_source_project",
        "repository_relative_path": repository_relative(project_parent, repository),
        "release_relative_path": "",
        "sha256": snapshot["sha256"],
        "bytes": snapshot["bytes"],
        "files": snapshot["files"],
        "payload_in_release": False,
        "notes": snapshot["algorithm"],
    }


def _incomplete_attempt(
    repository: Path,
) -> tuple[dict[str, object], dict[str, object]]:
    trial = repository / EVIDENCE_RELATIVE_ROOT / "xmltok-isolated-vmoverride1/trial-01"
    log = trial / "user/.config/ghidra/ghidra_12.1.2_DEV/application.log"
    if (trial / "result.json").exists():
        raise ValueError("censored pool-one attempt unexpectedly has a result receipt")
    if any(
        (trial / name).exists()
        for name in ("signatures.jsonl", "oracle.fidb", "oracle.fidbf")
    ):
        raise ValueError("censored pool-one attempt unexpectedly has final artifacts")
    if not log.is_file() or log.is_symlink():
        raise ValueError(f"censored pool-one diagnostic log is unavailable: {log}")
    raw_log = log.read_bytes()
    lines = raw_log.decode("utf-8").splitlines()
    timestamps = []
    for line in lines:
        match = _LOG_TIMESTAMP.match(line)
        if match is not None:
            timestamps.append(f"{match.group(1)}T{match.group(2)}Z")
    if not timestamps:
        raise ValueError("censored pool-one diagnostic log contains no timestamps")
    identity = {
        "sha256": hashlib.sha256(raw_log).hexdigest(),
        "bytes": len(raw_log),
        "lines": len(lines),
        "first_timestamp": timestamps[0],
        "last_timestamp": timestamps[-1],
    }
    expected_identity = {
        "sha256": "115763b69ae88281df831ced764dd2f7487116ea357ebd5306fffa7ef24387f7",
        "bytes": 861_044,
        "lines": 6_230,
        "first_timestamp": "2026-10-03T14:38:49Z",
        "last_timestamp": "2026-10-03T14:44:35Z",
    }
    if identity != expected_identity:
        raise ValueError(
            f"censored pool-one log identity mismatch: {identity!r} != {expected_identity!r}"
        )
    row = {
        "attempt_id": "xmltok_fresh_analysis_pool1_timeout_attempt_01",
        "fixture": "expat_2_8_4_xmltok_single_object_x86_64_gcc_o2",
        "execution_stage": "fresh_import_analysis_and_population",
        "completed": False,
        "censored": True,
        "censoring_reason": "operator_observed_timeout_exit_124",
        "timeout_seconds": 360,
        "operator_observed_exit_code": 124,
        "result_receipt_present": False,
        "signature_ledger_present": False,
        "fidb_present": False,
        "fidbf_present": False,
        "requested_vm_argument": "-Dcpu.core.override=1",
        "effective_property_independently_sealed": False,
        "log_path": repository_relative(log, repository),
        "log_sha256": identity["sha256"],
        "log_bytes": identity["bytes"],
        "log_lines": identity["lines"],
        "log_first_timestamp_utc": identity["first_timestamp"],
        "log_last_timestamp_utc": identity["last_timestamp"],
        "l0_declared_intent": "requested_but_effective_property_unsealed",
        "l1_build_inputs": "held_equal",
        "l2_analyzed_program": "incomplete_due_to_timeout",
        "l3_signature_population": "not_produced",
        "l4_native_fid_semantics": "not_produced",
        "l5_storage_container": "not_produced",
        "l6_detector_outcome": "not_measured",
        "l7_truth_quality": "not_measured",
        "operational_action": (
            "exclude_from_completed_metrics_and_treat_pool1_feasibility_as_censored"
        ),
    }
    evidence = evidence_entry(
        repository=repository,
        cohort_id="xmltok_fresh_analysis_pool1_timeout",
        run_id="attempt-01",
        identity_kind="file",
        role="application_log",
        path=log,
        digest=str(identity["sha256"]),
        size=int(identity["bytes"]),
        notes=(
            "6230_lines_utc_2026-10-03T14:38:49Z_to_2026-10-03T14:44:35Z;"
            "operator_observed_timeout_exit_124"
        ),
    )
    return row, evidence


def _csv_value(value: object) -> object:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def write_csv(
    path: Path, rows: Sequence[Mapping[str, object]], fields: Sequence[str]
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            missing = set(fields) - set(row)
            extra = set(row) - set(fields)
            if missing or extra:
                raise ValueError(
                    f"CSV row shape mismatch for {path}: missing={missing}, extra={extra}"
                )
            writer.writerow({field: _csv_value(row[field]) for field in fields})


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def deterministic_gzip(payload: bytes) -> bytes:
    target = BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=target, compresslevel=9, mtime=0
    ) as stream:
        stream.write(payload)
    return target.getvalue()


def build_signature_capsule(
    repository: Path,
    destination: Path,
    runs: Sequence[Mapping[str, object]],
    evidence_entries: list[dict[str, object]],
) -> tuple[list[dict[str, object]], list[Path]]:
    associations: dict[str, list[Mapping[str, object]]] = {}
    for row in runs:
        if row["in_primary_comparison"] is True:
            associations.setdefault(str(row["ledger_sha256"]), []).append(row)
    if not associations:
        raise ValueError("primary cohorts contain no signature ledgers")

    signature_root = destination / "data/evidence/signatures"
    signature_root.mkdir(parents=True, exist_ok=True)
    index_rows: list[dict[str, object]] = []
    gzip_paths: list[Path] = []
    release_path_by_ledger: dict[str, str] = {}
    for ledger_sha256, matching_runs in sorted(associations.items()):
        first = matching_runs[0]
        ledger = repository / str(first["evidence_ledger"])
        payload = ledger.read_bytes()
        if hashlib.sha256(payload).hexdigest() != ledger_sha256:
            raise ValueError(f"signature capsule source mismatch: {ledger}")
        compressed = deterministic_gzip(payload)
        gzip_path = signature_root / f"{ledger_sha256}.jsonl.gz"
        gzip_path.write_bytes(compressed)
        release_relative = gzip_path.relative_to(destination).as_posix()
        release_path_by_ledger[ledger_sha256] = release_relative
        gzip_sha256 = hashlib.sha256(compressed).hexdigest()
        gzip_paths.append(gzip_path)
        for field in (
            "ledger_records",
            "tuple_set_sha256",
            "tuple_multiset_sha256",
            "full_row_multiset_sha256",
        ):
            if len({row[field] for row in matching_runs}) != 1:
                raise ValueError(
                    f"signature capsule metadata disagrees for {ledger_sha256}.{field}"
                )
        index_rows.append(
            {
                "ledger_sha256": ledger_sha256,
                "gzip_path": release_relative,
                "gzip_sha256": gzip_sha256,
                "gzip_bytes": len(compressed),
                "uncompressed_bytes": len(payload),
                "records": first["ledger_records"],
                "tuple_set_sha256": first["tuple_set_sha256"],
                "tuple_multiset_sha256": first["tuple_multiset_sha256"],
                "full_row_multiset_sha256": first["full_row_multiset_sha256"],
                "cohorts": ";".join(
                    sorted({str(row["cohort_id"]) for row in matching_runs})
                ),
                "runs": ";".join(
                    sorted(
                        f"{row['cohort_id']}:{row['run_id']}" for row in matching_runs
                    )
                ),
            }
        )
        evidence_entries.append(
            {
                "cohort_id": "embedded_signature_capsule",
                "run_id": "",
                "identity_kind": "compressed_file",
                "role": "embedded_signature_ledger_gzip",
                "repository_relative_path": "",
                "release_relative_path": release_relative,
                "sha256": gzip_sha256,
                "bytes": len(compressed),
                "files": 1,
                "payload_in_release": True,
                "notes": (
                    f"deterministic_gzip_mtime_0;uncompressed_sha256={ledger_sha256}"
                ),
            }
        )

    for entry in evidence_entries:
        if entry["role"] != "signatures":
            continue
        release_relative = release_path_by_ledger.get(str(entry["sha256"]))
        if release_relative is None:
            continue
        entry["release_relative_path"] = release_relative
        entry["payload_in_release"] = True
        entry["notes"] = "exact_ledger_bytes_embedded_as_deterministic_gzip"
    return index_rows, gzip_paths


def _manifest_record(path: Path, base: Path) -> dict[str, object]:
    return {
        "path": path.relative_to(base).as_posix(),
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


def build_release(
    repository: Path,
    destination: Path,
    *,
    source_study_root: Path = SOURCE_STUDY_ROOT,
) -> list[Path]:
    repository = repository.resolve()
    destination = destination.resolve()
    evidence_root = repository / EVIDENCE_RELATIVE_ROOT
    if not evidence_root.is_dir():
        raise ValueError(f"retained evidence root is unavailable: {evidence_root}")

    all_runs: list[dict[str, object]] = []
    cohort_summaries: list[dict[str, object]] = []
    all_pairwise: list[dict[str, object]] = []
    evidence_entries: list[dict[str, object]] = _input_evidence(repository)
    evidence_entries.append(_source_project_identity(repository))
    incomplete_attempt, incomplete_evidence = _incomplete_attempt(repository)
    evidence_entries.append(incomplete_evidence)

    for spec in COHORT_SPECS:
        trial_directories = _trial_directories(evidence_root, spec)
        rows: list[dict[str, object]] = []
        profiles: list[LedgerProfile] = []
        for index, trial in enumerate(trial_directories, start=1):
            run_id = f"run-{index:02d}"
            row, profile, entries = build_run(repository, spec, run_id, trial)
            rows.append(row)
            profiles.append(profile)
            evidence_entries.extend(entries)
        summary = summarize_cohort(spec, rows, profiles)
        validate_expected(summary)
        all_runs.extend(rows)
        cohort_summaries.append(summary)
        all_pairwise.extend(pairwise_rows(spec, rows, profiles))

    signature_index, signature_payloads = build_signature_capsule(
        repository, destination, all_runs, evidence_entries
    )
    all_pairwise.sort(
        key=lambda row: (
            str(row["cohort_id"]),
            str(row["left_run_id"]),
            str(row["right_run_id"]),
        )
    )

    evidence_entries.sort(
        key=lambda row: (
            str(row["cohort_id"]),
            str(row["run_id"]),
            str(row["role"]),
            str(row["repository_relative_path"]),
            str(row["release_relative_path"]),
        )
    )

    canonical = destination / "data/canonical"
    provenance = destination / "provenance"
    run_csv = canonical / "run_summary.csv"
    cohort_csv = canonical / "cohort_summary.csv"
    pairwise_csv = canonical / "pairwise_l3.csv"
    incomplete_csv = canonical / "incomplete_attempts.csv"
    signature_index_csv = destination / "data/evidence/signatures/index.csv"
    result_json = canonical / "result.json"
    evidence_csv = provenance / "evidence_manifest.csv"
    evidence_json = provenance / "evidence_manifest.json"
    release_json = provenance / "release_manifest.json"

    write_csv(run_csv, all_runs, RUN_FIELDS)
    write_csv(cohort_csv, cohort_summaries, COHORT_FIELDS)
    write_csv(pairwise_csv, all_pairwise, PAIRWISE_FIELDS)
    write_csv(incomplete_csv, [incomplete_attempt], INCOMPLETE_ATTEMPT_FIELDS)
    write_csv(signature_index_csv, signature_index, SIGNATURE_INDEX_FIELDS)
    write_csv(evidence_csv, evidence_entries, EVIDENCE_FIELDS)
    write_json(
        evidence_json,
        {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "evidence_root": EVIDENCE_RELATIVE_ROOT.as_posix(),
            "payload_policy": (
                "exact distinct primary-arm signature ledgers are embedded as "
                "deterministic gzip; projects, FIDB/FIDBF containers, result "
                "receipts, logs, and object files remain identity-only"
            ),
            "entries": evidence_entries,
        },
    )
    write_json(
        result_json,
        {
            "schema_version": SCHEMA_VERSION,
            "recorded_at": RECORDED_AT,
            "source_pilot_receipt": (
                "benchmarks/fid-production-repeatability-pilot-2026-10-03.toml"
            ),
            "comparison_contract": {
                "primary_layer": "L3",
                "canonical_tuple": [
                    "language",
                    "full_hash",
                    "specific_hash",
                    "specific_hash_additional_size",
                    "code_unit_size",
                ],
                "levels": LEVEL_DEFINITIONS,
            },
            "bounded_conclusion": {
                "fresh_expat_analysis_l3_repeatable": False,
                "isolated_xmltok_l3_repeatable": False,
                "frozen_expat_project_population_l3_repeatable": True,
                "fidb_or_fidbf_bytes_repeatable": False,
                "pool2_eliminates_observed_drift": False,
                "production_ready_containment": (
                    "reuse_the_exact_immutable_admitted_artifact_set_and_complete_seal"
                ),
                "project_viability": (
                    "conditional; useful matches remain possible, but coverage and "
                    "recall require independent L6/L7 qualification and cannot be "
                    "inferred from this repeatability pilot"
                ),
            },
            "cohorts": cohort_summaries,
            "runs": all_runs,
            "pairwise_l3": {
                "path": "data/canonical/pairwise_l3.csv",
                "pairs": len(all_pairwise),
            },
            "embedded_signature_evidence": {
                "index": "data/evidence/signatures/index.csv",
                "distinct_ledgers": len(signature_index),
                "encoding": "gzip_mtime_0_exact_jsonl_bytes",
            },
            "incomplete_attempts": [incomplete_attempt],
            "excluded_diagnostics": [
                {
                    "path": (
                        "var/diagnostics/fid-repeatability-pilot-20261003/"
                        "xmltok-isolated-override1"
                    ),
                    "reason": (
                        "environment-only cpu.core.override was shadowed; one completed "
                        "trial reported pool 10 and a second was incomplete"
                    ),
                },
                {
                    "path": (
                        "var/diagnostics/fid-repeatability-pilot-20261003/"
                        "xmltok-isolated-vmoverride1/trial-01"
                    ),
                    "reason": (
                        "represented in incomplete_attempts as a censored 360-second "
                        "operator-observed exit-124 attempt; no complete result receipt "
                        "or independently sealed effective property"
                    ),
                },
            ],
            "limitations": [
                "L2 analyzed-program state was not exported for fresh analyses.",
                "The seven-field ledgers do not contain complete L4 relationships or flags.",
                "No L6 frozen native-query equivalence suite was run.",
                "No L7 independent all-truth recall or precision denominator was run.",
                "One stable and one unstable fixture do not estimate fleet-wide incidence.",
                "Pairwise comparisons are correlated; the independent unit is the fresh trial.",
                "Raw databases, projects, receipts, logs, and objects remain ignored runtime state; only the distinct primary-arm signature ledgers are embedded.",
            ],
        },
    )

    generated = [
        run_csv,
        cohort_csv,
        pairwise_csv,
        incomplete_csv,
        signature_index_csv,
        *signature_payloads,
        result_json,
        evidence_csv,
        evidence_json,
    ]
    source_documents = []
    for relative in (
        Path("benchmarks/fid-production-repeatability-pilot-2026-10-03.toml"),
        Path("docs/research/fid-production-repeatability-pilot-2026-10-03.md"),
        Path("docs/research/fid-production-repeatability-study.md"),
    ):
        path = repository / relative
        if not path.is_file():
            raise ValueError(f"study source document is unavailable: {path}")
        source_documents.append(
            {
                "path": relative.as_posix(),
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
        )
    analysis_files = []
    for relative in (
        Path("analysis/build_release.py"),
        Path("analysis/verify_release.py"),
        Path("analysis/build_notebook.py"),
        Path("tests/test_release.py"),
    ):
        path = source_study_root / relative
        if not path.is_file():
            raise ValueError(f"study analysis file is unavailable: {path}")
        analysis_files.append(_manifest_record(path, source_study_root))
    presentation_files = []
    for relative in (
        Path("notebook/FID_Production_Repeatability_Study.ipynb"),
        Path("figures/l3-repeatability-by-cohort.png"),
        Path("figures/l3-repeatability-by-cohort.svg"),
        Path("figures/project-viability-evidence-boundary.png"),
        Path("figures/project-viability-evidence-boundary.svg"),
    ):
        path = source_study_root / relative
        if not path.is_file():
            raise ValueError(f"study presentation file is unavailable: {path}")
        presentation_files.append(_manifest_record(path, source_study_root))
    study_documents = []
    for relative in (
        Path("README.md"),
        Path("data/README.md"),
        Path("doc/STUDY.md"),
        Path("doc/references.md"),
        Path("protocol/METHOD.md"),
        Path("protocol/executed-design.json"),
        Path("reproduction/README.md"),
    ):
        path = source_study_root / relative
        if not path.is_file():
            raise ValueError(f"study document is unavailable: {path}")
        study_documents.append(_manifest_record(path, source_study_root))
    repository_module = repository / "src/fidb_poc/fid_reproducibility.py"
    vendored_module = source_study_root / "reproduction/fid_reproducibility.py"
    if not repository_module.is_file() or not vendored_module.is_file():
        raise ValueError(
            "reproducibility module source or vendored copy is unavailable"
        )
    if repository_module.read_bytes() != vendored_module.read_bytes():
        raise ValueError(
            "vendored reproducibility module differs from repository source"
        )
    reproduction_files = [_manifest_record(vendored_module, source_study_root)]
    metadata_files = []
    for relative in (
        Path("LICENSE"),
        Path("CITATION.cff"),
        Path("CONTRIBUTORS.md"),
        Path("THIRD_PARTY_NOTICES.md"),
        Path("requirements.txt"),
        Path(".gitattributes"),
        Path(".gitignore"),
    ):
        path = source_study_root / relative
        if not path.is_file():
            raise ValueError(f"study metadata file is unavailable: {path}")
        metadata_files.append(_manifest_record(path, source_study_root))
    write_json(
        release_json,
        {
            "schema_version": RELEASE_SCHEMA_VERSION,
            "recorded_at": RECORDED_AT,
            "data_release_files": [
                _manifest_record(path, destination) for path in generated
            ],
            "analysis_files": analysis_files,
            "presentation_files": presentation_files,
            "study_documents": study_documents,
            "reproduction_files": reproduction_files,
            "metadata_files": metadata_files,
            "vendored_module_source": {
                "source_path": "src/fidb_poc/fid_reproducibility.py",
                "source_sha256": sha256_file(repository_module),
                "vendored_path": "reproduction/fid_reproducibility.py",
                "vendored_sha256": sha256_file(vendored_module),
                "exact_copy": True,
            },
            "source_documents": source_documents,
            "embedded_signature_ledgers": len(signature_index),
            "fidb_fidbf_project_or_object_payloads_embedded": False,
        },
    )
    return [*generated, release_json]


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=DEFAULT_REPO_ROOT)
    parser.add_argument("--destination", type=Path, default=SOURCE_STUDY_ROOT)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    generated = build_release(arguments.repo_root, arguments.destination)
    for path in generated:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
