"""Deterministically aggregate immutable machine-validation cohorts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import tomllib
from typing import Mapping

from .machine_validation_hashes import HASH_REPORT_SCHEMA

AUTHORITY_SCHEMA = "fidb-machine-validation-aggregate/v1"
REPORT_SCHEMA = "fidb-machine-validation-aggregate-report/v1"
DEFAULT_AUTHORITY = Path("validation/machine-validation-aggregate.toml")
MATRIX_KEYS = (
    "true_positives",
    "false_positives",
    "true_negatives",
    "false_negatives",
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _managed_path(root: Path, value: object, *, must_exist: bool = True) -> Path:
    relative = Path(str(value))
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"aggregate path must be project-relative: {relative}")
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"aggregate path escapes project root: {relative}")
    if must_exist and (not path.is_file() or path.is_symlink()):
        raise ValueError(f"aggregate input is missing or unsafe: {relative}")
    return path


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _rates(matrix: Mapping[str, int]) -> dict[str, float | None]:
    tp = matrix["true_positives"]
    fp = matrix["false_positives"]
    tn = matrix["true_negatives"]
    fn = matrix["false_negatives"]
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    return {
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "accuracy": _ratio(tp + tn, tp + fp + tn + fn),
        "f1": (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else None
        ),
        "balanced_accuracy": (
            (recall + specificity) / 2
            if recall is not None and specificity is not None
            else None
        ),
    }


def compile_validation_aggregate(
    project_root: str | Path,
    authority_path: str | Path = DEFAULT_AUTHORITY,
) -> dict[str, object]:
    root = Path(project_root).expanduser().resolve()
    authority_file = _managed_path(root, authority_path)
    authority = tomllib.loads(authority_file.read_text(encoding="utf-8"))
    if authority.get("schema_version") != AUTHORITY_SCHEMA:
        raise ValueError(
            f"unsupported validation aggregate authority: {authority_file}"
        )
    configured = authority.get("reports")
    if not isinstance(configured, list) or not configured:
        raise ValueError("validation aggregate authority has no report rows")

    matrix = {key: 0 for key in MATRIX_KEYS}
    rows: list[dict[str, object]] = []
    report_ids: set[str] = set()
    paths: set[Path] = set()
    units: set[str] = set()
    method_digests: set[str] = set()
    finished: list[str] = []
    for configured_row in configured:
        if not isinstance(configured_row, dict):
            raise ValueError("validation aggregate report row must be a table")
        report_id = str(configured_row.get("id", ""))
        if not report_id or report_id in report_ids:
            raise ValueError(f"duplicate or empty aggregate report id: {report_id!r}")
        report_ids.add(report_id)
        path = _managed_path(root, configured_row.get("path"))
        if path in paths:
            raise ValueError(f"validation aggregate repeats report path: {path}")
        paths.add(path)
        report = json.loads(path.read_text(encoding="utf-8"))
        if (
            not isinstance(report, dict)
            or report.get("schema_version") != HASH_REPORT_SCHEMA
        ):
            raise ValueError(f"unsupported validation report: {path}")
        if report.get("state") != "measured-complete":
            raise ValueError(f"validation report is not complete: {path}")
        confusion = report.get("confusion_matrix")
        if not isinstance(confusion, dict):
            raise ValueError(f"validation report has no confusion matrix: {path}")
        unit = str(confusion.get("unit", ""))
        units.add(unit)
        counts = {key: int(confusion[key]) for key in MATRIX_KEYS}
        for key, value in counts.items():
            if value < 0:
                raise ValueError(f"negative confusion count in {path}: {key}")
            matrix[key] += value
        method = report.get("method_authority")
        if not isinstance(method, dict) or not method.get("sha256"):
            raise ValueError(f"validation report has no method digest: {path}")
        method_digests.add(str(method["sha256"]))
        finished_at = str(report.get("finished_at", ""))
        if finished_at:
            finished.append(finished_at)
        rows.append(
            {
                "id": report_id,
                "validation_id": str(report.get("validation_id", "")),
                "run_id": str(report.get("run_id", "")),
                "path": str(path.relative_to(root)),
                "sha256": _sha256(path),
                "confusion_matrix": {"unit": unit, **counts},
                "rates": _rates(counts),
            }
        )
    if len(units) != 1 or "" in units:
        raise ValueError(f"validation reports use incompatible decision units: {units}")
    if len(method_digests) != 1:
        raise ValueError("validation reports use different hash-method authorities")

    expected_reports = int(authority.get("expected_reports", len(rows)))
    if len(rows) != expected_reports:
        raise ValueError(
            f"aggregate resolves {len(rows)} reports; expected {expected_reports}"
        )
    return {
        "schema_version": REPORT_SCHEMA,
        "id": str(authority.get("id", "")),
        "state": "measured-complete",
        "evidence_cutoff": max(finished) if finished else None,
        "authority_path": str(authority_file.relative_to(root)),
        "authority_sha256": _sha256(authority_file),
        "method_authority_sha256": next(iter(method_digests)),
        "report_count": len(rows),
        "reports": rows,
        "confusion_matrix": {"unit": next(iter(units)), **matrix},
        "rates": _rates(matrix),
    }


def write_validation_aggregate(
    project_root: str | Path,
    authority_path: str | Path = DEFAULT_AUTHORITY,
) -> dict[str, object]:
    root = Path(project_root).expanduser().resolve()
    authority_file = _managed_path(root, authority_path)
    authority = tomllib.loads(authority_file.read_text(encoding="utf-8"))
    output = _managed_path(root, authority.get("output"), must_exist=False)
    document = compile_validation_aggregate(root, authority_file.relative_to(root))
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        prefix=f".{output.name}-", suffix=".tmp", dir=output.parent
    )
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return {
        **document,
        "output": str(output.relative_to(root)),
        "sha256": _sha256(output),
    }
