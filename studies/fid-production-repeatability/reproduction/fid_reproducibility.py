"""Layered, order-independent comparison of exported FID signature ledgers.

This module deliberately stops at the evidence present in the current seven-field
JSONL export.  Tuple and full-row equality do not establish equivalence of native
FID relationships, record flags, scoring, or query decisions.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
from itertools import combinations
import json
from pathlib import Path
import re
from typing import Callable, Iterable, Mapping, Sequence, TypeVar

COMPARISON_SCHEMA = "fidb-signature-ledger-comparison/v1"
PROFILE_SCHEMA = "fidb-signature-ledger-profile/v1"
SIGNATURE_LEDGER_FIELDS = frozenset(
    {
        "language",
        "full_hash",
        "specific_hash",
        "specific_hash_additional_size",
        "code_unit_size",
        "name",
        "domain_path",
    }
)
COUNT_FIELDS = ("programs", "attempted", "added", "excluded")
CONTAINER_KINDS = ("fidb", "fidbf")
_HASH16 = re.compile(r"[0-9a-f]{16}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

Tuple5 = tuple[str, str, str, int, int]
FullRow = tuple[str, str, str, int, int, str, str]
T = TypeVar("T")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _frame(digest: "hashlib._Hash", payload: bytes) -> None:
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)


def _counter_digest(
    domain: str,
    counter: Mapping[T, int],
    render: Callable[[T], object],
    *,
    include_multiplicity: bool,
) -> str:
    """Hash sorted, length-framed values with an explicit domain separator."""

    encoded = sorted(
        (_canonical_json(render(value)), count) for value, count in counter.items()
    )
    digest = hashlib.sha256()
    _frame(digest, PROFILE_SCHEMA.encode("ascii"))
    _frame(digest, domain.encode("ascii"))
    digest.update(len(encoded).to_bytes(8, "big"))
    for payload, count in encoded:
        if type(count) is not int or count < 1:
            raise ValueError(f"invalid multiplicity in {domain}: {count!r}")
        _frame(digest, payload)
        if include_multiplicity:
            digest.update(count.to_bytes(8, "big"))
    return digest.hexdigest()


def _tuple_value(value: Tuple5) -> list[object]:
    return [value[0], value[1], value[2], value[3], value[4]]


def _row_value(value: FullRow) -> dict[str, object]:
    return {
        "language": value[0],
        "full_hash": value[1],
        "specific_hash": value[2],
        "specific_hash_additional_size": value[3],
        "code_unit_size": value[4],
        "name": value[5],
        "domain_path": value[6],
    }


def _validated_row(value: object, path: Path, line_number: int) -> FullRow:
    location = f"{path}:{line_number}"
    if not isinstance(value, dict) or set(value) != SIGNATURE_LEDGER_FIELDS:
        raise ValueError(f"signature fields differ at {location}")
    for field in ("language", "full_hash", "specific_hash", "name", "domain_path"):
        if not isinstance(value[field], str):
            raise ValueError(f"signature {field} is not text at {location}")
    if not value["language"]:
        raise ValueError(f"signature language is empty at {location}")
    for field in ("full_hash", "specific_hash"):
        if _HASH16.fullmatch(value[field]) is None:
            raise ValueError(
                f"signature {field} is not lowercase 64-bit hex at {location}"
            )
    for field in ("specific_hash_additional_size", "code_unit_size"):
        if type(value[field]) is not int or value[field] < 0:
            raise ValueError(
                f"signature {field} is not a non-negative integer at {location}"
            )
    return (
        value["language"],
        value["full_hash"],
        value["specific_hash"],
        value["specific_hash_additional_size"],
        value["code_unit_size"],
        value["name"],
        value["domain_path"],
    )


@dataclass(frozen=True)
class LedgerProfile:
    """Canonical counters and digests for one current-schema signature ledger."""

    path: Path
    file_sha256: str
    file_bytes: int
    records: int
    tuple_counts: Counter[Tuple5]
    full_row_counts: Counter[FullRow]
    tuple_set_sha256: str
    tuple_multiset_sha256: str
    full_row_multiset_sha256: str

    def summary(self) -> dict[str, object]:
        return {
            "schema_version": PROFILE_SCHEMA,
            "path": str(self.path),
            "ledger_file": {
                "sha256": self.file_sha256,
                "bytes": self.file_bytes,
            },
            "records": self.records,
            "tuple_set": {
                "sha256": self.tuple_set_sha256,
                "items": len(self.tuple_counts),
            },
            "tuple_multiset": {
                "sha256": self.tuple_multiset_sha256,
                "items": len(self.tuple_counts),
                "records": sum(self.tuple_counts.values()),
            },
            "full_row_multiset": {
                "sha256": self.full_row_multiset_sha256,
                "items": len(self.full_row_counts),
                "records": sum(self.full_row_counts.values()),
            },
        }


def profile_signature_ledger(path: str | Path) -> LedgerProfile:
    """Validate and profile one non-empty seven-field FID JSONL ledger."""

    supplied = Path(path).expanduser()
    if supplied.is_symlink():
        raise ValueError(f"signature ledger cannot be a symlink: {supplied}")
    ledger = supplied.resolve()
    if not ledger.is_file():
        raise ValueError(f"signature ledger is unavailable: {ledger}")
    tuple_counts: Counter[Tuple5] = Counter()
    full_row_counts: Counter[FullRow] = Counter()
    records = 0
    with ledger.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                raise ValueError(f"blank signature record at {ledger}:{line_number}")
            try:
                value = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"invalid signature JSON at {ledger}:{line_number}"
                ) from error
            row = _validated_row(value, ledger, line_number)
            full_row_counts[row] += 1
            tuple_counts[row[:5]] += 1
            records += 1
    if records == 0:
        raise ValueError(f"signature ledger is empty: {ledger}")
    return LedgerProfile(
        path=ledger,
        file_sha256=_sha256(ledger),
        file_bytes=ledger.stat().st_size,
        records=records,
        tuple_counts=tuple_counts,
        full_row_counts=full_row_counts,
        tuple_set_sha256=_counter_digest(
            "tuple5-set/v1", tuple_counts, _tuple_value, include_multiplicity=False
        ),
        tuple_multiset_sha256=_counter_digest(
            "tuple5-multiset/v1",
            tuple_counts,
            _tuple_value,
            include_multiplicity=True,
        ),
        full_row_multiset_sha256=_counter_digest(
            "full-row-multiset/v1",
            full_row_counts,
            _row_value,
            include_multiplicity=True,
        ),
    )


def _sorted_values(values: Iterable[T], render: Callable[[T], object]) -> list[T]:
    return sorted(values, key=lambda value: _canonical_json(render(value)))


def _pair_set(
    left: Mapping[T, int],
    right: Mapping[T, int],
    render: Callable[[T], object],
    sample_limit: int,
) -> dict[str, object]:
    left_values = set(left)
    right_values = set(right)
    intersection = len(left_values & right_values)
    union = len(left_values | right_values)
    left_only = _sorted_values(left_values - right_values, render)
    right_only = _sorted_values(right_values - left_values, render)
    return {
        "equal": left_values == right_values,
        "left_items": len(left_values),
        "right_items": len(right_values),
        "intersection_items": intersection,
        "union_items": union,
        "symmetric_difference_items": len(left_only) + len(right_only),
        "jaccard": intersection / union if union else 1.0,
        "left_only_sample": [render(value) for value in left_only[:sample_limit]],
        "right_only_sample": [render(value) for value in right_only[:sample_limit]],
        "samples_truncated": max(0, len(left_only) - sample_limit)
        + max(0, len(right_only) - sample_limit),
    }


def _pair_multiset(
    left: Mapping[T, int],
    right: Mapping[T, int],
    render: Callable[[T], object],
    sample_limit: int,
) -> dict[str, object]:
    values = set(left) | set(right)
    intersection = sum(min(left.get(value, 0), right.get(value, 0)) for value in values)
    union = sum(max(left.get(value, 0), right.get(value, 0)) for value in values)
    changed = _sorted_values(
        (value for value in values if left.get(value, 0) != right.get(value, 0)),
        render,
    )
    return {
        "equal": not changed,
        "left_records": sum(left.values()),
        "right_records": sum(right.values()),
        "intersection_records": intersection,
        "union_records": union,
        "symmetric_difference_records": union - intersection,
        "jaccard": intersection / union if union else 1.0,
        "difference_items": len(changed),
        "difference_sample": [
            {
                "value": render(value),
                "left_count": left.get(value, 0),
                "right_count": right.get(value, 0),
                "delta": right.get(value, 0) - left.get(value, 0),
            }
            for value in changed[:sample_limit]
        ],
        "samples_truncated": max(0, len(changed) - sample_limit),
    }


def _integer(value: object, label: str) -> int:
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def _counts(document: Mapping[str, object], source: Path) -> dict[str, int] | None:
    nested = document.get("counts")
    if isinstance(nested, Mapping):
        if not any(field in nested for field in COUNT_FIELDS):
            return None
        if not all(field in nested for field in COUNT_FIELDS):
            raise ValueError(f"result counts are incomplete: {source}")
        return {
            field: _integer(nested[field], f"result count {field}")
            for field in COUNT_FIELDS
        }
    prefixed = {field: document.get(f"fid_{field}") for field in COUNT_FIELDS}
    if any(value is not None for value in prefixed.values()):
        if any(value is None for value in prefixed.values()):
            raise ValueError(f"prefixed result counts are incomplete: {source}")
        return {
            field: _integer(value, f"result count fid_{field}")
            for field, value in prefixed.items()
        }
    direct = {field: document.get(field) for field in COUNT_FIELDS}
    if any(value is not None for value in direct.values()):
        if any(value is None for value in direct.values()):
            raise ValueError(f"direct result counts are incomplete: {source}")
        return {
            field: _integer(value, f"result count {field}")
            for field, value in direct.items()
        }
    return None


def _artifact_record(
    value: object, source: Path, kind: str
) -> dict[str, object] | None:
    if not isinstance(value, Mapping):
        return None
    sha256 = value.get("sha256")
    if sha256 is None:
        return None
    if not isinstance(sha256, str) or _SHA256.fullmatch(sha256) is None:
        raise ValueError(f"result {kind} SHA-256 is invalid: {source}")
    size = value.get("bytes")
    return {
        "sha256": sha256,
        "bytes": _integer(size, f"result {kind} bytes") if size is not None else None,
    }


def _containers(
    document: Mapping[str, object], source: Path
) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    artifacts = document.get("artifacts")
    if isinstance(artifacts, Mapping):
        for kind in CONTAINER_KINDS:
            record = _artifact_record(artifacts.get(kind), source, kind)
            if record is not None:
                result[kind] = record
    for kind in CONTAINER_KINDS:
        if kind in result:
            continue
        nested = _artifact_record(document.get(kind), source, kind)
        if nested is not None:
            result[kind] = nested
            continue
        sha256 = document.get(f"{kind}_sha256")
        if sha256 is None:
            continue
        if not isinstance(sha256, str) or _SHA256.fullmatch(sha256) is None:
            raise ValueError(f"result {kind} SHA-256 is invalid: {source}")
        size = document.get(f"{kind}_bytes")
        result[kind] = {
            "sha256": sha256,
            "bytes": (
                _integer(size, f"result {kind} bytes") if size is not None else None
            ),
        }
    return result


def _signature_ledger_identity(
    document: Mapping[str, object], source: Path
) -> dict[str, object] | None:
    """Extract the declared signature-ledger identity from oracle evidence."""

    candidates: list[dict[str, object]] = []
    artifacts = document.get("artifacts")
    if isinstance(artifacts, Mapping):
        record = _artifact_record(artifacts.get("signatures"), source, "signatures")
        if record is not None:
            candidates.append(record)

    sha256 = document.get("signatures_sha256")
    if sha256 is not None:
        if not isinstance(sha256, str) or _SHA256.fullmatch(sha256) is None:
            raise ValueError(f"result signatures SHA-256 is invalid: {source}")
        size = document.get("signatures_bytes")
        candidates.append(
            {
                "sha256": sha256,
                "bytes": (
                    _integer(size, "result signatures bytes")
                    if size is not None
                    else None
                ),
            }
        )

    if not candidates:
        return None
    first = candidates[0]
    for candidate in candidates[1:]:
        if candidate["sha256"] != first["sha256"]:
            raise ValueError(f"result signatures identities disagree: {source}")
        if (
            candidate.get("bytes") is not None
            and first.get("bytes") is not None
            and candidate["bytes"] != first["bytes"]
        ):
            raise ValueError(f"result signatures sizes disagree: {source}")
        if first.get("bytes") is None:
            first["bytes"] = candidate.get("bytes")

    signature_counts = document.get("signature_counts")
    records = None
    if isinstance(signature_counts, Mapping) and "records" in signature_counts:
        records = _integer(signature_counts["records"], "result signature record count")
    return {**first, "records": records}


def load_result_evidence(path: str | Path) -> dict[str, object]:
    """Load optional count/container evidence from a result JSON or its directory."""

    supplied = Path(path).expanduser()
    if supplied.is_symlink():
        raise ValueError(f"result JSON cannot be a symlink: {supplied}")
    source = supplied.resolve()
    if source.is_dir():
        candidates = (source / "result.json", source / "artifacts/cell-seal.json")
        matches = [candidate for candidate in candidates if candidate.is_file()]
        if not matches:
            raise ValueError(f"result directory has no supported JSON: {source}")
        source = matches[0]
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"result JSON is unavailable: {source}")
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"result JSON is invalid: {source}") from error
    if not isinstance(document, dict):
        raise ValueError(f"result JSON is not an object: {source}")
    return {
        "source": str(source),
        "counts": _counts(document, source),
        "containers": _containers(document, source),
        "signature_ledger": _signature_ledger_identity(document, source),
    }


def _verify_result_binding(
    profile: LedgerProfile,
    evidence: Mapping[str, object] | None,
    label: str,
) -> None:
    if evidence is None:
        return
    identity = evidence.get("signature_ledger")
    source = evidence.get("source", "result evidence")
    if not isinstance(identity, Mapping):
        raise ValueError(f"{label} result does not bind its signature ledger: {source}")
    if identity.get("sha256") != profile.file_sha256:
        raise ValueError(f"{label} result signature SHA-256 mismatch: {source}")
    size = identity.get("bytes")
    if size is not None and size != profile.file_bytes:
        raise ValueError(f"{label} result signature size mismatch: {source}")
    records = identity.get("records")
    if records is not None and records != profile.records:
        raise ValueError(f"{label} result signature record-count mismatch: {source}")


def _pair_counts(
    left: Mapping[str, object] | None, right: Mapping[str, object] | None
) -> dict[str, object]:
    left_counts = left.get("counts") if left is not None else None
    right_counts = right.get("counts") if right is not None else None
    if not isinstance(left_counts, Mapping) or not isinstance(right_counts, Mapping):
        return {"comparable": False, "equal": None}
    return {
        "comparable": True,
        "equal": left_counts == right_counts,
        "left": dict(left_counts),
        "right": dict(right_counts),
        "delta": {
            field: int(right_counts[field]) - int(left_counts[field])
            for field in COUNT_FIELDS
        },
    }


def _pair_containers(
    left: Mapping[str, object] | None, right: Mapping[str, object] | None
) -> dict[str, object]:
    result: dict[str, object] = {}
    left_containers = left.get("containers") if left is not None else None
    right_containers = right.get("containers") if right is not None else None
    for kind in CONTAINER_KINDS:
        first = (
            left_containers.get(kind) if isinstance(left_containers, Mapping) else None
        )
        second = (
            right_containers.get(kind)
            if isinstance(right_containers, Mapping)
            else None
        )
        if not isinstance(first, Mapping) or not isinstance(second, Mapping):
            result[kind] = {"comparable": False, "equal": None}
            continue
        sizes_equal = (
            first.get("bytes") == second.get("bytes")
            if first.get("bytes") is not None and second.get("bytes") is not None
            else True
        )
        result[kind] = {
            "comparable": True,
            "equal": first.get("sha256") == second.get("sha256") and sizes_equal,
            "left": dict(first),
            "right": dict(second),
        }
    return result


def compare_profiles(
    left: LedgerProfile,
    right: LedgerProfile,
    *,
    left_label: str = "left",
    right_label: str = "right",
    left_evidence: Mapping[str, object] | None = None,
    right_evidence: Mapping[str, object] | None = None,
    sample_limit: int = 20,
) -> dict[str, object]:
    """Compare two profiles without collapsing distinct evidence layers."""

    if type(sample_limit) is not int or sample_limit < 0:
        raise ValueError("sample limit must be a non-negative integer")
    return {
        "left": left_label,
        "right": right_label,
        "tuple_set": _pair_set(
            left.tuple_counts, right.tuple_counts, _tuple_value, sample_limit
        ),
        "tuple_multiset": _pair_multiset(
            left.tuple_counts, right.tuple_counts, _tuple_value, sample_limit
        ),
        "full_row_multiset": _pair_multiset(
            left.full_row_counts,
            right.full_row_counts,
            _row_value,
            sample_limit,
        ),
        "ledger_file_bytes": {
            "equal": left.file_sha256 == right.file_sha256
            and left.file_bytes == right.file_bytes,
            "left": {"sha256": left.file_sha256, "bytes": left.file_bytes},
            "right": {"sha256": right.file_sha256, "bytes": right.file_bytes},
        },
        "counts": _pair_counts(left_evidence, right_evidence),
        "containers": _pair_containers(left_evidence, right_evidence),
    }


def _all_set(
    counters: Sequence[Mapping[T, int]],
    labels: Sequence[str],
    render: Callable[[T], object],
    sample_limit: int,
) -> dict[str, object]:
    sets = [set(counter) for counter in counters]
    common = set.intersection(*sets)
    union = set.union(*sets)
    varying = _sorted_values(union - common, render)
    return {
        "equal": all(values == sets[0] for values in sets[1:]),
        "intersection_items": len(common),
        "union_items": len(union),
        "varying_items": len(varying),
        "jaccard": len(common) / len(union) if union else 1.0,
        "variation_sample": [
            {
                "value": render(value),
                "present_runs": [
                    label for label, values in zip(labels, sets) if value in values
                ],
            }
            for value in varying[:sample_limit]
        ],
        "samples_truncated": max(0, len(varying) - sample_limit),
    }


def _all_multiset(
    counters: Sequence[Mapping[T, int]],
    labels: Sequence[str],
    render: Callable[[T], object],
    sample_limit: int,
) -> dict[str, object]:
    values = set().union(*(set(counter) for counter in counters))
    intersection = sum(
        min(counter.get(value, 0) for counter in counters) for value in values
    )
    union = sum(max(counter.get(value, 0) for counter in counters) for value in values)
    varying = _sorted_values(
        (
            value
            for value in values
            if len({counter.get(value, 0) for counter in counters}) != 1
        ),
        render,
    )
    return {
        "equal": not varying,
        "intersection_records": intersection,
        "union_records": union,
        "varying_records": union - intersection,
        "jaccard": intersection / union if union else 1.0,
        "variation_items": len(varying),
        "variation_sample": [
            {
                "value": render(value),
                "counts": [
                    {"run": label, "count": counter.get(value, 0)}
                    for label, counter in zip(labels, counters)
                ],
            }
            for value in varying[:sample_limit]
        ],
        "samples_truncated": max(0, len(varying) - sample_limit),
    }


def _all_counts(
    evidences: Sequence[Mapping[str, object] | None], labels: Sequence[str]
) -> dict[str, object]:
    counts = [
        evidence.get("counts") if evidence is not None else None
        for evidence in evidences
    ]
    if not all(isinstance(value, Mapping) for value in counts):
        return {"comparable": False, "equal": None}
    return {
        "comparable": True,
        "equal": all(value == counts[0] for value in counts[1:]),
        "runs": [
            {"run": label, "counts": dict(value)}
            for label, value in zip(labels, counts)
        ],
    }


def _all_containers(
    evidences: Sequence[Mapping[str, object] | None], labels: Sequence[str]
) -> dict[str, object]:
    result: dict[str, object] = {}
    for kind in CONTAINER_KINDS:
        records = []
        for evidence in evidences:
            containers = evidence.get("containers") if evidence is not None else None
            records.append(
                containers.get(kind) if isinstance(containers, Mapping) else None
            )
        if not all(isinstance(record, Mapping) for record in records):
            result[kind] = {"comparable": False, "equal": None}
            continue
        hashes = [record.get("sha256") for record in records]
        sizes = [record.get("bytes") for record in records]
        sizes_equal = (
            all(size == sizes[0] for size in sizes[1:])
            if all(size is not None for size in sizes)
            else True
        )
        result[kind] = {
            "comparable": True,
            "equal": all(value == hashes[0] for value in hashes[1:]) and sizes_equal,
            "runs": [
                {"run": label, **dict(record)} for label, record in zip(labels, records)
            ],
        }
    return result


def compare_signature_ledgers(
    ledgers: Sequence[str | Path],
    *,
    labels: Sequence[str] | None = None,
    result_evidence: Sequence[Mapping[str, object] | None] | None = None,
    sample_limit: int = 20,
) -> dict[str, object]:
    """Profile two or more ledgers and report pairwise and all-run metrics."""

    if len(ledgers) < 2:
        raise ValueError("at least two signature ledgers are required")
    if type(sample_limit) is not int or sample_limit < 0:
        raise ValueError("sample limit must be a non-negative integer")
    profiles = [profile_signature_ledger(path) for path in ledgers]
    selected_labels = (
        list(labels)
        if labels is not None
        else [f"run-{index:02d}" for index in range(1, len(profiles) + 1)]
    )
    if len(selected_labels) != len(profiles):
        raise ValueError("labels must have the same length as ledgers")
    if any(not isinstance(label, str) or not label for label in selected_labels):
        raise ValueError("labels must be non-empty text")
    if len(set(selected_labels)) != len(selected_labels):
        raise ValueError("labels must be unique")
    evidences = (
        list(result_evidence)
        if result_evidence is not None
        else [None for _profile in profiles]
    )
    if len(evidences) != len(profiles):
        raise ValueError("result evidence must have the same length as ledgers")
    for profile, evidence, label in zip(profiles, evidences, selected_labels):
        _verify_result_binding(profile, evidence, label)

    pair_reports = []
    for left_index, right_index in combinations(range(len(profiles)), 2):
        pair_reports.append(
            compare_profiles(
                profiles[left_index],
                profiles[right_index],
                left_label=selected_labels[left_index],
                right_label=selected_labels[right_index],
                left_evidence=evidences[left_index],
                right_evidence=evidences[right_index],
                sample_limit=sample_limit,
            )
        )
    return {
        "schema_version": COMPARISON_SCHEMA,
        "runs": [
            {
                "label": label,
                **profile.summary(),
                "result_evidence": evidence,
            }
            for label, profile, evidence in zip(selected_labels, profiles, evidences)
        ],
        "pairs": pair_reports,
        "all_runs": {
            "runs": len(profiles),
            "tuple_set": _all_set(
                [profile.tuple_counts for profile in profiles],
                selected_labels,
                _tuple_value,
                sample_limit,
            ),
            "tuple_multiset": _all_multiset(
                [profile.tuple_counts for profile in profiles],
                selected_labels,
                _tuple_value,
                sample_limit,
            ),
            "full_row_multiset": _all_multiset(
                [profile.full_row_counts for profile in profiles],
                selected_labels,
                _row_value,
                sample_limit,
            ),
            "counts": _all_counts(evidences, selected_labels),
            "containers": _all_containers(evidences, selected_labels),
        },
        "scope": {
            "relationship_complete": False,
            "native_query_equivalence": False,
            "note": (
                "Current seven-field ledgers omit native FID relationships, "
                "record flags, and query decisions."
            ),
        },
    }
