"""Fail-closed worker resolution for the bounded C10 BSim campaign."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tomllib
from typing import Any, Mapping, Sequence

PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
DISPATCH_SCHEMA = "fidb-bsim-workload-dispatch/v1"
QUALIFICATION_SCHEMA = "fidb-bsim-c10-stratum-qualification/v1"
CANARY_SCHEMA = "fidb-bsim-c10-h2-canary-result/v1"
RECEIPT_SCHEMA = "fidb-bsim-c10-worker-resolution/v2"
EXPECTED_BENCHMARKS = (
    "small-single-program-startup-dominated",
    "medium-26-program-libssh2-proxy",
    "large-openssl-1100-plus-programs",
)
EXPECTED_STRATA = (
    ("c10-openssl", "openssl", "3.5.8", 1107, 1139),
    ("c10-sqlite", "sqlite", "3.53.4", 1, 1),
    ("c10-xz", "xz", "5.8.3", 79, 81),
    ("c10-zstd", "zstd", "1.5.7", 34, 34),
    ("c10-pcre2", "pcre2", "10.48", 31, 31),
    ("c10-lz4", "lz4", "1.10.0", 5, 5),
    ("c10-gettext", "gettext", "1.0", 88, 107),
    ("c10-nghttp2", "nghttp2", "1.70.0", 26, 26),
    ("c10-readline", "readline", "8.3", 43, 43),
    ("c10-gmp", "gmp", "6.3.0", 516, 530),
)


@dataclass(frozen=True)
class HardwareSnapshot:
    logical_cpus: int
    physical_cores: int
    memory_available_bytes: int
    disk_free_bytes: int
    load1: float
    cpu_temperature_c: float | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def source_cell_list_sha256(source_cell_ids: Sequence[str]) -> str:
    if not source_cell_ids or any(
        not isinstance(item, str) or not item for item in source_cell_ids
    ):
        raise ValueError("source-cell list must contain non-empty strings")
    return canonical_sha256(list(source_cell_ids))


def _table(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a table/object")
    return value


def _list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _nonnegative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{label} must be finite")
    return result


def _sha(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _path_within(project_root: Path, value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty path")
    candidate = Path(value)
    path = (
        candidate if candidate.is_absolute() else project_root / candidate
    ).resolve()
    try:
        path.relative_to(project_root.resolve())
    except ValueError as error:
        raise ValueError(f"{label} escapes the project root") from error
    if not path.is_file():
        raise ValueError(f"{label} is not a file: {value}")
    return path


def _verified_reference(
    project_root: Path, reference: Mapping[str, Any], label: str
) -> tuple[Path, str]:
    path = _path_within(project_root, reference.get("path"), f"{label} path")
    expected = _sha(reference.get("sha256"), f"{label} digest")
    if sha256_file(path) != expected:
        raise ValueError(f"{label} digest mismatch")
    return path, expected


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid {label}: {path}") from error
    return dict(_table(value, label))


def _load_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"invalid {label}: {path}") from error
    return dict(_table(value, label))


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"{label} is not ISO-8601") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{label} must include a UTC offset")
    return parsed.astimezone(UTC)


def _ten_worker_cohort(
    document: Mapping[str, Any], expected_cells: int, label: str
) -> Mapping[str, Any]:
    if document.get("semantics_equal_across_cohorts") is not True:
        raise ValueError(f"{label} does not prove semantic equality")
    if document.get("cells") != expected_cells:
        raise ValueError(f"{label} cell count differs from dispatch")
    cohorts = [
        _table(row, f"{label} cohort")
        for row in _list(document.get("cohorts"), f"{label} cohorts")
    ]
    matches = [row for row in cohorts if row.get("workers") == 10]
    if len(matches) != 1:
        raise ValueError(f"{label} must contain exactly one 10-worker cohort")
    cohort = matches[0]
    if cohort.get("completed") != expected_cells or cohort.get("failed") != 0:
        raise ValueError(
            f"{label} 10-worker cohort did not pass {expected_cells}/{expected_cells}"
        )
    resources = _table(cohort.get("resources"), f"{label} 10-worker resources")
    _positive_int(resources.get("peak_matching_rss_bytes"), f"{label} peak RSS")
    return cohort


def validate_dispatch(
    project_root: Path, dispatch: Mapping[str, Any]
) -> dict[str, Any]:
    """Validate dispatch authority and every pinned diagnostic; return normalized data."""

    if dispatch.get("schema_version") != DISPATCH_SCHEMA:
        raise ValueError("unsupported C10 workload-dispatch schema")
    if dispatch.get("unknown_workload_action") != "block":
        raise ValueError("dispatch must block unknown workload classes")
    if dispatch.get("mixed_chunk_action") != "block":
        raise ValueError("dispatch must block mixed chunks")
    decision = _table(dispatch.get("decision"), "dispatch decision")
    if decision.get("outer_workers") != 10 or decision.get("hard_max_workers") != 10:
        raise ValueError("dispatch must select and hard-cap ten workers")

    limits = _table(dispatch.get("limits"), "dispatch limits")
    required_positive = (
        "reserve_logical_cpus",
        "reserve_memory_gib",
        "minimum_worker_rss_mib",
        "minimum_free_disk_gib",
    )
    normalized_limits: dict[str, Any] = {}
    for key in required_positive:
        normalized_limits[key] = _positive_int(limits.get(key), f"dispatch {key}")
    normalized_limits["observed_rss_safety_factor"] = _number(
        limits.get("observed_rss_safety_factor"), "dispatch RSS safety factor"
    )
    normalized_limits["maximum_load_per_logical_cpu"] = _number(
        limits.get("maximum_load_per_logical_cpu"), "dispatch load threshold"
    )
    normalized_limits["maximum_start_temperature_c"] = _number(
        limits.get("maximum_start_temperature_c"), "dispatch temperature threshold"
    )
    max_age = _positive_int(
        limits.get("resolution_max_age_seconds"), "dispatch resolution maximum age"
    )
    if max_age > 300:
        raise ValueError("dispatch resolution maximum age exceeds 300 seconds")
    normalized_limits["resolution_max_age_seconds"] = max_age
    if limits.get("require_temperature_sensor") is not True:
        raise ValueError("dispatch must require a temperature sensor")
    normalized_limits["require_temperature_sensor"] = True
    if limits.get("max_active_chunks") != 1:
        raise ValueError("dispatch must allow at most one active chunk")

    benchmarks = [
        _table(row, "dispatch benchmark")
        for row in _list(dispatch.get("benchmark"), "dispatch benchmarks")
    ]
    if tuple(row.get("id") for row in benchmarks) != EXPECTED_BENCHMARKS:
        raise ValueError(
            "dispatch must bind the three reviewed benchmark classes in order"
        )
    observed_rss_per_worker: list[int] = []
    for index, row in enumerate(benchmarks):
        label = f"dispatch benchmark {row.get('id')}"
        if row.get("required_passing_workers") != 10:
            raise ValueError(f"{label} does not require ten workers")
        required_cells = _positive_int(
            row.get("required_completed_cells"), f"{label} cells"
        )
        policy_path, _ = _verified_reference(
            project_root,
            {"path": row.get("policy"), "sha256": row.get("policy_sha256")},
            f"{label} policy",
        )
        result_path, result_sha = _verified_reference(
            project_root,
            {"path": row.get("result"), "sha256": row.get("result_sha256")},
            f"{label} result",
        )
        policy = _load_toml(policy_path, f"{label} policy")
        if policy.get("schema_version") != "fidb-bsim-worker-scaling-policy/v1":
            raise ValueError(f"{label} has unsupported policy schema")
        workload = _table(policy.get("workload"), f"{label} policy workload")
        if workload.get("id") != row.get("id"):
            raise ValueError(f"{label} policy workload does not match")
        policy_benchmark = _table(policy.get("benchmark"), f"{label} policy benchmark")
        policy_result = _path_within(
            project_root, policy_benchmark.get("result"), f"{label} policy result"
        )
        if (
            policy_result != result_path
            or policy_benchmark.get("result_sha256") != result_sha
        ):
            raise ValueError(f"{label} policy/result binding differs from dispatch")
        if policy_benchmark.get("cells") != required_cells:
            raise ValueError(f"{label} policy cell count differs from dispatch")
        result = _load_json(result_path, f"{label} result")
        cohort = _ten_worker_cohort(result, required_cells, label)
        peak_rss = _positive_int(
            _table(cohort["resources"], f"{label} resources").get(
                "peak_matching_rss_bytes"
            ),
            f"{label} peak RSS",
        )
        observed_rss_per_worker.append(math.ceil(peak_rss / 10))

        if index == 2:
            if row.get("rejected_workers") != 32:
                raise ValueError("large dispatch evidence must reject 32 workers")
            if (
                _table(policy.get("limits"), "large policy limits").get(
                    "hard_max_workers"
                )
                != 10
            ):
                raise ValueError("large OpenSSL policy ceiling must be ten")
            rejected = [
                _table(item, "large rejected cohort")
                for item in _list(
                    result.get("rejected_cohorts"), "large rejected cohorts"
                )
                if isinstance(item, dict) and item.get("workers") == 32
            ]
            if len(rejected) != 1:
                raise ValueError(
                    "large evidence must contain one rejected 32-worker cohort"
                )
            rejected_row = rejected[0]
            if (
                rejected_row.get("completed") != 6
                or rejected_row.get("failed") != 26
                or rejected_row.get("common_passing_cell_semantics_equal_to_10_workers")
                is not True
            ):
                raise ValueError(
                    "large evidence does not prove the reviewed 32-worker rejection"
                )

    strata = [
        dict(_table(row, "dispatch stratum"))
        for row in _list(dispatch.get("stratum"), "dispatch strata")
    ]
    if len(strata) != 10:
        raise ValueError("dispatch must define exactly ten C10 strata")
    ids: set[str] = set()
    libraries: set[str] = set()
    for expected_rank, stratum in enumerate(strata, start=1):
        stratum_id = stratum.get("id")
        library_id = stratum.get("library_id")
        if not isinstance(stratum_id, str) or not stratum_id or stratum_id in ids:
            raise ValueError("dispatch contains an invalid or duplicate stratum id")
        if not isinstance(library_id, str) or not library_id or library_id in libraries:
            raise ValueError("dispatch contains an invalid or duplicate library id")
        if stratum.get("rank") != expected_rank:
            raise ValueError("dispatch stratum order/rank is invalid")
        if (
            not isinstance(stratum.get("library_version"), str)
            or not stratum["library_version"]
        ):
            raise ValueError("dispatch stratum has no exact library version")
        minimum = _positive_int(
            stratum.get("minimum_programs_per_cell"), "stratum minimum programs"
        )
        maximum = _positive_int(
            stratum.get("maximum_programs_per_cell"), "stratum maximum programs"
        )
        if minimum > maximum:
            raise ValueError("dispatch stratum program range is inverted")
        if stratum.get("qualification") != "fresh-successor-path-h2-canary-required":
            raise ValueError("dispatch stratum does not require fresh H2 qualification")
        expected = EXPECTED_STRATA[expected_rank - 1]
        actual = (stratum_id, library_id, stratum["library_version"], minimum, maximum)
        if actual != expected:
            raise ValueError(
                "dispatch stratum differs from the frozen C10 workload map"
            )
        ids.add(stratum_id)
        libraries.add(library_id)

    return {
        "limits": normalized_limits,
        "strata": strata,
        "strata_by_id": {row["id"]: row for row in strata},
        "observed_peak_rss_per_worker_bytes": max(observed_rss_per_worker),
    }


def validate_manifest_chunk(
    manifest: Mapping[str, Any], chunk_id: str, dispatch_info: Mapping[str, Any]
) -> dict[str, Any]:
    """Return a normalized exact C10 chunk after identity/range checks."""

    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise ValueError("unsupported C10 materialized-work-plan schema")
    chunks = _table(manifest.get("chunks"), "manifest chunks")
    seen: dict[str, tuple[str, Mapping[str, Any]]] = {}
    for kind, key in (("canary", "canary_chunks"), ("production", "production_chunks")):
        for raw in _list(chunks.get(key), f"manifest {key}"):
            row = _table(raw, f"manifest {kind} chunk")
            identifier = row.get("chunk_id")
            if not isinstance(identifier, str) or not identifier:
                raise ValueError("manifest chunk has no identifier")
            if identifier in seen:
                raise ValueError(f"manifest contains duplicate chunk id: {identifier}")
            seen[identifier] = (kind, row)
    if chunk_id not in seen:
        raise ValueError(f"chunk is not an exact manifest member: {chunk_id}")
    kind, chunk = seen[chunk_id]
    if chunk.get("kind") != kind:
        raise ValueError("chunk kind disagrees with its manifest collection")

    source_ids = _list(chunk.get("source_cell_ids"), "chunk source_cell_ids")
    if not source_ids or any(
        not isinstance(item, str) or not item for item in source_ids
    ):
        raise ValueError("chunk source_cell_ids are invalid")
    if len(source_ids) != len(set(source_ids)):
        raise ValueError("chunk contains duplicate source cells")
    if chunk.get("cell_count") != len(source_ids):
        raise ValueError("chunk cell count does not match source-cell list")
    if kind == "canary" and len(source_ids) != 1:
        raise ValueError("C10 canary chunks must contain exactly one cell")
    if kind == "canary" and chunk.get("requires_h2_round_trip") is not True:
        raise ValueError("C10 canary chunk must require an H2 round trip")

    items: dict[str, Mapping[str, Any]] = {}
    for raw in _list(manifest.get("work_items"), "manifest work_items"):
        item = _table(raw, "manifest work item")
        identifier = item.get("source_cell_id")
        if not isinstance(identifier, str) or not identifier or identifier in items:
            raise ValueError(
                "manifest has an invalid or duplicate work-item source cell"
            )
        items[identifier] = item
    if any(identifier not in items for identifier in source_ids):
        raise ValueError("chunk references a source cell absent from work_items")

    library_id = chunk.get("library_id")
    stratum_id = chunk.get("workload_stratum_id")
    strata = _table(dispatch_info.get("strata_by_id"), "validated dispatch strata")
    if stratum_id not in strata:
        raise ValueError("chunk uses an unknown workload stratum")
    stratum = _table(strata[stratum_id], "selected dispatch stratum")
    if library_id != stratum.get("library_id"):
        raise ValueError("chunk library does not match its exact workload stratum")
    version = stratum["library_version"]
    minimum = stratum["minimum_programs_per_cell"]
    maximum = stratum["maximum_programs_per_cell"]
    if chunk.get("library_version") != version:
        raise ValueError(
            "chunk library version does not match its exact workload stratum"
        )
    chunk_minimum = _positive_int(
        chunk.get("program_count_min"), "chunk minimum programs"
    )
    chunk_maximum = _positive_int(
        chunk.get("program_count_max"), "chunk maximum programs"
    )
    if not minimum <= chunk_minimum <= chunk_maximum <= maximum:
        raise ValueError(
            "chunk program-count range is outside its exact workload stratum"
        )
    item_program_counts: list[int] = []
    for source_id in source_ids:
        item = items[source_id]
        if (
            item.get("library_id") != library_id
            or item.get("library_version") != version
            or item.get("workload_stratum_id") != stratum_id
        ):
            raise ValueError("chunk is mixed or a work item has stale stratum identity")
        programs = _positive_int(item.get("program_count"), "work-item program_count")
        if not minimum <= programs <= maximum:
            raise ValueError(
                "work-item program_count is outside its exact workload stratum"
            )
        item_program_counts.append(programs)
    if (
        min(item_program_counts) != chunk_minimum
        or max(item_program_counts) != chunk_maximum
    ):
        raise ValueError("chunk program-count range does not match its work items")

    return {
        "chunk_id": chunk_id,
        "kind": kind,
        "cell_count": len(source_ids),
        "library_id": library_id,
        "library_version": version,
        "workload_stratum_id": stratum_id,
        "program_count_minimum": chunk_minimum,
        "program_count_maximum": chunk_maximum,
        "stratum_program_count_minimum": minimum,
        "stratum_program_count_maximum": maximum,
        "source_cell_ids": list(source_ids),
        "canonical_sha256": canonical_sha256(chunk),
        "source_cell_list_sha256": source_cell_list_sha256(source_ids),
    }


def validate_qualification(
    project_root: Path,
    qualification: Mapping[str, Any],
    *,
    bindings: Mapping[str, tuple[Path, str]],
    chunk: Mapping[str, Any],
) -> None:
    if qualification.get("schema_version") != QUALIFICATION_SCHEMA:
        raise ValueError("unsupported C10 stratum-qualification schema")
    if qualification.get("status") != "pass":
        raise ValueError("workload stratum is not qualified")
    for name in ("plan", "manifest", "dispatch"):
        reference = _table(qualification.get(name), f"qualification {name}")
        path, digest = _verified_reference(
            project_root, reference, f"qualification {name}"
        )
        if path != bindings[name][0] or digest != bindings[name][1]:
            raise ValueError(f"qualification does not bind the current {name}")
    for key in ("library_id", "library_version", "workload_stratum_id"):
        if qualification.get(key) != chunk.get(key):
            raise ValueError(f"qualification {key} does not match the chunk")

    canary = _table(qualification.get("canary_result"), "qualification canary_result")
    if (
        canary.get("status") != "pass"
        or canary.get("completed") is not True
        or canary.get("h2_round_trip") is not True
    ):
        raise ValueError("qualification does not record a completed passing H2 canary")
    result_path, _ = _verified_reference(
        project_root, canary, "qualification canary result"
    )
    result = _load_json(result_path, "H2 canary result")
    if result.get("schema_version") != CANARY_SCHEMA:
        raise ValueError("unsupported H2 canary-result schema")
    if (
        result.get("status") != "pass"
        or result.get("completed") is not True
        or result.get("h2_round_trip") is not True
    ):
        raise ValueError("referenced H2 canary result is not a completed pass")
    for key in ("library_id", "library_version", "workload_stratum_id"):
        if result.get(key) != chunk.get(key):
            raise ValueError(f"H2 canary result {key} does not match the chunk")


def temperature_from_sensors(document: Mapping[str, Any]) -> float | None:
    preferred: list[float] = []
    fallback: list[float] = []
    for chip_name, chip_value in document.items():
        if not isinstance(chip_value, dict):
            continue
        for feature_name, feature_value in chip_value.items():
            if not isinstance(feature_value, dict):
                continue
            for input_name, raw in feature_value.items():
                normalized_name = str(input_name).lower()
                if not normalized_name.startswith(
                    "temp"
                ) or not normalized_name.endswith("_input"):
                    continue
                try:
                    value = float(raw)
                except (TypeError, ValueError):
                    continue
                if not math.isfinite(value):
                    continue
                fallback.append(value)
                if (
                    "k10temp" in str(chip_name).lower()
                    and str(feature_name).lower() == "tctl"
                ):
                    preferred.append(value)
    values = preferred or fallback
    return max(values) if values else None


def physical_core_count(cpuinfo: Path = Path("/proc/cpuinfo")) -> int:
    pairs: set[tuple[str, str]] = set()
    current: dict[str, str] = {}
    for line in cpuinfo.read_text(encoding="utf-8").splitlines() + [""]:
        if not line:
            if "physical id" in current and "core id" in current:
                pairs.add((current["physical id"], current["core id"]))
            current = {}
        elif ":" in line:
            key, value = line.split(":", 1)
            current[key.strip()] = value.strip()
    logical = os.cpu_count() or 1
    return len(pairs) if pairs else max(1, logical // 2)


def memory_available_bytes(meminfo: Path = Path("/proc/meminfo")) -> int:
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("/proc/meminfo has no MemAvailable entry")


def live_hardware_snapshot(
    project_root: Path,
    *,
    sensors_executable: Path = Path("/usr/bin/sensors"),
) -> HardwareSnapshot:
    temperature: float | None = None
    try:
        if (
            sensors_executable != Path("/usr/bin/sensors")
            or sensors_executable.is_symlink()
            or not sensors_executable.is_file()
            or not os.access(sensors_executable, os.X_OK)
        ):
            raise OSError("exact sensors executable is unavailable")
        result = subprocess.run(
            [str(sensors_executable), "-j"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        document = json.loads(result.stdout)
        if isinstance(document, dict):
            temperature = temperature_from_sensors(document)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        temperature = None
    return HardwareSnapshot(
        logical_cpus=os.cpu_count() or 1,
        physical_cores=physical_core_count(),
        memory_available_bytes=memory_available_bytes(),
        disk_free_bytes=shutil.disk_usage(project_root).free,
        load1=os.getloadavg()[0],
        cpu_temperature_c=temperature,
    )


def resolve_worker_count(
    *,
    limits: Mapping[str, Any],
    observed_peak_rss_per_worker_bytes: int,
    hardware: HardwareSnapshot,
    chunk_cells: int,
    worker_cap: int = 10,
) -> dict[str, Any]:
    """Pure conservative hardware gate. A blocker always resolves to zero."""

    _positive_int(chunk_cells, "chunk_cells")
    _positive_int(worker_cap, "worker_cap")
    if worker_cap > 10:
        raise ValueError("worker cap exceeds the reviewed maximum of ten")
    _positive_int(observed_peak_rss_per_worker_bytes, "observed RSS per worker")
    reserve_memory = int(limits["reserve_memory_gib"]) * 1024**3
    minimum_worker_rss = int(limits["minimum_worker_rss_mib"]) * 1024**2
    safety_factor = _number(limits["observed_rss_safety_factor"], "RSS safety factor")
    if safety_factor < 1:
        raise ValueError("RSS safety factor must be at least one")
    budgeted_worker_rss = math.ceil(
        max(minimum_worker_rss, observed_peak_rss_per_worker_bytes) * safety_factor
    )
    cpu_limit = max(0, hardware.logical_cpus - int(limits["reserve_logical_cpus"]))
    memory_budget = hardware.memory_available_bytes - reserve_memory
    memory_limit = max(0, memory_budget // budgeted_worker_rss)
    blockers: list[str] = []
    if hardware.disk_free_bytes < int(limits["minimum_free_disk_gib"]) * 1024**3:
        blockers.append("free-disk-below-minimum")
    if hardware.load1 > hardware.logical_cpus * float(
        limits["maximum_load_per_logical_cpu"]
    ):
        blockers.append("load-above-start-threshold")
    if hardware.cpu_temperature_c is None:
        blockers.append("cpu-temperature-unavailable")
    elif hardware.cpu_temperature_c > float(limits["maximum_start_temperature_c"]):
        blockers.append("cpu-temperature-above-start-threshold")
    if cpu_limit < 1:
        blockers.append("logical-cpu-reserve-exhausted")
    if memory_limit < 1:
        blockers.append("available-memory-below-conservative-limit")
    resolved = min(worker_cap, chunk_cells, cpu_limit, memory_limit)
    if blockers:
        resolved = 0
    return {
        "status": "pass" if resolved > 0 else "blocked",
        "resolved_workers": resolved,
        "limits": {
            "benchmark_limit": 10,
            "hard_max_workers": 10,
            "chunk_kind_limit": worker_cap,
            "chunk_cells": chunk_cells,
            "cpu_limit": cpu_limit,
            "memory_limit": memory_limit,
        },
        "memory_model": {
            "observed_peak_rss_per_worker_bytes": observed_peak_rss_per_worker_bytes,
            "budgeted_rss_per_worker_bytes": budgeted_worker_rss,
            "reserve_memory_bytes": reserve_memory,
        },
        "hardware": hardware.as_dict(),
        "blockers": blockers,
    }


def build_resolution_receipt(
    *,
    now: datetime,
    max_age_seconds: int,
    references: Mapping[str, tuple[Path, str]],
    qualification_path: Path | None,
    qualification_sha256: str | None,
    chunk: Mapping[str, Any],
    resolution: Mapping[str, Any],
    project_root: Path,
) -> dict[str, Any]:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("receipt time must be timezone-aware")
    if not 0 < max_age_seconds <= 300:
        raise ValueError("receipt validity must be between one and 300 seconds")
    created = now.astimezone(UTC)
    valid_until = created + timedelta(seconds=max_age_seconds)

    def reference(name: str) -> dict[str, str]:
        path, digest = references[name]
        return {
            "path": str(path.relative_to(project_root.resolve())),
            "sha256": digest,
        }

    return {
        "schema_version": RECEIPT_SCHEMA,
        "status": resolution["status"],
        "created_at": created.isoformat(),
        "valid_until": valid_until.isoformat(),
        "plan": reference("plan"),
        "manifest": reference("manifest"),
        "dispatch": reference("dispatch"),
        "qualification": (
            {
                "path": str(
                    qualification_path.resolve().relative_to(project_root.resolve())
                ),
                "sha256": qualification_sha256,
            }
            if qualification_path is not None and qualification_sha256 is not None
            else None
        ),
        "chunk": dict(chunk),
        "stratum": {
            "id": chunk["workload_stratum_id"],
            "library_id": chunk["library_id"],
            "library_version": chunk["library_version"],
            "minimum_programs_per_cell": chunk["stratum_program_count_minimum"],
            "maximum_programs_per_cell": chunk["stratum_program_count_maximum"],
        },
        "resolved_workers": resolution["resolved_workers"],
        "limits": dict(resolution["limits"]),
        "memory_model": dict(resolution["memory_model"]),
        "live_snapshot": dict(resolution["hardware"]),
        "blockers": list(resolution["blockers"]),
    }


def _load_resolution_authority(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    chunk_id: str,
    qualification_path: Path | None,
) -> dict[str, Any]:
    """Load and verify the immutable inputs shared by issue and validation."""

    root = project_root.resolve()
    paths: dict[str, Path] = {
        "plan": _path_within(root, str(plan_path), "plan"),
        "manifest": _path_within(root, str(manifest_path), "manifest"),
    }
    if qualification_path is not None:
        paths["qualification"] = _path_within(
            root, str(qualification_path), "qualification"
        )
    plan = _load_toml(paths["plan"], "C10 generated plan")
    if plan.get("schema_version") != PLAN_SCHEMA:
        raise ValueError("unsupported generated C10 plan schema")
    plan_sha = sha256_file(paths["plan"])
    manifest = _load_json(paths["manifest"], "C10 materialized manifest")
    manifest_sha = sha256_file(paths["manifest"])
    manifest_plan = _table(manifest.get("plan"), "manifest plan binding")
    bound_plan, bound_plan_sha = _verified_reference(
        root, manifest_plan, "manifest plan"
    )
    if bound_plan != paths["plan"] or bound_plan_sha != plan_sha:
        raise ValueError("manifest does not bind the requested generated plan")

    plan_dispatch = _table(plan.get("dispatch"), "plan dispatch")
    dispatch_path, dispatch_sha = _verified_reference(
        root, plan_dispatch, "plan dispatch"
    )
    if "dispatch" in manifest:
        manifest_dispatch = _table(
            manifest.get("dispatch"), "manifest dispatch binding"
        )
        bound_dispatch, bound_dispatch_sha = _verified_reference(
            root, manifest_dispatch, "manifest dispatch"
        )
        if bound_dispatch != dispatch_path or bound_dispatch_sha != dispatch_sha:
            raise ValueError("manifest does not bind the current plan dispatch")
    dispatch = _load_toml(dispatch_path, "C10 workload dispatch")
    dispatch_info = validate_dispatch(root, dispatch)
    chunk = validate_manifest_chunk(manifest, chunk_id, dispatch_info)

    references = {
        "plan": (paths["plan"], plan_sha),
        "manifest": (paths["manifest"], manifest_sha),
        "dispatch": (dispatch_path, dispatch_sha),
    }
    qualification_sha: str | None = None
    if chunk["kind"] == "canary":
        if qualification_path is not None:
            raise ValueError(
                "canary worker resolution must not use a qualification receipt"
            )
    else:
        if qualification_path is None:
            raise ValueError(
                "production worker resolution requires a qualification receipt"
            )
        qualification = _load_json(paths["qualification"], "C10 stratum qualification")
        validate_qualification(root, qualification, bindings=references, chunk=chunk)
        qualification_sha = sha256_file(paths["qualification"])
    return {
        "root": root,
        "paths": paths,
        "plan": plan,
        "manifest": manifest,
        "dispatch": dispatch,
        "dispatch_info": dispatch_info,
        "chunk": chunk,
        "references": references,
        "qualification_sha256": qualification_sha,
    }


def resolve_from_files(
    *,
    project_root: Path,
    plan_path: Path,
    manifest_path: Path,
    chunk_id: str,
    qualification_path: Path | None,
    hardware: HardwareSnapshot | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify every authority binding and construct a short-lived v2 receipt."""

    authority = _load_resolution_authority(
        project_root=project_root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
    )
    root = authority["root"]
    paths = authority["paths"]
    dispatch_info = authority["dispatch_info"]
    chunk = authority["chunk"]
    references = authority["references"]
    sensors_executable = Path("/usr/bin/sensors")
    profile = authority["plan"].get("profile")
    if (
        hardware is None
        and isinstance(profile, Mapping)
        and "ghidra_execution_root" in profile
    ):
        if profile.get("hardware_sensors_executable") != str(sensors_executable):
            raise ValueError("sealed plan selects another hardware sensors executable")
        expected_sensors_sha256 = profile.get("hardware_sensors_executable_sha256")
        if (
            not isinstance(expected_sensors_sha256, str)
            or len(expected_sensors_sha256) != 64
            or sensors_executable.is_symlink()
            or not sensors_executable.is_file()
            or sha256_file(sensors_executable) != expected_sensors_sha256
        ):
            raise ValueError("sealed hardware sensors executable identity changed")
    snapshot = (
        hardware
        if hardware is not None
        else live_hardware_snapshot(root, sensors_executable=sensors_executable)
    )
    resolution = resolve_worker_count(
        limits=dispatch_info["limits"],
        observed_peak_rss_per_worker_bytes=dispatch_info[
            "observed_peak_rss_per_worker_bytes"
        ],
        hardware=snapshot,
        chunk_cells=chunk["cell_count"],
        worker_cap=1 if chunk["kind"] == "canary" else 10,
    )
    return build_resolution_receipt(
        now=now or datetime.now(UTC),
        max_age_seconds=dispatch_info["limits"]["resolution_max_age_seconds"],
        references=references,
        qualification_path=paths.get("qualification"),
        qualification_sha256=authority["qualification_sha256"],
        chunk=chunk,
        resolution=resolution,
        project_root=root,
    )


def _require_exact_keys(
    value: Mapping[str, Any], expected: set[str], label: str
) -> None:
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ValueError(
            f"{label} fields differ from the v2 schema: "
            f"missing={missing}, extra={extra}"
        )


def validate_resolution_receipt(
    *,
    project_root: Path,
    receipt: Mapping[str, Any],
    plan_path: Path,
    manifest_path: Path,
    chunk_id: str,
    qualification_path: Path | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Strictly validate one v2 worker receipt against current C10 authority.

    The worker decision is recomputed from the receipt's complete hardware
    snapshot. A receipt cannot become a pass merely by asserting an empty
    blocker list or a plausible worker count.
    """

    receipt = dict(_table(receipt, "worker-resolution receipt"))
    _require_exact_keys(
        receipt,
        {
            "schema_version",
            "status",
            "created_at",
            "valid_until",
            "plan",
            "manifest",
            "dispatch",
            "qualification",
            "chunk",
            "stratum",
            "resolved_workers",
            "limits",
            "memory_model",
            "live_snapshot",
            "blockers",
        },
        "worker-resolution receipt",
    )
    if receipt.get("schema_version") != RECEIPT_SCHEMA:
        raise ValueError("unsupported worker-resolution schema")

    authority = _load_resolution_authority(
        project_root=project_root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        chunk_id=chunk_id,
        qualification_path=qualification_path,
    )
    root: Path = authority["root"]
    references: Mapping[str, tuple[Path, str]] = authority["references"]
    for name in ("plan", "manifest", "dispatch"):
        observed = _table(receipt.get(name), f"worker-resolution {name}")
        _require_exact_keys(observed, {"path", "sha256"}, f"worker-resolution {name}")
        expected_path, expected_sha = references[name]
        expected = {
            "path": expected_path.relative_to(root).as_posix(),
            "sha256": expected_sha,
        }
        if dict(observed) != expected:
            raise ValueError(
                f"worker-resolution {name} does not exactly bind current authority"
            )
        _verified_reference(root, observed, f"worker-resolution {name}")

    qualification_sha = authority["qualification_sha256"]
    if qualification_path is None:
        if receipt.get("qualification") is not None:
            raise ValueError("canary worker resolution must not bind a qualification")
    else:
        observed_qualification = _table(
            receipt.get("qualification"), "worker-resolution qualification"
        )
        _require_exact_keys(
            observed_qualification,
            {"path", "sha256"},
            "worker-resolution qualification",
        )
        expected_qualification = {
            "path": authority["paths"]["qualification"].relative_to(root).as_posix(),
            "sha256": qualification_sha,
        }
        if dict(observed_qualification) != expected_qualification:
            raise ValueError(
                "worker-resolution qualification does not exactly bind current authority"
            )
        _verified_reference(
            root, observed_qualification, "worker-resolution qualification"
        )

    chunk = dict(authority["chunk"])
    observed_chunk = dict(_table(receipt.get("chunk"), "worker-resolution chunk"))
    _require_exact_keys(observed_chunk, set(chunk), "worker-resolution chunk")
    if canonical_sha256(observed_chunk) != canonical_sha256(chunk):
        raise ValueError("worker-resolution chunk differs from current authority")
    expected_stratum = {
        "id": chunk["workload_stratum_id"],
        "library_id": chunk["library_id"],
        "library_version": chunk["library_version"],
        "minimum_programs_per_cell": chunk["stratum_program_count_minimum"],
        "maximum_programs_per_cell": chunk["stratum_program_count_maximum"],
    }
    observed_stratum = dict(_table(receipt.get("stratum"), "worker-resolution stratum"))
    _require_exact_keys(
        observed_stratum, set(expected_stratum), "worker-resolution stratum"
    )
    if canonical_sha256(observed_stratum) != canonical_sha256(expected_stratum):
        raise ValueError("worker-resolution stratum differs from current authority")

    created = _parse_time(receipt.get("created_at"), "worker-resolution created_at")
    valid_until = _parse_time(
        receipt.get("valid_until"), "worker-resolution valid_until"
    )
    maximum_age = int(
        authority["dispatch_info"]["limits"]["resolution_max_age_seconds"]
    )
    if valid_until - created != timedelta(seconds=maximum_age):
        raise ValueError("worker-resolution validity differs from dispatch authority")
    current = now or datetime.now(UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("worker-resolution validation time must be timezone-aware")
    if not created <= current.astimezone(UTC) <= valid_until:
        raise ValueError("worker-resolution receipt is stale or not yet valid")

    snapshot = dict(
        _table(receipt.get("live_snapshot"), "worker-resolution live_snapshot")
    )
    _require_exact_keys(
        snapshot,
        {
            "logical_cpus",
            "physical_cores",
            "memory_available_bytes",
            "disk_free_bytes",
            "load1",
            "cpu_temperature_c",
        },
        "worker-resolution live_snapshot",
    )
    logical_cpus = _positive_int(snapshot["logical_cpus"], "snapshot logical_cpus")
    physical_cores = _positive_int(
        snapshot["physical_cores"], "snapshot physical_cores"
    )
    if physical_cores > logical_cpus:
        raise ValueError("snapshot physical_cores exceeds logical_cpus")
    memory_available = _nonnegative_int(
        snapshot["memory_available_bytes"], "snapshot memory_available_bytes"
    )
    disk_free = _nonnegative_int(
        snapshot["disk_free_bytes"], "snapshot disk_free_bytes"
    )
    load1 = _number(snapshot["load1"], "snapshot load1")
    if load1 < 0:
        raise ValueError("snapshot load1 must be non-negative")
    raw_temperature = snapshot["cpu_temperature_c"]
    temperature = (
        None
        if raw_temperature is None
        else _number(raw_temperature, "snapshot cpu_temperature_c")
    )
    hardware = HardwareSnapshot(
        logical_cpus=logical_cpus,
        physical_cores=physical_cores,
        memory_available_bytes=memory_available,
        disk_free_bytes=disk_free,
        load1=load1,
        cpu_temperature_c=temperature,
    )
    expected_resolution = resolve_worker_count(
        limits=authority["dispatch_info"]["limits"],
        observed_peak_rss_per_worker_bytes=authority["dispatch_info"][
            "observed_peak_rss_per_worker_bytes"
        ],
        hardware=hardware,
        chunk_cells=chunk["cell_count"],
        worker_cap=1 if chunk["kind"] == "canary" else 10,
    )

    observed_limits = dict(_table(receipt.get("limits"), "worker-resolution limits"))
    _require_exact_keys(
        observed_limits,
        {
            "benchmark_limit",
            "hard_max_workers",
            "chunk_kind_limit",
            "chunk_cells",
            "cpu_limit",
            "memory_limit",
        },
        "worker-resolution limits",
    )
    for key in (
        "benchmark_limit",
        "hard_max_workers",
        "chunk_kind_limit",
        "chunk_cells",
    ):
        _positive_int(observed_limits[key], f"worker-resolution limits.{key}")
    for key in ("cpu_limit", "memory_limit"):
        _nonnegative_int(observed_limits[key], f"worker-resolution limits.{key}")
    if canonical_sha256(observed_limits) != canonical_sha256(
        expected_resolution["limits"]
    ):
        raise ValueError("worker-resolution limits differ from recomputed limits")

    observed_memory = dict(
        _table(receipt.get("memory_model"), "worker-resolution memory_model")
    )
    _require_exact_keys(
        observed_memory,
        {
            "observed_peak_rss_per_worker_bytes",
            "budgeted_rss_per_worker_bytes",
            "reserve_memory_bytes",
        },
        "worker-resolution memory_model",
    )
    for key in observed_memory:
        _positive_int(observed_memory[key], f"worker-resolution memory_model.{key}")
    if canonical_sha256(observed_memory) != canonical_sha256(
        expected_resolution["memory_model"]
    ):
        raise ValueError("worker-resolution memory model differs from recomputed model")

    workers = _nonnegative_int(
        receipt.get("resolved_workers"), "worker-resolution resolved_workers"
    )
    blockers = _list(receipt.get("blockers"), "worker-resolution blockers")
    if any(not isinstance(item, str) or not item for item in blockers):
        raise ValueError("worker-resolution blockers must be non-empty strings")
    if receipt.get("status") != expected_resolution["status"]:
        raise ValueError("worker-resolution status differs from recomputed status")
    if workers != expected_resolution["resolved_workers"]:
        raise ValueError("worker-resolution worker count differs from recomputed count")
    if blockers != expected_resolution["blockers"]:
        raise ValueError("worker-resolution blockers differ from recomputed blockers")

    return {
        "receipt": receipt,
        "chunk": chunk,
        "resolved_workers": workers,
        "plan_sha256": references["plan"][1],
        "manifest_sha256": references["manifest"][1],
        "dispatch_path": references["dispatch"][0],
        "dispatch_sha256": references["dispatch"][1],
        "qualification_sha256": qualification_sha,
    }


def write_receipt_exclusive(output: Path, receipt: Mapping[str, Any]) -> None:
    """Create a receipt exactly once; never replace an existing path."""

    output.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    try:
        with output.open("x", encoding="utf-8") as destination:
            destination.write(body)
            destination.flush()
            os.fsync(destination.fileno())
    except FileExistsError as error:
        raise ValueError(
            f"worker-resolution output already exists: {output}"
        ) from error
