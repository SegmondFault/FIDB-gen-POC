"""Hardware-derived worker resolution for bounded BSim capture chunks."""

from __future__ import annotations

import os
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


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


def physical_core_count(cpuinfo: Path = Path("/proc/cpuinfo")) -> int:
    pairs: set[tuple[str, str]] = set()
    current: dict[str, str] = {}
    for line in cpuinfo.read_text(encoding="utf-8").splitlines() + [""]:
        if not line:
            if "physical id" in current and "core id" in current:
                pairs.add((current["physical id"], current["core id"]))
            current = {}
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            current[key.strip()] = value.strip()
    logical = os.cpu_count() or 1
    return len(pairs) if pairs else max(1, logical // 2)


def memory_available_bytes(meminfo: Path = Path("/proc/meminfo")) -> int:
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("/proc/meminfo has no MemAvailable entry")


def snapshot_hardware(
    project_root: Path, cpu_temperature_c: float | None = None
) -> HardwareSnapshot:
    logical = os.cpu_count() or 1
    return HardwareSnapshot(
        logical_cpus=logical,
        physical_cores=physical_core_count(),
        memory_available_bytes=memory_available_bytes(),
        disk_free_bytes=shutil.disk_usage(project_root).free,
        load1=os.getloadavg()[0],
        cpu_temperature_c=cpu_temperature_c,
    )


def resolve_worker_count(
    *,
    benchmark: dict[str, Any],
    hardware: HardwareSnapshot,
    chunk_cells: int,
    hard_max_workers: int,
    reserve_logical_cpus: int,
    reserve_memory_bytes: int,
    minimum_worker_rss_bytes: int,
    observed_rss_safety_factor: float,
    minimum_free_disk_bytes: int,
    maximum_load_per_logical_cpu: float,
    maximum_start_temperature_c: float,
    throughput_floor_fraction: float,
) -> dict[str, Any]:
    if chunk_cells <= 0:
        raise ValueError("chunk_cells must be positive")
    if not benchmark.get("semantics_equal_across_cohorts"):
        raise ValueError("benchmark semantic outputs are not equal")
    cohorts = benchmark.get("cohorts", [])
    passing = [
        cohort
        for cohort in cohorts
        if cohort.get("failed") == 0
        and cohort.get("completed") == benchmark.get("cells")
        and 0 < cohort.get("workers", 0) <= hard_max_workers
    ]
    if not passing:
        raise ValueError("benchmark has no complete passing worker cohort")
    peak = max(
        passing,
        key=lambda cohort: (
            cohort["throughput_cells_per_minute"],
            -cohort["workers"],
        ),
    )
    if not 0 < throughput_floor_fraction <= 1:
        raise ValueError("throughput_floor_fraction must be in (0, 1]")
    throughput_floor = peak["throughput_cells_per_minute"] * throughput_floor_fraction
    selected = min(
        (
            cohort
            for cohort in passing
            if cohort["throughput_cells_per_minute"] >= throughput_floor
        ),
        key=lambda cohort: cohort["workers"],
    )
    observed_worker_rss = max(
        cohort["resources"]["peak_matching_rss_bytes"] / cohort["workers"]
        for cohort in passing
    )
    budgeted_worker_rss = max(
        minimum_worker_rss_bytes,
        int(observed_worker_rss * observed_rss_safety_factor),
    )
    cpu_limit = max(1, hardware.logical_cpus - reserve_logical_cpus)
    memory_budget = hardware.memory_available_bytes - reserve_memory_bytes
    memory_limit = max(0, memory_budget // budgeted_worker_rss)
    blockers: list[str] = []
    if hardware.disk_free_bytes < minimum_free_disk_bytes:
        blockers.append("free-disk-below-minimum")
    if hardware.load1 > hardware.logical_cpus * maximum_load_per_logical_cpu:
        blockers.append("load-above-start-threshold")
    if (
        hardware.cpu_temperature_c is not None
        and hardware.cpu_temperature_c > maximum_start_temperature_c
    ):
        blockers.append("cpu-temperature-above-start-threshold")
    if memory_limit < 1:
        blockers.append("available-memory-below-reserve")

    resolved = min(
        selected["workers"],
        hard_max_workers,
        cpu_limit,
        memory_limit,
        chunk_cells,
    )
    if blockers:
        resolved = 0
    return {
        "schema_version": "fidb-bsim-hardware-worker-resolution/v1",
        "status": "pass" if resolved > 0 else "blocked",
        "resolved_workers": resolved,
        "benchmark_peak_workers": peak["workers"],
        "benchmark_peak_cells_per_minute": peak["throughput_cells_per_minute"],
        "benchmark_selected_workers": selected["workers"],
        "benchmark_selected_cells_per_minute": selected["throughput_cells_per_minute"],
        "throughput_floor_fraction": throughput_floor_fraction,
        "limits": {
            "chunk_cells": chunk_cells,
            "hard_max_workers": hard_max_workers,
            "cpu_limit": cpu_limit,
            "memory_limit": memory_limit,
            "benchmark_limit": selected["workers"],
        },
        "memory_model": {
            "observed_peak_rss_per_worker_bytes": int(observed_worker_rss),
            "budgeted_rss_per_worker_bytes": budgeted_worker_rss,
            "reserve_memory_bytes": reserve_memory_bytes,
        },
        "hardware": hardware.as_dict(),
        "blockers": blockers,
    }
