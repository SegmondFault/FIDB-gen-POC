#!/usr/bin/env python3
"""Benchmark bounded outer-worker concurrency for the BSim capture path."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CAPTURE_DRIVER = PROJECT_ROOT / "scripts" / "capture_bsim_project.py"
PYTHON = PROJECT_ROOT / ".venv" / "bin" / "python"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _memory_available_bytes() -> int:
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("/proc/meminfo has no MemAvailable entry")


def _cpu_counters() -> tuple[int, int]:
    fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()
    values = [int(value) for value in fields[1:]]
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


def _matching_processes(marker: bytes) -> tuple[int, int]:
    rss_bytes = 0
    process_count = 0
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            command = (proc / "cmdline").read_bytes()
            if marker not in command:
                continue
            process_count += 1
            for line in (proc / "status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    rss_bytes += int(line.split()[1]) * 1024
                    break
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return process_count, rss_bytes


def _temperatures() -> dict[str, float]:
    try:
        completed = subprocess.run(
            ["sensors", "-j"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        document = json.loads(completed.stdout)
        return {
            "cpu_c": float(document["k10temp-pci-00c3"]["Tctl"]["temp1_input"]),
            "nvme_c": float(document["nvme-pci-c500"]["Composite"]["temp1_input"]),
        }
    except (
        KeyError,
        ValueError,
        OSError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ):
        return {}


def _run_cell(
    item: dict[str, Any],
    ordinal: int,
    cohort_dir: Path,
    timeout_seconds: int,
) -> dict[str, Any]:
    output = cohort_dir / f"cell-{ordinal:03d}"
    log = cohort_dir / "logs" / f"cell-{ordinal:03d}.log"
    command = [
        str(PYTHON),
        str(CAPTURE_DRIVER),
        str(PROJECT_ROOT / item["source_project_parent"]),
        item["project_name"],
        str(PROJECT_ROOT / item["input_root"]),
        str(output),
        "--cell-seal",
        str(PROJECT_ROOT / item["cell_seal"]),
        "--timeout-seconds",
        str(timeout_seconds),
        "--prune-work-after-pass",
    ]
    started = time.monotonic()
    with log.open("wb") as stream:
        completed = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            stdout=stream,
            stderr=subprocess.STDOUT,
            check=False,
        )
    elapsed = time.monotonic() - started
    result_path = output / "capture-result.json"
    result = None
    if result_path.is_file():
        result = json.loads(result_path.read_text(encoding="utf-8"))
    normalized = result.get("normalized", {}) if result is not None else {}
    reconciliation = result.get("reconciliation", {}) if result is not None else {}
    totals = reconciliation.get("totals", {})
    return {
        "ordinal": ordinal,
        "source_cell_id": item["source_cell_id"],
        "exact_identity": item["exact_identity"],
        "returncode": completed.returncode,
        "wall_seconds": elapsed,
        "log_sha256": _sha256(log),
        "result_sha256": _sha256(result_path) if result is not None else None,
        "status": result.get("status") if result is not None else "missing-result",
        "semantic_sha256": normalized.get("semantic_sha256"),
        "signatures_emitted": totals.get("signatures_emitted"),
        "error": result.get("error") if result is not None else None,
    }


def _run_cohort(
    items: list[dict[str, Any]],
    workers: int,
    root: Path,
    timeout_seconds: int,
) -> dict[str, Any]:
    cohort_dir = root / f"workers-{workers:02d}"
    (cohort_dir / "logs").mkdir(parents=True)
    marker = str(cohort_dir.resolve()).encode()
    samples_path = cohort_dir / "resource-samples.jsonl"
    started_at = time.time()
    started = time.monotonic()
    total_before, idle_before = _cpu_counters()
    previous_total, previous_idle = total_before, idle_before
    cpu_samples: list[float] = []
    peak_rss = 0
    peak_processes = 0
    minimum_available = _memory_available_bytes()
    maximum_load = os.getloadavg()[0]
    maximum_cpu_temperature = 0.0
    maximum_nvme_temperature = 0.0
    last_temperature_sample = 0.0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(_run_cell, item, ordinal, cohort_dir, timeout_seconds)
            for ordinal, item in enumerate(items, start=1)
        ]
        with samples_path.open("w", encoding="utf-8") as samples:
            while not all(future.done() for future in futures):
                now = time.monotonic()
                total, idle = _cpu_counters()
                total_delta = total - previous_total
                idle_delta = idle - previous_idle
                cpu_percent = (
                    100.0 * (total_delta - idle_delta) / total_delta
                    if total_delta > 0
                    else 0.0
                )
                previous_total, previous_idle = total, idle
                process_count, rss_bytes = _matching_processes(marker)
                available = _memory_available_bytes()
                load1 = os.getloadavg()[0]
                temperatures: dict[str, float] = {}
                if now - last_temperature_sample >= 1.0:
                    temperatures = _temperatures()
                    last_temperature_sample = now
                    maximum_cpu_temperature = max(
                        maximum_cpu_temperature, temperatures.get("cpu_c", 0.0)
                    )
                    maximum_nvme_temperature = max(
                        maximum_nvme_temperature, temperatures.get("nvme_c", 0.0)
                    )
                sample = {
                    "elapsed_seconds": now - started,
                    "cpu_percent": cpu_percent,
                    "load1": load1,
                    "memory_available_bytes": available,
                    "matching_processes": process_count,
                    "matching_rss_bytes": rss_bytes,
                    "temperatures": temperatures,
                }
                samples.write(json.dumps(sample, sort_keys=True) + "\n")
                cpu_samples.append(cpu_percent)
                peak_rss = max(peak_rss, rss_bytes)
                peak_processes = max(peak_processes, process_count)
                minimum_available = min(minimum_available, available)
                maximum_load = max(maximum_load, load1)
                time.sleep(0.25)
        results = [future.result() for future in futures]

    total_after, idle_after = _cpu_counters()
    total_delta = total_after - total_before
    idle_delta = idle_after - idle_before
    aggregate_cpu_percent = (
        100.0 * (total_delta - idle_delta) / total_delta if total_delta > 0 else 0.0
    )
    completed = sum(result["returncode"] == 0 for result in results)
    semantic_map = {
        result["source_cell_id"]: result["semantic_sha256"] for result in results
    }
    receipt = {
        "schema_version": "fidb-bsim-capture-concurrency-cohort/v1",
        "workers": workers,
        "cells": len(items),
        "started_at_epoch": started_at,
        "wall_seconds": time.monotonic() - started,
        "completed": completed,
        "failed": len(items) - completed,
        "cell_seconds_sum": sum(result["wall_seconds"] for result in results),
        "throughput_cells_per_minute": (
            completed * 60.0 / (time.monotonic() - started)
        ),
        "resources": {
            "aggregate_cpu_percent": aggregate_cpu_percent,
            "sample_mean_cpu_percent": (
                sum(cpu_samples) / len(cpu_samples) if cpu_samples else 0.0
            ),
            "peak_matching_rss_bytes": peak_rss,
            "peak_matching_processes": peak_processes,
            "minimum_memory_available_bytes": minimum_available,
            "maximum_load1": maximum_load,
            "maximum_cpu_temperature_c": maximum_cpu_temperature,
            "maximum_nvme_temperature_c": maximum_nvme_temperature,
        },
        "semantic_by_source_cell": semantic_map,
        "prune_validated_work": True,
        "results": sorted(results, key=lambda result: result["ordinal"]),
    }
    receipt_path = cohort_dir / "cohort-result.json"
    receipt_path.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--workers", type=int, nargs="+", required=True)
    parser.add_argument("--cells", type=int, default=32)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    if args.cells <= 0 or any(workers <= 0 for workers in args.workers):
        parser.error("cell and worker counts must be positive")

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    candidates = sorted(
        (
            item
            for item in manifest["work_items"]
            if item["analysis_policy_source"] == "sealed-timing"
        ),
        key=lambda item: (
            item["project_apparent_bytes"],
            item["exact_identity"],
            item["source_cell_id"],
        ),
    )
    if len(candidates) < args.cells:
        parser.error("not enough policy-sealed cells in manifest")
    selected = candidates[: args.cells]
    args.output.mkdir(parents=True)
    selection = {
        "schema_version": "fidb-bsim-capture-concurrency-selection/v1",
        "manifest": str(args.manifest),
        "manifest_sha256": _sha256(args.manifest),
        "selection_rule": "smallest-project-apparent-bytes-then-exact-identity",
        "cells": selected,
    }
    (args.output / "selection.json").write_text(
        json.dumps(selection, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    cohorts = [
        _run_cohort(selected, workers, args.output, args.timeout_seconds)
        for workers in args.workers
    ]
    semantic_sets = {
        str(cohort["workers"]): cohort["semantic_by_source_cell"] for cohort in cohorts
    }
    semantics_equal = all(
        value == semantic_sets[str(args.workers[0])] for value in semantic_sets.values()
    )
    result = {
        "schema_version": "fidb-bsim-capture-concurrency-benchmark/v1",
        "state": "diagnostic-not-production-authority",
        "manifest_sha256": _sha256(args.manifest),
        "selection_sha256": _sha256(args.output / "selection.json"),
        "workers": args.workers,
        "cells": len(selected),
        "semantics_equal_across_cohorts": semantics_equal,
        "cohorts": cohorts,
    }
    result_path = args.output / "benchmark-result.json"
    result_path.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if all(cohort["failed"] == 0 for cohort in cohorts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
