#!/usr/bin/env python3
"""Resolve a BSim chunk's worker count from sealed evidence and live hardware."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_resources import (
    resolve_worker_count,
    snapshot_hardware,
)  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cpu_temperature() -> float | None:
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
        return float(document["k10temp-pci-00c3"]["Tctl"]["temp1_input"])
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--chunk-cells", type=int, required=True)
    parser.add_argument("--workload-class", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    policy = tomllib.loads(args.policy.read_text(encoding="utf-8"))
    if args.workload_class != policy["workload"]["id"]:
        parser.error("requested workload class does not match policy")
    evidence = policy["benchmark"]
    benchmark_path = PROJECT_ROOT / evidence["result"]
    if _sha256(benchmark_path) != evidence["result_sha256"]:
        parser.error("benchmark result digest does not match policy")
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    limits = policy["limits"]
    result = resolve_worker_count(
        benchmark=benchmark,
        hardware=snapshot_hardware(PROJECT_ROOT, _cpu_temperature()),
        chunk_cells=args.chunk_cells,
        hard_max_workers=limits["hard_max_workers"],
        reserve_logical_cpus=limits["reserve_logical_cpus"],
        reserve_memory_bytes=limits["reserve_memory_gib"] * 1024**3,
        minimum_worker_rss_bytes=limits["minimum_worker_rss_mib"] * 1024**2,
        observed_rss_safety_factor=limits["observed_rss_safety_factor"],
        minimum_free_disk_bytes=limits["minimum_free_disk_gib"] * 1024**3,
        maximum_load_per_logical_cpu=limits["maximum_load_per_logical_cpu"],
        maximum_start_temperature_c=limits["maximum_start_temperature_c"],
        throughput_floor_fraction=limits["throughput_floor_fraction"],
    )
    result["policy"] = {
        "path": str(args.policy),
        "sha256": _sha256(args.policy),
    }
    result["benchmark"] = {
        "path": str(benchmark_path.relative_to(PROJECT_ROOT)),
        "sha256": evidence["result_sha256"],
    }
    result["workload_class"] = args.workload_class
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        if args.output.exists():
            parser.error(f"output already exists: {args.output}")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
