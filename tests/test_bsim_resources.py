from __future__ import annotations

import unittest

from fidb_poc.bsim_resources import HardwareSnapshot, resolve_worker_count


class BSimResourceTests(unittest.TestCase):
    def _benchmark(self):
        return {
            "cells": 32,
            "semantics_equal_across_cohorts": True,
            "cohorts": [
                {
                    "workers": 10,
                    "completed": 32,
                    "failed": 0,
                    "throughput_cells_per_minute": 48.3,
                    "resources": {"peak_matching_rss_bytes": 4_300_000_000},
                },
                {
                    "workers": 32,
                    "completed": 32,
                    "failed": 0,
                    "throughput_cells_per_minute": 50.4,
                    "resources": {"peak_matching_rss_bytes": 14_600_000_000},
                },
                {
                    "workers": 28,
                    "completed": 32,
                    "failed": 0,
                    "throughput_cells_per_minute": 52.8,
                    "resources": {"peak_matching_rss_bytes": 12_400_000_000},
                },
            ],
        }

    def _hardware(self):
        return HardwareSnapshot(
            logical_cpus=32,
            physical_cores=16,
            memory_available_bytes=112 * 1024**3,
            disk_free_bytes=700 * 1024**3,
            load1=2.0,
            cpu_temperature_c=40.0,
        )

    def _resolve(self, hardware=None, chunk_cells=32):
        return resolve_worker_count(
            benchmark=self._benchmark(),
            hardware=hardware or self._hardware(),
            chunk_cells=chunk_cells,
            hard_max_workers=32,
            reserve_logical_cpus=4,
            reserve_memory_bytes=12 * 1024**3,
            minimum_worker_rss_bytes=2 * 1024**3,
            observed_rss_safety_factor=2.0,
            minimum_free_disk_bytes=200 * 1024**3,
            maximum_load_per_logical_cpu=1.0,
            maximum_start_temperature_c=90.0,
            throughput_floor_fraction=0.90,
        )

    def test_selects_smallest_cohort_near_peak_throughput(self):
        result = self._resolve()
        self.assertEqual("pass", result["status"])
        self.assertEqual(10, result["resolved_workers"])
        self.assertEqual(28, result["benchmark_peak_workers"])
        self.assertEqual(10, result["benchmark_selected_workers"])

    def test_never_exceeds_chunk_size(self):
        self.assertEqual(5, self._resolve(chunk_cells=5)["resolved_workers"])

    def test_blocks_on_live_hardware_gate(self):
        hardware = HardwareSnapshot(
            **{
                **self._hardware().as_dict(),
                "disk_free_bytes": 100 * 1024**3,
                "cpu_temperature_c": 95.0,
            }
        )
        result = self._resolve(hardware=hardware)
        self.assertEqual("blocked", result["status"])
        self.assertEqual(0, result["resolved_workers"])
        self.assertEqual(
            ["free-disk-below-minimum", "cpu-temperature-above-start-threshold"],
            result["blockers"],
        )

    def test_rejects_semantic_mismatch(self):
        benchmark = self._benchmark()
        benchmark["semantics_equal_across_cohorts"] = False
        with self.assertRaisesRegex(ValueError, "semantic outputs"):
            resolve_worker_count(
                benchmark=benchmark,
                hardware=self._hardware(),
                chunk_cells=32,
                hard_max_workers=32,
                reserve_logical_cpus=4,
                reserve_memory_bytes=12 * 1024**3,
                minimum_worker_rss_bytes=2 * 1024**3,
                observed_rss_safety_factor=2.0,
                minimum_free_disk_bytes=200 * 1024**3,
                maximum_load_per_logical_cpu=1.0,
                maximum_start_temperature_c=90.0,
                throughput_floor_fraction=0.90,
            )


if __name__ == "__main__":
    unittest.main()
