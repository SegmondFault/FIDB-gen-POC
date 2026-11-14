from __future__ import annotations

import unittest
from pathlib import Path
import tempfile

from scripts.run_bsim_repeatability_experiment import (
    PLAN_SCHEMA,
    build_schedule,
    require_read_only_runtime,
    summarize_trials,
)
from fidb_poc.bsim_evidence import BSimEvidenceError


class BSimRepeatabilityExperimentTests(unittest.TestCase):
    def test_schedule_is_deterministic_randomized_complete_blocks(self) -> None:
        first = build_schedule(["v35", "v36"], trials_per_arm=5, seed="fixed")
        second = build_schedule(["v35", "v36"], trials_per_arm=5, seed="fixed")

        self.assertEqual(first, second)
        self.assertEqual(len(first), 10)
        for block in range(1, 6):
            rows = [row for row in first if row["block"] == block]
            self.assertEqual({row["arm_id"] for row in rows}, {"v35", "v36"})
            self.assertEqual(
                {row["position_within_block"] for row in rows}, {1, 2}
            )

    def test_summary_reports_stable_baseline_reproduction(self) -> None:
        schedule = build_schedule(["v35", "v36"], trials_per_arm=2, seed="fixed")
        plan = {
            "schema_version": PLAN_SCHEMA,
            "schedule": schedule,
            "arms": [{"arm_id": "v35"}, {"arm_id": "v36"}],
        }
        observations = {
            "v35": {"semantic_sha256": "a" * 64},
            "v36": {"semantic_sha256": "b" * 64},
        }
        trials = [
            {
                "status": "pass",
                "arm_id": row["arm_id"],
                "schedule": row,
                "observation": observations[str(row["arm_id"])],
                "matches_arm_baseline": True,
            }
            for row in schedule
        ]

        summary = summarize_trials(plan, trials)

        self.assertEqual(summary["status"], "complete")
        self.assertEqual(
            summary["classification"],
            "stable-within-arm-and-reproduces-retained-baselines",
        )
        self.assertTrue(
            all(arm["distinct_observations"] == 1 for arm in summary["arms"])
        )

    def test_summary_detects_within_arm_variation(self) -> None:
        schedule = build_schedule(["v35", "v36"], trials_per_arm=2, seed="fixed")
        plan = {
            "schema_version": PLAN_SCHEMA,
            "schedule": schedule,
            "arms": [{"arm_id": "v35"}, {"arm_id": "v36"}],
        }
        trials = []
        for row in schedule:
            digest = "a" * 64
            if row["arm_id"] == "v36" and row["block"] == 2:
                digest = "c" * 64
            trials.append(
                {
                    "status": "pass",
                    "arm_id": row["arm_id"],
                    "schedule": row,
                    "observation": {"semantic_sha256": digest},
                    "matches_arm_baseline": digest == "a" * 64,
                }
            )

        summary = summarize_trials(plan, trials)

        self.assertEqual(
            summary["classification"],
            "within-arm-signature-generation-nonrepeatability",
        )

    def test_summary_reports_cross_arm_convergence(self) -> None:
        schedule = build_schedule(["v35", "v36"], trials_per_arm=2, seed="fixed")
        plan = {
            "schema_version": PLAN_SCHEMA,
            "schedule": schedule,
            "arms": [{"arm_id": "v35"}, {"arm_id": "v36"}],
        }
        observation = {"semantic_sha256": "a" * 64}
        trials = [
            {
                "status": "pass",
                "arm_id": row["arm_id"],
                "schedule": row,
                "observation": observation,
                "matches_arm_baseline": False,
            }
            for row in schedule
        ]

        summary = summarize_trials(plan, trials)

        self.assertEqual(
            summary["classification"],
            "stable-within-and-between-frozen-project-arms",
        )
        self.assertEqual(summary["distinct_cross_arm_semantic_observations"], 1)

    def test_trial_rejects_writable_runtime_mount(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(
                BSimEvidenceError, "requires a read-only Ghidra execution mount"
            ):
                require_read_only_runtime({"ghidra_execution_root": directory})


if __name__ == "__main__":
    unittest.main()
