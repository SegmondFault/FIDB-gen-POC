from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.snapshot_bsim_successor_population import (
    _canonical_sha256,
    build_successor_population,
    build_terminal_recovery_population,
)


class SuccessorPopulationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state = self.root / "var/predecessor/coordinator.sqlite3"
        self.cutover_path = self.root / "var/predecessor/cutover.receipt.json"
        self.cutover_path.parent.mkdir(parents=True)
        self.cutover = {"authority_sha256": "a" * 64}
        self.batch_pathological_quarantines = 1
        self.cutover_path.write_text(
            json.dumps(self.cutover, sort_keys=True) + "\n", encoding="utf-8"
        )
        jobs = []
        for position, state in ((3, "queued"), (1, "complete"), (2, "failed")):
            jobs.append(
                {
                    "position": position,
                    "job_id": f"job-{position}",
                    "base_cell": f"source-{position}",
                    "plan_digest": "b" * 64,
                    "state": state,
                    "active": True,
                    "batch_id": "c10-openssl",
                    "attempt_count": position,
                    "failure_class": "deterministic" if state == "failed" else None,
                }
            )
        self.snapshot = {
            "armed": True,
            "paused": True,
            "active_workers": 0,
            "execution_block": {
                "batch_id": "c10-openssl",
                "admission_id": "c" * 64,
            },
            "jobs": jobs,
            "pathological_quarantines": 1,
            "events": [
                {
                    "event_type": "queue.paused",
                    "payload": {
                        "successor_cutover": True,
                        "recovery_authority_sha256": "a" * 64,
                    },
                }
            ],
            "config_name": "c10-bsim-fresh-sealed-generation-v30",
            "config_sha256": "d" * 64,
            "arm_authority_id": "e" * 64,
            "last_event_id": 99,
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _build(self) -> dict[str, object]:
        return build_successor_population(
            project_root=self.root,
            state=self.state,
            cutover_path=self.cutover_path,
            cutover=self.cutover,
            snapshot=self.snapshot,
            batch="c10-openssl",
            expected_jobs=3,
            batch_pathological_quarantines=(
                self.batch_pathological_quarantines
            ),
            implementation_commit="f" * 40,
        )

    def test_builds_ordered_exact_terminal_population(self) -> None:
        document = self._build()

        self.assertEqual(
            {"complete": 1, "quarantined": 1, "unfinished": 1},
            document["counts"],
        )
        self.assertEqual([1, 2, 3], [row["position"] for row in document["cells"]])
        core = dict(document)
        population_sha256 = core.pop("population_sha256")
        self.assertEqual(_canonical_sha256(core), population_sha256)

    def test_rejects_failed_cell_outside_quarantine_set(self) -> None:
        self.batch_pathological_quarantines = 0

        with self.assertRaisesRegex(ValueError, "outside its quarantine set"):
            self._build()

    def test_builds_exact_terminal_recovery_population(self) -> None:
        self.snapshot.update(
            {
                "paused": False,
                "execution_block": {
                    "active": False,
                    "batch_id": None,
                    "admission_id": None,
                    "lookahead": {"active": False},
                    "tails": [],
                },
                "last_event_id": 101,
                "events": [
                    {
                        "event_id": 101,
                        "event_type": "batch.drained",
                        "batch_id": "c10-openssl",
                        "payload": {
                            "admission_id": "c" * 64,
                            "terminal_policy": "success-or-active-quarantine",
                        },
                    }
                ],
            }
        )
        self.snapshot["jobs"] = [
            {
                **row,
                "state": "failed" if row["position"] == 2 else "complete",
                "error": (
                    "BSimCaptureProcessError: deterministic"
                    if row["position"] == 2
                    else None
                ),
            }
            for row in self.snapshot["jobs"]
        ]

        document = build_terminal_recovery_population(
            project_root=self.root,
            state=self.state,
            snapshot=self.snapshot,
            batch="c10-openssl",
            expected_jobs=3,
            batch_pathological_quarantines=1,
            implementation_commit="f" * 40,
        )

        self.assertEqual(
            {"complete": 2, "quarantined": 1, "unfinished": 0},
            document["counts"],
        )
        self.assertEqual(
            ["complete", "quarantined", "complete"],
            [row["predecessor_state"] for row in document["cells"]],
        )
        self.assertEqual(
            hashlib.sha256(b"BSimCaptureProcessError: deterministic").hexdigest(),
            document["cells"][1]["failure_error_sha256"],
        )
        core = dict(document)
        population_sha256 = core.pop("population_sha256")
        self.assertEqual(_canonical_sha256(core), population_sha256)

    def test_terminal_recovery_rejects_nonterminal_or_post_drain_state(self) -> None:
        self.snapshot.update(
            {
                "paused": False,
                "execution_block": {
                    "active": False,
                    "batch_id": None,
                    "admission_id": None,
                    "lookahead": {"active": False},
                    "tails": [],
                },
                "last_event_id": 102,
                "events": [
                    {
                        "event_id": 101,
                        "event_type": "batch.drained",
                        "batch_id": "c10-openssl",
                        "payload": {
                            "admission_id": "c" * 64,
                            "terminal_policy": "success-or-active-quarantine",
                        },
                    }
                ],
            }
        )
        self.snapshot["jobs"][2]["error"] = "deterministic"

        with self.assertRaisesRegex(ValueError, "not completely terminal"):
            build_terminal_recovery_population(
                project_root=self.root,
                state=self.state,
                snapshot=self.snapshot,
                batch="c10-openssl",
                expected_jobs=3,
                batch_pathological_quarantines=1,
                implementation_commit="f" * 40,
            )


if __name__ == "__main__":
    unittest.main()
