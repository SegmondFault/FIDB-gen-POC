from __future__ import annotations

import unittest

from scripts import record_bsim_qualification_terminal_v46 as recorder


class BSimQualificationTerminalV45Tests(unittest.TestCase):
    def _progress(self, next_chunk_id: str) -> tuple[dict[str, object], dict[str, str], dict[str, str]]:
        plan = {"path": "bsim/backfill-c10-fresh-v46.toml", "sha256": "a" * 64}
        manifest = {
            "path": (
                "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46/"
                "materialized-plan.json"
            ),
            "sha256": "b" * 64,
        }
        qualifications = [
            {"state": "qualified", "receipt_sha256": f"{ordinal:064x}"}
            for ordinal in range(1, 10)
        ]
        progress: dict[str, object] = {
            "schema_version": recorder.PROGRESS_SCHEMA,
            "event": "canaries-complete",
            "campaign_id": recorder.CAMPAIGN_ID,
            "campaign_state": "disarmed",
            "plan": plan,
            "manifest": manifest,
            "ledger_status": {
                "snapshot": {
                    "campaign": {
                        "campaign_id": recorder.CAMPAIGN_ID,
                        "state": "disarmed",
                        "plan_sha256": plan["sha256"],
                        "manifest_sha256": manifest["sha256"],
                    },
                    "chunks": {"complete": 9, "planned": 9},
                    "jobs": {"complete": 9, "planned": 1_989},
                    "next_chunk": {
                        "chunk_id": next_chunk_id,
                        "kind": "production",
                        "library_id": "sqlite",
                        "state": "planned",
                    },
                    "qualifications": qualifications,
                    "running_chunks": [],
                }
            },
        }
        return progress, plan, manifest

    def test_accepts_fresh_campaign_production_chunk_identity(self) -> None:
        progress, plan, manifest = self._progress("production-02-sqlite")

        self.assertTrue(
            recorder._progress_is_complete(
                progress,
                plan=plan,
                manifest=manifest,
            )
        )

    def test_rejects_successor_only_qualification_chunk_identity(self) -> None:
        progress, plan, manifest = self._progress(
            "qualification-production-02-sqlite"
        )

        self.assertFalse(
            recorder._progress_is_complete(
                progress,
                plan=plan,
                manifest=manifest,
            )
        )


if __name__ == "__main__":
    unittest.main()
