from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from fidb_poc.bsim_work import (
    abort_chunk,
    begin_chunk,
    finish_chunk,
    finish_job,
    initialize_ledger,
    ledger_status,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class BSimWorkLedgerTests(unittest.TestCase):
    def _fixture(self, directory: Path):
        plan = directory / "plan.toml"
        authorities = {
            "work_ledger_schema": PROJECT_ROOT / "bsim/work-ledger-v1.sql",
            "work_runner": PROJECT_ROOT / "scripts/bsim_work.py",
            "work_module": PROJECT_ROOT / "src/fidb_poc/bsim_work.py",
        }
        lines = ['schema_version = "fixture"', "", "[execution]"]
        for name, path in authorities.items():
            lines.append(f'{name} = "{path}"')
            lines.append(
                f'{name}_sha256 = "{hashlib.sha256(path.read_bytes()).hexdigest()}"'
            )
        plan.write_text("\n".join(lines) + "\n", encoding="utf-8")
        plan_sha256 = hashlib.sha256(plan.read_bytes()).hexdigest()
        manifest = {
            "plan": {"path": str(plan), "sha256": plan_sha256},
            "source_population_sha256": "a" * 64,
            "work_items": [
                {"source_cell_id": "job-a/attempt-1", "exact_identity": "a"},
                {"source_cell_id": "job-b/attempt-1", "exact_identity": "b"},
            ],
            "chunks": {
                "canary_chunks": [
                    {
                        "chunk_id": "canary-0001",
                        "cell_count": 1,
                        "project_apparent_bytes": 10,
                        "fid_attempted_functions": 2,
                        "oversized_single_cell": False,
                        "source_cell_ids": ["job-a/attempt-1"],
                    }
                ],
                "production_chunks": [
                    {
                        "chunk_id": "production-0001",
                        "cell_count": 1,
                        "project_apparent_bytes": 20,
                        "fid_attempted_functions": 3,
                        "oversized_single_cell": False,
                        "source_cell_ids": ["job-b/attempt-1"],
                    }
                ],
            },
        }
        manifest_path = directory / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        ledger = directory / "ledger.sqlite3"
        initialize_ledger(
            ledger,
            PROJECT_ROOT / "bsim/work-ledger-v1.sql",
            manifest_path,
            "fixture",
        )
        return ledger

    def test_disarmed_canary_is_explicit_and_never_advances(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger = self._fixture(Path(temporary))
            jobs = begin_chunk(ledger, "canary-0001", allow_disarmed_canary=True)
            self.assertEqual(["job-a/attempt-1"], jobs)
            with self.assertRaisesRegex(ValueError, "disarmed"):
                begin_chunk(ledger, "production-0001", allow_disarmed_canary=False)
            finish_job(
                ledger,
                "job-a/attempt-1",
                output_path="out/a",
                result_sha256="b" * 64,
                semantic_sha256="c" * 64,
                bundle_sha256="d" * 64,
                error=None,
            )
            self.assertEqual("complete", finish_chunk(ledger, "canary-0001", "e" * 64))
            status = ledger_status(ledger)
            self.assertEqual({"complete": 1, "planned": 1}, status["chunks"])
            self.assertEqual([], status["running_chunks"])

    def test_only_one_chunk_can_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger = self._fixture(Path(temporary))
            connection = sqlite3.connect(ledger)
            with connection:
                connection.execute("UPDATE campaign SET state='armed'")
            connection.close()
            begin_chunk(ledger, "canary-0001", allow_disarmed_canary=True)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "already running"):
                begin_chunk(ledger, "production-0001", allow_disarmed_canary=False)

    def test_abort_chunk_closes_running_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger = self._fixture(Path(temporary))
            begin_chunk(ledger, "canary-0001", allow_disarmed_canary=True)
            abort_chunk(ledger, "canary-0001", "runner failure")
            status = ledger_status(ledger)
            self.assertEqual({"failed": 1, "planned": 1}, status["chunks"])
            self.assertEqual({"failed": 1, "planned": 1}, status["jobs"])
            self.assertEqual([], status["running_chunks"])

    def test_bridge_is_exact_and_unique(self):
        bridge_path = PROJECT_ROOT / "bsim/c10-analysis-policy-bridge-v1.json"
        bridge = json.loads(bridge_path.read_text(encoding="utf-8"))
        self.assertEqual(2046, bridge["entry_count"])
        identities = [entry["source_cell_id"] for entry in bridge["entries"]]
        self.assertEqual(2046, len(set(identities)))
        self.assertTrue(
            all(
                entry["analysis_policy_id"] == "ghidra-fid-safe-analysis-v1"
                and entry["analysis_profile"] == "fid-safe-default"
                for entry in bridge["entries"]
            )
        )


if __name__ == "__main__":
    unittest.main()
