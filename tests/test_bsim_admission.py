from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from fidb_poc.bsim_admission import (
    BSimAdmissionError,
    build_arm_receipt,
    build_library_admission,
    ensure_allocation_generation,
    validate_arm_receipt,
    validate_library_admission,
    write_json_exclusive,
)


class BSimAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "var/fidb-bsim/campaign"
        self.runtime.mkdir(parents=True)
        self.state = self.runtime / "coordinator.sqlite3"
        self.queue = self.root / "queue.toml"
        self.plan = self.root / "plan.toml"
        self.manifest = self.root / "manifest.json"
        self.preflight = self.runtime / "preflight.json"
        for path in (
            self.state,
            self.queue,
            self.plan,
            self.manifest,
            self.preflight,
        ):
            path.write_text(path.name, encoding="utf-8")
        schedule = SimpleNamespace(
            chain_batches=False,
            tail_fill=SimpleNamespace(enabled=False, max_active_blocks=1),
        )
        self.config = SimpleNamespace(
            max_workers=10,
            batch_order=("c10-openssl",),
            operations=SimpleNamespace(schedule=schedule),
        )
        self.status = {
            "sync_generation": 2,
            "armed": True,
            "counts": {
                "queued": 222,
                "blocked": 0,
                "leased": 0,
                "running": 0,
                "complete": 0,
                "failed": 0,
            },
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _arm(self) -> Path:
        document = build_arm_receipt(
            root=self.root,
            state=self.state,
            queue=self.queue,
            plan=self.plan,
            manifest=self.manifest,
            preflight=self.preflight,
            config=self.config,
            source_sync_generation=1,
            armed_sync_generation=2,
            expected_active_jobs=222,
        )
        path = self.runtime / "admissions/arm.json"
        write_json_exclusive(path, document)
        return path

    def test_arm_and_library_receipts_bind_exact_no_chain_state(self) -> None:
        arm = self._arm()
        validated = validate_arm_receipt(
            root=self.root,
            receipt_path=arm,
            state=self.state,
            queue=self.queue,
            plan=self.plan,
            manifest=self.manifest,
            config=self.config,
            status=self.status,
        )
        self.assertEqual(2, validated["armed_sync_generation"])

        admission = build_library_admission(
            root=self.root,
            arm_receipt=arm,
            batch_id="c10-openssl",
            chunk_id="production-01-openssl",
            sync_generation=2,
            expected_batch_jobs=222,
        )
        path = self.runtime / f"admissions/{admission['admission_id']}.json"
        write_json_exclusive(path, admission)
        block = {
            "active": True,
            "batch_id": "c10-openssl",
            "admission_id": admission["admission_id"],
            "claim_batch_ids": ["c10-openssl"],
            "lookahead": {"active": False},
            "tails": [],
        }
        self.assertEqual(
            admission,
            validate_library_admission(
                root=self.root,
                receipt_path=path,
                arm_receipt=arm,
                block=block,
                status=self.status,
                expected_chunk_id="production-01-openssl",
                expected_batch_jobs=222,
            ),
        )

    def test_one_admission_cannot_create_two_worker_caps(self) -> None:
        admission = {
            "admission_id": "a" * 64,
            "batch_id": "c10-openssl",
            "chunk_id": "production-01-openssl",
            "sync_generation": 2,
        }
        generation, path = ensure_allocation_generation(
            root=self.root,
            runtime_root=self.runtime,
            admission=admission,
            queue_sha256="b" * 64,
            plan_sha256="c" * 64,
            manifest_sha256="d" * 64,
            resolved_workers=10,
        )
        repeated, repeated_path = ensure_allocation_generation(
            root=self.root,
            runtime_root=self.runtime,
            admission=admission,
            queue_sha256="b" * 64,
            plan_sha256="c" * 64,
            manifest_sha256="d" * 64,
            resolved_workers=10,
        )
        self.assertEqual((generation, path), (repeated, repeated_path))
        with self.assertRaisesRegex(BSimAdmissionError, "identity conflict"):
            ensure_allocation_generation(
                root=self.root,
                runtime_root=self.runtime,
                admission=admission,
                queue_sha256="b" * 64,
                plan_sha256="c" * 64,
                manifest_sha256="d" * 64,
                resolved_workers=9,
            )

    def test_chain_policy_is_rejected(self) -> None:
        self.config.operations.schedule.chain_batches = True
        with self.assertRaisesRegex(BSimAdmissionError, "no-chain"):
            self._arm()


if __name__ == "__main__":
    unittest.main()
