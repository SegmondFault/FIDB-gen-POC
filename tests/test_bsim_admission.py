from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from fidb_poc.bsim_admission import (
    BSimAdmissionError,
    build_arm_receipt,
    build_library_admission,
    build_typed_canary_admission,
    canonical_sha256,
    ensure_allocation_generation,
    ensure_arm_receipt,
    ensure_library_admission,
    ensure_typed_canary_admission,
    validate_arm_receipt,
    validate_library_admission,
    validate_typed_canary_admission,
)


class BSimAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "var/fidb-bsim/campaign"
        self.runtime.mkdir(parents=True)
        self.state = self.runtime / "coordinator.sqlite3"
        self.queue = self.root / "queue.toml"
        self.predecessor_queue = self.root / "disarmed.queue.toml"
        self.plan = self.root / "plan.toml"
        self.manifest = self.root / "manifest.json"
        self.preflight = self.runtime / "preflight.json"
        for path in (
            self.state,
            self.queue,
            self.predecessor_queue,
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
            predecessor_queue=self.predecessor_queue,
            plan=self.plan,
            manifest=self.manifest,
            preflight=self.preflight,
            config=self.config,
            source_sync_generation=1,
            armed_sync_generation=2,
            expected_active_jobs=222,
        )
        self.status["arm_authority_id"] = document["arm_id"]
        path = self.runtime / "admissions" / f"{document['arm_id']}.json"
        ensure_arm_receipt(path, document)
        return path

    def test_arm_and_library_receipts_bind_exact_no_chain_state(self) -> None:
        arm = self._arm()
        validated = validate_arm_receipt(
            root=self.root,
            receipt_path=arm,
            state=self.state,
            queue=self.queue,
            predecessor_queue=self.predecessor_queue,
            plan=self.plan,
            manifest=self.manifest,
            config=self.config,
            status=self.status,
        )
        self.assertEqual(2, validated["armed_sync_generation"])
        self.assertEqual(f"{validated['arm_id']}.json", arm.name)

        admission = build_library_admission(
            root=self.root,
            arm_receipt=arm,
            batch_id="c10-openssl",
            chunk_id="production-01-openssl",
            sync_generation=2,
            expected_batch_jobs=222,
        )
        path = self.runtime / f"admissions/{admission['admission_id']}.json"
        ensure_library_admission(path, admission)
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
        ensure_library_admission(path, admission)
        with self.assertRaisesRegex(BSimAdmissionError, "identity conflict"):
            ensure_library_admission(path, {**admission, "expected_batch_jobs": 223})

    def test_arm_receipt_publish_is_idempotent_and_conflicts_fail_closed(self) -> None:
        arm = self._arm()
        document = validate_arm_receipt(
            root=self.root,
            receipt_path=arm,
            state=self.state,
            queue=self.queue,
            predecessor_queue=self.predecessor_queue,
            plan=self.plan,
            manifest=self.manifest,
            config=self.config,
            status=self.status,
        )
        ensure_arm_receipt(arm, document)
        conflicting = {**document, "expected_active_jobs": 223}
        with self.assertRaisesRegex(BSimAdmissionError, "identity conflict"):
            ensure_arm_receipt(arm, conflicting)

        copied = arm.with_name("copied.json")
        copied.write_bytes(arm.read_bytes())
        with self.assertRaisesRegex(BSimAdmissionError, "path differs"):
            validate_arm_receipt(
                root=self.root,
                receipt_path=copied,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                config=self.config,
                status=self.status,
            )

        self.predecessor_queue.write_text("changed", encoding="utf-8")
        with self.assertRaisesRegex(BSimAdmissionError, "predecessor.*changed"):
            validate_arm_receipt(
                root=self.root,
                receipt_path=arm,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                config=self.config,
                status=self.status,
            )

    def test_arm_receipt_requires_exact_one_to_two_generations(self) -> None:
        with self.assertRaisesRegex(BSimAdmissionError, "positive integer"):
            build_arm_receipt(
                root=self.root,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                preflight=self.preflight,
                config=self.config,
                source_sync_generation=0,
                armed_sync_generation=1,
                expected_active_jobs=222,
            )
        with self.assertRaisesRegex(BSimAdmissionError, "generation 1 to 2"):
            build_arm_receipt(
                root=self.root,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                preflight=self.preflight,
                config=self.config,
                source_sync_generation=1,
                armed_sync_generation=3,
                expected_active_jobs=222,
            )
        with self.assertRaisesRegex(BSimAdmissionError, "generation 1 to 2"):
            build_arm_receipt(
                root=self.root,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                preflight=self.preflight,
                config=self.config,
                source_sync_generation=2,
                armed_sync_generation=3,
                expected_active_jobs=222,
            )

        arm = self._arm()
        receipt = validate_arm_receipt(
            root=self.root,
            receipt_path=arm,
            state=self.state,
            queue=self.queue,
            predecessor_queue=self.predecessor_queue,
            plan=self.plan,
            manifest=self.manifest,
            config=self.config,
            status=self.status,
        )
        invalid = {**receipt, "source_sync_generation": 2}
        invalid_core = {key: value for key, value in invalid.items() if key != "arm_id"}
        invalid["arm_id"] = canonical_sha256(
            "fidb-bsim-c10-arm-admission-v2", invalid_core
        )
        invalid_path = arm.with_name(f"{invalid['arm_id']}.json")
        ensure_arm_receipt(invalid_path, invalid)
        with self.assertRaisesRegex(BSimAdmissionError, "generation 1 to 2"):
            validate_arm_receipt(
                root=self.root,
                receipt_path=invalid_path,
                state=self.state,
                queue=self.queue,
                predecessor_queue=self.predecessor_queue,
                plan=self.plan,
                manifest=self.manifest,
                config=self.config,
                status=self.status,
            )

    def test_typed_canary_admission_is_isolated_and_durable(self) -> None:
        state = self.runtime / "typed/coordinator.sqlite3"
        state.parent.mkdir()
        state.write_text("typed coordinator", encoding="utf-8")
        config = SimpleNamespace(
            armed=True,
            max_workers=1,
            batch_order=("typed-canary-sqlite",),
            operations=self.config.operations,
        )
        descriptor = {
            "schema_version": "fidb-bsim-c10-typed-canary/v1",
            "chunk_id": "canary-02-sqlite",
            "source_cell_id": "job-sqlite/attempt-1",
            "expected_cells": 1,
            "max_workers": 1,
            "production_admission_effect": "none",
            "counts_toward_stratum_qualification": False,
        }
        document = build_typed_canary_admission(
            root=self.root,
            state=state,
            queue=self.queue,
            plan=self.plan,
            manifest=self.manifest,
            config=config,
            descriptor=descriptor,
        )
        path = self.runtime / "typed/admissions" / f"{document['admission_id']}.json"
        ensure_typed_canary_admission(path, document)
        status = {
            "sync_generation": 1,
            "armed": True,
            "config_sha256": document["queue"]["sha256"],
            "arm_authority_id": document["admission_id"],
            "counts": {"queued": 1},
        }
        block = {
            "active": True,
            "batch_id": "typed-canary-sqlite",
            "admission_id": document["admission_id"],
            "claim_batch_ids": ["typed-canary-sqlite"],
            "lookahead": {"active": False},
        }
        self.assertEqual(
            document,
            validate_typed_canary_admission(
                root=self.root,
                receipt_path=path,
                state=state,
                queue=self.queue,
                plan=self.plan,
                manifest=self.manifest,
                config=config,
                descriptor=descriptor,
                status=status,
                block=block,
            ),
        )
        copied = path.parent.parent / path.name
        copied.write_bytes(path.read_bytes())
        with self.assertRaisesRegex(BSimAdmissionError, "path differs"):
            validate_typed_canary_admission(
                root=self.root,
                receipt_path=copied,
                state=state,
                queue=self.queue,
                plan=self.plan,
                manifest=self.manifest,
                config=config,
                descriptor=descriptor,
                status=status,
                block=block,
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
