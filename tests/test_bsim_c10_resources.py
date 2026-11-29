from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime
import json
from pathlib import Path
import shutil
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

from fidb_poc.bsim_c10_resources import (
    HardwareSnapshot,
    live_hardware_snapshot,
    RECEIPT_SCHEMA,
    resolve_from_files,
    resolve_worker_count,
    sha256_file,
    temperature_from_sensors,
    validate_dispatch,
    validate_manifest_chunk,
    validate_resolution_receipt,
    write_receipt_exclusive,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


class BsimC10ResourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        copied = (
            "bsim/workload-dispatch-c10-v1.toml",
            "bsim/worker-scaling-v1.toml",
            "bsim/worker-scaling-medium-v1.toml",
            "bsim/worker-scaling-large-openssl-v1.toml",
            "bsim/concurrency-canary-openssl-large-2026-10-08.json",
            "var/diagnostics/bsim-capture-concurrency-20261008-v1/benchmark-result.json",
            "var/diagnostics/bsim-capture-concurrency-libssh2-20261008-v1/benchmark-result.json",
        )
        for relative in copied:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPOSITORY_ROOT / relative, destination)

        self.dispatch_path = self.root / "bsim/workload-dispatch-c10-v1.toml"
        self.plan_path = self.root / "bsim/backfill-c10-v1.toml"
        self.plan_path.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-bsim-backfill-plan/v2"',
                    'id = "test-c10"',
                    'state = "approved-disarmed"',
                    "",
                    "[dispatch]",
                    'path = "bsim/workload-dispatch-c10-v1.toml"',
                    f'sha256 = "{sha256_file(self.dispatch_path)}"',
                    "",
                )
            ),
            encoding="utf-8",
        )
        self.source_ids = [f"cell-{index:02d}" for index in range(1, 11)]
        self.canary_chunk = self._chunk(
            "canary-02-sqlite-0001", "canary", self.source_ids[:1]
        )
        self.production_chunk = self._chunk(
            "production-02-sqlite-0001", "production", self.source_ids
        )
        self.manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "plan": {
                "path": "bsim/backfill-c10-v1.toml",
                "sha256": sha256_file(self.plan_path),
            },
            "work_items": [
                {
                    "source_cell_id": source_id,
                    "exact_identity": f"sqlite@3.53.4:{source_id}",
                    "library_id": "sqlite",
                    "library_version": "3.53.4",
                    "workload_stratum_id": "c10-sqlite",
                    "program_count": 1,
                }
                for source_id in self.source_ids
            ],
            "chunks": {
                "canary_chunks": [self.canary_chunk],
                "production_chunks": [self.production_chunk],
            },
        }
        self.manifest_path = self.root / "var/c10/materialized-plan.json"
        self._write_json(self.manifest_path, self.manifest)

        self.canary_result_path = self.root / "var/c10/sqlite-h2-result.json"
        self.canary_result = {
            "schema_version": "fidb-bsim-c10-h2-canary-result/v1",
            "status": "pass",
            "completed": True,
            "h2_round_trip": True,
            "library_id": "sqlite",
            "library_version": "3.53.4",
            "workload_stratum_id": "c10-sqlite",
        }
        self._write_json(self.canary_result_path, self.canary_result)
        self.qualification_path = self.root / "var/c10/sqlite-qualification.json"
        self._write_qualification()
        self.hardware = HardwareSnapshot(
            logical_cpus=64,
            physical_cores=32,
            memory_available_bytes=128 * 1024**3,
            disk_free_bytes=500 * 1024**3,
            load1=1.0,
            cpu_temperature_c=45.0,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _chunk(
        self, chunk_id: str, kind: str, source_ids: list[str]
    ) -> dict[str, object]:
        return {
            "chunk_id": chunk_id,
            "kind": kind,
            "ordinal": 1,
            "library_rank": 2,
            "library_id": "sqlite",
            "library_version": "3.53.4",
            "workload_stratum_id": "c10-sqlite",
            "cell_count": len(source_ids),
            "program_count_min": 1,
            "program_count_max": 1,
            "requires_h2_round_trip": kind == "canary",
            "source_cell_ids": source_ids,
            "exact_identities": [f"sqlite@3.53.4:{item}" for item in source_ids],
        }

    @staticmethod
    def _write_json(path: Path, value: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def _write_manifest(self) -> None:
        self._write_json(self.manifest_path, self.manifest)

    def _write_qualification(self, *, h2_round_trip: bool = True) -> None:
        qualification = {
            "schema_version": "fidb-bsim-c10-stratum-qualification/v1",
            "status": "pass",
            "plan": {
                "path": "bsim/backfill-c10-v1.toml",
                "sha256": sha256_file(self.plan_path),
            },
            "manifest": {
                "path": "var/c10/materialized-plan.json",
                "sha256": sha256_file(self.manifest_path),
            },
            "dispatch": {
                "path": "bsim/workload-dispatch-c10-v1.toml",
                "sha256": sha256_file(self.dispatch_path),
            },
            "library_id": "sqlite",
            "library_version": "3.53.4",
            "workload_stratum_id": "c10-sqlite",
            "canary_result": {
                "path": "var/c10/sqlite-h2-result.json",
                "sha256": sha256_file(self.canary_result_path),
                "status": "pass",
                "completed": True,
                "h2_round_trip": h2_round_trip,
            },
        }
        self._write_json(self.qualification_path, qualification)

    def _production_receipt(self, now: datetime) -> dict[str, object]:
        return resolve_from_files(
            project_root=self.root,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            chunk_id=str(self.production_chunk["chunk_id"]),
            qualification_path=self.qualification_path,
            hardware=self.hardware,
            now=now,
        )

    def _validate_production_receipt(
        self, receipt: dict[str, object], now: datetime
    ) -> dict[str, object]:
        return validate_resolution_receipt(
            project_root=self.root,
            receipt=receipt,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            chunk_id=str(self.production_chunk["chunk_id"]),
            qualification_path=self.qualification_path,
            now=now,
        )

    def test_production_receipt_is_digest_bound_and_capped_at_ten(self) -> None:
        now = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        receipt = self._production_receipt(now)
        self.assertEqual(receipt["schema_version"], RECEIPT_SCHEMA)
        self.assertEqual(receipt["status"], "pass")
        self.assertEqual(receipt["resolved_workers"], 10)
        self.assertEqual(receipt["valid_until"], "2026-10-12T08:50:00+00:00")
        self.assertEqual(receipt["manifest"]["sha256"], sha256_file(self.manifest_path))
        self.assertEqual(receipt["chunk"]["cell_count"], 10)
        self.assertEqual(len(receipt["chunk"]["canonical_sha256"]), 64)
        self.assertEqual(len(receipt["chunk"]["source_cell_list_sha256"]), 64)
        validated = self._validate_production_receipt(receipt, now)
        self.assertEqual(validated["resolved_workers"], 10)
        self.assertEqual(
            validated["qualification_sha256"], sha256_file(self.qualification_path)
        )

    def test_strict_validator_rejects_sparse_manual_pass(self) -> None:
        now = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        receipt = self._production_receipt(now)
        receipt["live_snapshot"] = {"cpu_temperature_c": 45.0}
        with self.assertRaisesRegex(ValueError, "live_snapshot fields"):
            self._validate_production_receipt(receipt, now)

    def test_strict_validator_recomputes_every_worker_decision_field(self) -> None:
        now = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        mutations = (
            (
                "limits",
                lambda receipt: receipt["limits"].__setitem__("memory_limit", 999),
                "limits differ",
            ),
            (
                "memory-model",
                lambda receipt: receipt["memory_model"].__setitem__(
                    "budgeted_rss_per_worker_bytes", 1
                ),
                "memory model differs",
            ),
            (
                "workers",
                lambda receipt: receipt.__setitem__("resolved_workers", 9),
                "worker count differs",
            ),
            (
                "hardware",
                lambda receipt: receipt["live_snapshot"].__setitem__(
                    "disk_free_bytes", 0
                ),
                "status differs",
            ),
        )
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                receipt = self._production_receipt(now)
                mutate(receipt)
                with self.assertRaisesRegex(ValueError, message):
                    self._validate_production_receipt(receipt, now)

    def test_strict_validator_rejects_stale_or_wrong_authority_bindings(self) -> None:
        created = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        receipt = self._production_receipt(created)
        with self.assertRaisesRegex(ValueError, "stale"):
            self._validate_production_receipt(
                receipt, datetime(2026, 10, 12, 8, 51, tzinfo=UTC)
            )

        receipt = self._production_receipt(created)
        receipt["plan"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "plan does not exactly bind"):
            self._validate_production_receipt(receipt, created)

        receipt = self._production_receipt(created)
        receipt["qualification"]["sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "qualification does not exactly bind"):
            self._validate_production_receipt(receipt, created)

    def test_canary_uses_same_path_without_qualification_and_exactly_one_worker(
        self,
    ) -> None:
        now = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        receipt = resolve_from_files(
            project_root=self.root,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            chunk_id=self.canary_chunk["chunk_id"],
            qualification_path=None,
            hardware=self.hardware,
            now=now,
        )
        self.assertEqual(receipt["resolved_workers"], 1)
        self.assertIsNone(receipt["qualification"])
        validated = validate_resolution_receipt(
            project_root=self.root,
            receipt=receipt,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            chunk_id=str(self.canary_chunk["chunk_id"]),
            qualification_path=None,
            now=now,
        )
        self.assertEqual(validated["resolved_workers"], 1)
        with self.assertRaisesRegex(ValueError, "must not use a qualification"):
            resolve_from_files(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                chunk_id=self.canary_chunk["chunk_id"],
                qualification_path=self.qualification_path,
                hardware=self.hardware,
            )

    def test_production_requires_completed_h2_qualification(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires a qualification"):
            resolve_from_files(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                chunk_id=self.production_chunk["chunk_id"],
                qualification_path=None,
                hardware=self.hardware,
            )
        self._write_qualification(h2_round_trip=False)
        with self.assertRaisesRegex(ValueError, "completed passing H2"):
            resolve_from_files(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                chunk_id=self.production_chunk["chunk_id"],
                qualification_path=self.qualification_path,
                hardware=self.hardware,
            )

    def test_chunk_rejects_mixed_identity_and_out_of_range_program_counts(self) -> None:
        dispatch = tomllib.loads(self.dispatch_path.read_text(encoding="utf-8"))
        dispatch_info = validate_dispatch(self.root, dispatch)
        mixed = deepcopy(self.manifest)
        mixed["work_items"][0]["library_id"] = "openssl"
        with self.assertRaisesRegex(ValueError, "mixed"):
            validate_manifest_chunk(
                mixed, self.production_chunk["chunk_id"], dispatch_info
            )

        outside = deepcopy(self.manifest)
        outside["work_items"][0]["program_count"] = 2
        outside["chunks"]["production_chunks"][0]["program_count_max"] = 2
        with self.assertRaisesRegex(ValueError, "outside"):
            validate_manifest_chunk(
                outside, self.production_chunk["chunk_id"], dispatch_info
            )

    def test_missing_temperature_is_a_blocker_and_cap_never_exceeds_ten(self) -> None:
        dispatch = tomllib.loads(self.dispatch_path.read_text(encoding="utf-8"))
        limits = validate_dispatch(self.root, dispatch)["limits"]
        no_temperature = HardwareSnapshot(
            logical_cpus=128,
            physical_cores=64,
            memory_available_bytes=512 * 1024**3,
            disk_free_bytes=1000 * 1024**3,
            load1=0,
            cpu_temperature_c=None,
        )
        blocked = resolve_worker_count(
            limits=limits,
            observed_peak_rss_per_worker_bytes=1,
            hardware=no_temperature,
            chunk_cells=100,
        )
        self.assertEqual(blocked["resolved_workers"], 0)
        self.assertIn("cpu-temperature-unavailable", blocked["blockers"])
        passing = resolve_worker_count(
            limits=limits,
            observed_peak_rss_per_worker_bytes=1,
            hardware=self.hardware,
            chunk_cells=100,
        )
        self.assertEqual(passing["resolved_workers"], 10)

    def test_dispatch_detects_pinned_benchmark_tampering(self) -> None:
        result = self.root / "bsim/concurrency-canary-openssl-large-2026-10-08.json"
        result.write_text(result.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        dispatch = tomllib.loads(self.dispatch_path.read_text(encoding="utf-8"))
        with self.assertRaisesRegex(ValueError, "result digest mismatch"):
            validate_dispatch(self.root, dispatch)

    def test_temperature_parser_ignores_non_temperature_inputs(self) -> None:
        self.assertIsNone(
            temperature_from_sensors(
                {"chip": {"fan": {"fan1_input": 1500}, "power": {"power1_input": 72}}}
            )
        )

    def test_hardware_probe_uses_only_absolute_reviewed_sensors_path(self) -> None:
        completed = Mock(stdout='{"k10temp": {"Tctl": {"temp1_input": 42.0}}}')
        with (
            patch(
                "fidb_poc.bsim_c10_resources.subprocess.run", return_value=completed
            ) as run,
            patch("fidb_poc.bsim_c10_resources.physical_core_count", return_value=4),
            patch("fidb_poc.bsim_c10_resources.memory_available_bytes", return_value=8),
            patch("fidb_poc.bsim_c10_resources.shutil.disk_usage") as disk,
            patch("fidb_poc.bsim_c10_resources.os.getloadavg", return_value=(0, 0, 0)),
            patch("fidb_poc.bsim_c10_resources.os.cpu_count", return_value=8),
        ):
            disk.return_value.free = 16
            snapshot = live_hardware_snapshot(self.root)
        self.assertEqual(snapshot.cpu_temperature_c, 42.0)
        self.assertEqual(run.call_args.args[0], ["/usr/bin/sensors", "-j"])
        self.assertEqual(
            temperature_from_sensors(
                {
                    "nvme": {"Composite": {"temp1_input": 39.0}},
                    "k10temp-pci": {"Tctl": {"temp1_input": 47.5}},
                }
            ),
            47.5,
        )

    def test_output_is_create_only(self) -> None:
        output = self.root / "var/c10/resolution.json"
        write_receipt_exclusive(output, {"status": "pass"})
        with self.assertRaisesRegex(ValueError, "already exists"):
            write_receipt_exclusive(output, {"status": "blocked"})
        self.assertEqual(
            json.loads(output.read_text(encoding="utf-8"))["status"], "pass"
        )


if __name__ == "__main__":
    unittest.main()
    live_hardware_snapshot,
