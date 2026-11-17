import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fidb_poc.coordinator import (
    BSIM_WORKER_POOLS,
    Coordinator,
    CoordinatorError,
    FID_WORKER_POOLS,
    LeaseConflictError,
    QueueConfig,
    load_queue_config,
    worker_pool_accepts_cell,
    worker_workload_accepts_cell,
)
from fidb_poc.host_capacity import GIB, HostCapacity


class CoordinatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project_root = Path(__file__).resolve().parents[1]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.database = self.directory / "coordinator.sqlite3"

    def tearDown(self):
        self.temporary.cleanup()

    def test_runtime_connection_requires_an_initialized_wal_ledger(self):
        with self.assertRaisesRegex(
            CoordinatorError, "runtime coordinator ledger does not exist"
        ):
            Coordinator(self.database, initialize_schema=False)

        with Coordinator(self.database):
            pass

        with Coordinator(self.database, initialize_schema=False) as coordinator:
            self.assertEqual(coordinator.status()["sync_generation"], 0)

    def test_runtime_status_reads_legacy_state_without_authority_columns(self):
        with Coordinator(self.database):
            pass
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "ALTER TABLE coordinator_state DROP COLUMN config_sha256"
            )
            connection.execute(
                "ALTER TABLE coordinator_state DROP COLUMN arm_authority_id"
            )
            connection.commit()
            legacy_columns = {
                str(row[1])
                for row in connection.execute("PRAGMA table_info(coordinator_state)")
            }
        finally:
            connection.close()

        with Coordinator(self.database, initialize_schema=False) as coordinator:
            status = coordinator.status()

        self.assertIsNone(status["config_sha256"])
        self.assertIsNone(status["arm_authority_id"])
        connection = sqlite3.connect(self.database)
        try:
            observed_columns = {
                str(row[1])
                for row in connection.execute("PRAGMA table_info(coordinator_state)")
            }
        finally:
            connection.close()
        self.assertEqual(observed_columns, legacy_columns)
        self.assertNotIn("config_sha256", observed_columns)
        self.assertNotIn("arm_authority_id", observed_columns)

    def test_typed_coordinator_rejects_foreign_legacy_bsim_ledger(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("CREATE TABLE campaign (schema_version TEXT NOT NULL)")
            connection.execute(
                "INSERT INTO campaign (schema_version) VALUES (?)",
                ("fidb-bsim-work-ledger/v1",),
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(
            CoordinatorError, "not a compatible coordinator ledger"
        ):
            Coordinator(self.database, expected_workload="bsim")

        connection = sqlite3.connect(self.database)
        try:
            tables = {
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        finally:
            connection.close()
        self.assertEqual(tables, {"campaign"})

    def test_runtime_transaction_waits_for_transient_writer_contention(self):
        with Coordinator(self.database):
            pass

        writer_started = threading.Event()
        release_writer = threading.Event()

        def hold_writer() -> None:
            connection = sqlite3.connect(
                self.database,
                timeout=1,
                isolation_level=None,
            )
            try:
                connection.execute("BEGIN IMMEDIATE")
                writer_started.set()
                release_writer.wait(2)
                connection.rollback()
            finally:
                connection.close()

        writer = threading.Thread(target=hold_writer)
        writer.start()
        self.assertTrue(writer_started.wait(1))
        release = threading.Timer(0.1, release_writer.set)
        release.start()
        try:
            with Coordinator(
                self.database,
                busy_timeout_ms=10,
                transaction_retry_seconds=1,
                initialize_schema=False,
            ) as coordinator:
                coordinator.pause("bounded contention test")
                self.assertTrue(coordinator.status()["paused"])
        finally:
            release_writer.set()
            release.join()
            writer.join()

        self.assertFalse(writer.is_alive())

    def write_queue(
        self,
        *,
        filename: str = "priority.toml",
        batches: tuple[tuple[str, str, str], ...] = (
            ("batch-baseline", "coverage baseline", "plans/coverage-baseline.toml"),
        ),
        order: tuple[str, ...] | None = None,
        armed: bool = True,
        max_workers: int = 4,
        lease_seconds: int = 10,
        max_attempts: int = 2,
        batch_extra: str = "",
        queue_extra: str = "",
    ) -> Path:
        path = self.directory / filename
        effective_order = order or tuple(row[0] for row in batches)
        order_toml = ", ".join(f'"{batch_id}"' for batch_id in effective_order)
        tables = []
        for batch_id, name, plan in batches:
            tables.append(
                "\n".join(
                    (
                        "[[batch]]",
                        f'id = "{batch_id}"',
                        f'name = "{name}"',
                        f'plan = "{plan}"',
                        batch_extra,
                    )
                )
            )
        path.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-queue/v1"',
                    'name = "test-priority"',
                    "",
                    "[queue]",
                    f"armed = {str(armed).lower()}",
                    f"max_workers = {max_workers}",
                    f"batch_order = [{order_toml}]",
                    "poll_seconds = 1",
                    f"lease_seconds = {lease_seconds}",
                    f"max_attempts = {max_attempts}",
                    queue_extra,
                    "",
                    *tables,
                )
            ),
            encoding="utf-8",
        )
        return path

    def config(self, path: Path | None = None) -> QueueConfig:
        return load_queue_config(
            path or self.write_queue(),
            self.project_root,
        )

    def bsim_plan(self, *, cells: int = 1) -> dict[str, object]:
        resolved_cells = [
            {
                "id": f"sealed-cell-{position}",
                "matrix": "c10-openssl",
                "kind": "bsim-sealed",
                "status": "planned",
                "routing": {
                    "executor": "bsim-local",
                    "worker_pool": "bsim-local",
                },
            }
            for position in range(1, cells + 1)
        ]
        return {
            "schema_version": "fidb-resolved-plan/v1",
            "name": f"{cells}-bsim-cells",
            "plan_digest": hashlib.sha256(
                f"test-bsim-plan:{cells}".encode("ascii")
            ).hexdigest(),
            "matrices": [{"id": "c10-openssl", "kind": "bsim-sealed"}],
            "cells": resolved_cells,
            "queue_preview": [
                {
                    "position": position,
                    "base_cell": str(cell["id"]),
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
                for position, cell in enumerate(resolved_cells, start=1)
            ],
        }

    def write_mixed_pool_queue(self) -> Path:
        path = self.directory / "mixed-pools.toml"
        path.write_text(
            """schema_version = "fidb-queue/v1"
name = "mixed-pool-routing"

[queue]
armed = true
max_workers = 4
batch_order = ["batch-qemu", "batch-malware", "batch-local", "batch-local-source"]
poll_seconds = 1
lease_seconds = 60
max_attempts = 2

[[batch]]
id = "batch-qemu"
name = "qemu source library"
plan = "plans/coverage-baseline.toml"
matrices = ["uclibc-cross"]

[[batch]]
id = "batch-malware"
name = "malware"
plan = "plans/coverage-baseline.toml"
matrices = ["mirai-ground-truth"]

[[batch]]
id = "batch-local"
name = "local native libraries"
plan = "plans/coverage-baseline.toml"
matrices = ["native-libraries"]

[[batch]]
id = "batch-local-source"
name = "local source library"
plan = "plans/tier0-runtime-foundations.toml"
matrices = ["tier0-uclibc-powerpc"]
""",
            encoding="utf-8",
        )
        return path

    def test_sync_persists_immutable_plans_jobs_events_and_batch_order(self):
        queue_path = self.write_queue(
            batches=(
                (
                    "batch-mirai",
                    "mirai baseline",
                    "plans/mirai-baseline.toml",
                ),
                (
                    "batch-runtime",
                    "runtime foundations",
                    "plans/tier0-runtime-foundations.toml",
                ),
            ),
            order=("batch-runtime", "batch-mirai"),
        )
        with Coordinator(self.database) as coordinator:
            snapshot = coordinator.sync(self.config(queue_path), now=10)
            self.assertEqual(
                [batch["id"] for batch in snapshot["batches"]],
                ["batch-runtime", "batch-mirai"],
            )
            self.assertEqual(len(snapshot["jobs"]), 3)
            self.assertEqual(snapshot["counts"]["queued"], 3)
            self.assertEqual(
                coordinator.connection.execute("SELECT COUNT(*) FROM plans").fetchone()[
                    0
                ],
                2,
            )
            self.assertEqual(
                coordinator.connection.execute(
                    "SELECT COUNT(*) FROM resolved_cells"
                ).fetchone()[0],
                3,
            )
            first_job_id = snapshot["jobs"][0]["job_id"]
            plan_json = coordinator.connection.execute(
                "SELECT plan_json FROM plans ORDER BY plan_digest LIMIT 1"
            ).fetchone()[0]
            self.assertNotIn('"inventory"', plan_json)

        with Coordinator(self.database) as reopened:
            snapshot = reopened.snapshot()
            self.assertEqual(snapshot["jobs"][0]["job_id"], first_job_id)
            self.assertGreater(snapshot["last_event_id"], 0)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                reopened.connection.execute(
                    "UPDATE events SET actor = 'changed' WHERE event_id = 1"
                )

    def test_guarded_virgin_sync_rejects_stale_initializer_without_mutation(self):
        path = self.write_queue(armed=False, batch_extra="executions = 1")
        config = self.config(path)
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        first = Coordinator(self.database, expected_workload="bsim")
        stale = Coordinator(self.database, expected_workload="bsim")
        try:
            initial = first.sync_queue(
                config,
                now=10,
                plan_resolver=resolver,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            before = first.snapshot()

            with self.assertRaisesRegex(
                CoordinatorError, "virgin generation-zero coordinator"
            ):
                stale.sync_queue(
                    config,
                    now=11,
                    plan_resolver=resolver,
                    expected_current_sync_generation=0,
                    expected_current_armed=False,
                    expected_current_config_sha256=None,
                    expected_current_arm_authority_id=None,
                    new_config_sha256="a" * 64,
                    arm_authority_id=None,
                    require_virgin_state=True,
                )

            self.assertEqual(first.snapshot(), before)
            self.assertEqual(initial["config_sha256"], "a" * 64)
            self.assertIsNone(initial["arm_authority_id"])
            synced = [
                event
                for event in first.events()
                if event["event_type"] == "queue.synced"
            ]
            self.assertEqual(len(synced), 1)
            self.assertEqual(synced[0]["payload"]["config_sha256"], "a" * 64)
            self.assertIsNone(synced[0]["payload"]["arm_authority_id"])
        finally:
            stale.close()
            first.close()

    def test_guarded_sync_persists_hash_and_arm_identity_through_recovery_disarm(self):
        disarmed_path = self.write_queue(
            filename="disarmed.toml", armed=False, batch_extra="executions = 1"
        )
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 1"
        )
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(disarmed_path),
                now=10,
                plan_resolver=resolver,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            armed = coordinator.sync_queue(
                self.config(armed_path),
                now=11,
                plan_resolver=resolver,
                expected_current_sync_generation=1,
                expected_current_config_path=disarmed_path,
                expected_current_armed=False,
                expected_current_config_sha256="a" * 64,
                expected_current_arm_authority_id=None,
                new_config_sha256="b" * 64,
                arm_authority_id="arm-v12-test",
            )
            self.assertEqual(armed["config_sha256"], "b" * 64)
            self.assertEqual(armed["arm_authority_id"], "arm-v12-test")
            durable_identity = coordinator.connection.execute(
                "SELECT config_sha256, arm_authority_id FROM coordinator_state "
                "WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(durable_identity), ("b" * 64, "arm-v12-test"))

            coordinator.pause("recovery", now=12)
            recovery_path = self.write_queue(
                filename="armed.toml", armed=False, batch_extra="executions = 1"
            )
            before_recovery = coordinator.snapshot()
            with self.assertRaisesRegex(
                CoordinatorError, "recovery disarm config_sha256 changed"
            ):
                coordinator.disarm_for_recovery(
                    self.config(recovery_path),
                    expected_sync_generation=2,
                    expected_active_jobs=1,
                    expected_live_jobs=0,
                    reason="stale guarded rollback",
                    expected_current_config_sha256="f" * 64,
                    new_config_sha256="c" * 64,
                    now=13,
                )
            self.assertEqual(coordinator.snapshot(), before_recovery)
            recovered = coordinator.disarm_for_recovery(
                self.config(recovery_path),
                expected_sync_generation=2,
                expected_active_jobs=1,
                expected_live_jobs=0,
                reason="guarded rollback",
                expected_current_config_sha256="b" * 64,
                new_config_sha256="c" * 64,
                now=14,
            )

            self.assertFalse(recovered["armed"])
            self.assertEqual(recovered["config_sha256"], "c" * 64)
            self.assertEqual(recovered["arm_authority_id"], "arm-v12-test")
            event = coordinator.events()[-1]
            self.assertEqual(event["event_type"], "queue.recovery-disarmed")
            self.assertEqual(event["payload"]["previous_config_sha256"], "b" * 64)
            self.assertEqual(event["payload"]["config_sha256"], "c" * 64)
            self.assertEqual(event["payload"]["arm_authority_id"], "arm-v12-test")

    def test_guarded_sync_rejects_stale_hash_and_arm_without_mutation(self):
        path = self.write_queue(armed=False, batch_extra="executions = 1")
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(path),
                now=10,
                plan_resolver=resolver,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            before = coordinator.snapshot()
            with self.assertRaisesRegex(CoordinatorError, "config_sha256 changed"):
                coordinator.sync_queue(
                    self.config(path),
                    now=11,
                    plan_resolver=resolver,
                    expected_current_sync_generation=1,
                    expected_current_config_sha256="f" * 64,
                    expected_current_arm_authority_id=None,
                    new_config_sha256="b" * 64,
                    arm_authority_id="arm-must-not-persist",
                )
            self.assertEqual(coordinator.snapshot(), before)

    def test_sync_carries_only_identical_complete_and_quarantined_executions(self):
        with Coordinator(self.database) as coordinator:
            config = self.config()
            initial = coordinator.sync(config, now=10)
            initial_jobs = initial["jobs"]

            complete_unchanged = coordinator.claim("complete-unchanged", now=20)
            assert complete_unchanged is not None
            coordinator.complete(
                complete_unchanged["job_id"],
                complete_unchanged["lease_token"],
                complete_unchanged["lease_generation"],
                now=21,
            )

            complete_changed = coordinator.claim("complete-changed", now=22)
            assert complete_changed is not None
            coordinator.complete(
                complete_changed["job_id"],
                complete_changed["lease_token"],
                complete_changed["lease_generation"],
                now=23,
            )

            quarantined = coordinator.claim("quarantined", now=24)
            assert quarantined is not None
            coordinator.fail(
                quarantined["job_id"],
                quarantined["lease_token"],
                quarantined["lease_generation"],
                "analysis exceeded its measured ceiling",
                retryable=True,
                failure_class="ghidra-import-analysis:PathologicalCellError",
                pathological=True,
                now=25,
            )

            ordinary_failure = coordinator.claim("ordinary-failure", now=26)
            assert ordinary_failure is not None
            coordinator.fail(
                ordinary_failure["job_id"],
                ordinary_failure["lease_token"],
                ordinary_failure["lease_generation"],
                "reviewed adapter failure",
                retryable=False,
                failure_class="build:AdapterError",
                now=27,
            )

            plan = json.loads(
                coordinator.connection.execute(
                    "SELECT plan_json FROM plans"
                ).fetchone()[0]
            )
            plan["plan_digest"] = "f" * 64
            changed_cell = next(
                cell
                for cell in plan["cells"]
                if cell["id"] == complete_changed["base_cell"]
            )
            changed_cell["execution_authority_revision"] = "changed"

            with mock.patch("fidb_poc.coordinator.resolve_plan", return_value=plan):
                refreshed = coordinator.sync(config, now=30)

            active_by_base = {row["base_cell"]: row for row in refreshed["jobs"]}
            self.assertEqual(
                active_by_base[complete_unchanged["base_cell"]]["job_id"],
                complete_unchanged["job_id"],
            )
            self.assertEqual(
                active_by_base[complete_unchanged["base_cell"]]["state"], "complete"
            )
            self.assertNotEqual(
                active_by_base[complete_changed["base_cell"]]["job_id"],
                complete_changed["job_id"],
            )
            self.assertEqual(
                active_by_base[complete_changed["base_cell"]]["state"], "queued"
            )
            self.assertEqual(
                active_by_base[quarantined["base_cell"]]["job_id"],
                quarantined["job_id"],
            )
            self.assertEqual(
                active_by_base[quarantined["base_cell"]]["state"], "failed"
            )
            self.assertNotEqual(
                active_by_base[ordinary_failure["base_cell"]]["job_id"],
                ordinary_failure["job_id"],
            )
            self.assertEqual(
                active_by_base[ordinary_failure["base_cell"]]["state"], "queued"
            )
            self.assertEqual(refreshed["pathological_quarantines"], 1)
            self.assertEqual(len(refreshed["jobs"]), len(initial_jobs))
            carry_events = [
                event
                for event in refreshed["events"]
                if event["event_type"] == "job.execution-carried-forward"
            ]
            self.assertEqual(len(carry_events), 2)
            self.assertEqual(
                {event["payload"]["state"] for event in carry_events},
                {"complete", "failed"},
            )

    def test_queue_rejects_materialized_plan_file_drift(self):
        path = self.write_queue(batch_extra='plan_sha256 = "' + "0" * 64 + '"')

        with self.assertRaisesRegex(ValueError, "plan_sha256 mismatch"):
            self.config(path)

    def test_queue_binds_fixed_performance_profile_to_lease_cap(self):
        path = self.write_queue(
            max_workers=20,
            queue_extra='performance_profile = "reference-host-94g-balanced"',
        )

        config = self.config(path)
        self.assertIsNotNone(config.performance_profile)
        assert config.performance_profile is not None
        self.assertEqual(config.performance_profile.id, "reference-host-94g-balanced")
        self.assertEqual(config.performance_profile.settings.workers, 20)
        self.assertEqual(config.performance_profile.settings.build_jobs_per_cell, 4)
        self.assertEqual(config.performance_profile.settings.ghidra_heap_mib, 4096)

        with Coordinator(self.database) as coordinator:
            status = coordinator.sync(config, now=10)
        self.assertEqual(
            status["performance_profile"]["id"], "reference-host-94g-balanced"
        )

    def test_queue_rejects_performance_profile_worker_drift(self):
        path = self.write_queue(
            max_workers=2,
            queue_extra='performance_profile = "reference-host-94g-balanced"',
        )

        with self.assertRaisesRegex(
            ValueError, "max_workers does not match performance profile"
        ):
            self.config(path)

    def test_runtime_reconfiguration_preserves_synchronized_jobs(self):
        path = self.write_queue(armed=True, max_workers=4, batch_extra="executions = 6")
        with Coordinator(self.database) as coordinator:
            initial = coordinator.sync(self.config(path), now=10)
            job_ids = [row["job_id"] for row in initial["jobs"]]
            generation = initial["sync_generation"]
            coordinator.pause("profile benchmark complete", now=11)

            self.write_queue(armed=False, max_workers=8, batch_extra="executions = 6")
            updated = coordinator.reconfigure_runtime(
                self.config(path),
                expected_sync_generation=generation,
                expected_active_jobs=len(job_ids),
                reason="adopt measured host profile",
                now=12,
            )

            self.assertFalse(updated["armed"])
            self.assertEqual(updated["max_workers"], 8)
            self.assertEqual(updated["sync_generation"], generation)
            self.assertEqual(
                [row["job_id"] for row in coordinator.snapshot()["jobs"]], job_ids
            )
            event = coordinator.events()[-1]
            self.assertEqual(event["event_type"], "queue.runtime-reconfigured")
            self.assertTrue(event["payload"]["execution_generation_preserved"])

    def test_runtime_reconfiguration_rejects_unpaused_or_changed_work(self):
        path = self.write_queue(armed=True, max_workers=4, batch_extra="executions = 6")
        with Coordinator(self.database) as coordinator:
            initial = coordinator.sync(self.config(path), now=10)
            generation = initial["sync_generation"]
            active_jobs = len(initial["jobs"])
            with self.assertRaisesRegex(CoordinatorError, "requires a paused queue"):
                coordinator.reconfigure_runtime(
                    self.config(path),
                    expected_sync_generation=generation,
                    expected_active_jobs=active_jobs,
                    reason="not paused",
                    now=11,
                )

            coordinator.pause("maintenance", now=12)
            changed = self.write_queue(
                batches=(
                    (
                        "batch-runtime",
                        "changed",
                        "plans/coverage-baseline.toml",
                    ),
                ),
                armed=False,
                max_workers=4,
                batch_extra="executions = 6",
            )
            with self.assertRaisesRegex(
                CoordinatorError, "cannot change ordered batch references"
            ):
                coordinator.reconfigure_runtime(
                    self.config(changed),
                    expected_sync_generation=generation,
                    expected_active_jobs=active_jobs,
                    reason="changed workload",
                    now=13,
                )

    def test_recovery_disarm_preserves_live_attempt_for_guarded_requeue(self):
        path = self.write_queue(armed=True, max_workers=4, batch_extra="executions = 6")
        with Coordinator(self.database) as coordinator:
            initial = coordinator.sync(self.config(path), now=10)
            generation = initial["sync_generation"]
            lease = coordinator.claim("stopped-worker", now=11)
            self.assertIsNotNone(lease)
            coordinator.pause("worker pool stopped", now=12)

            self.write_queue(armed=False, max_workers=4, batch_extra="executions = 6")
            status = coordinator.disarm_for_recovery(
                self.config(path),
                expected_sync_generation=generation,
                expected_active_jobs=6,
                expected_live_jobs=1,
                reason="service manager stop",
                now=13,
            )

            self.assertFalse(status["armed"])
            self.assertEqual(status["active_workers"], 1)
            event = coordinator.events()[-1]
            self.assertEqual(event["event_type"], "queue.recovery-disarmed")
            self.assertTrue(event["payload"]["live_evidence_preserved"])

    def test_recovery_disarm_accepts_exact_zero_live_count(self):
        path = self.write_queue(armed=True, max_workers=4, batch_extra="executions = 6")
        with Coordinator(self.database) as coordinator:
            initial = coordinator.sync(self.config(path), now=10)
            coordinator.pause("pre-worker rollback", now=11)

            self.write_queue(armed=False, max_workers=4, batch_extra="executions = 6")
            status = coordinator.disarm_for_recovery(
                self.config(path),
                expected_sync_generation=initial["sync_generation"],
                expected_active_jobs=6,
                expected_live_jobs=0,
                reason="armed queue rollback before workers",
                now=12,
            )

            self.assertFalse(status["armed"])
            self.assertEqual(status["active_workers"], 0)
            event = coordinator.events()[-1]
            self.assertEqual(event["event_type"], "queue.recovery-disarmed")
            self.assertEqual(event["payload"]["live_jobs"], 0)

    def test_recovery_disarm_fails_closed_on_live_count_drift(self):
        path = self.write_queue(armed=True, max_workers=4, batch_extra="executions = 6")
        with Coordinator(self.database) as coordinator:
            initial = coordinator.sync(self.config(path), now=10)
            coordinator.claim("stopped-worker", now=11)
            coordinator.pause("worker pool stopped", now=12)
            self.write_queue(armed=False, max_workers=4, batch_extra="executions = 6")
            with self.assertRaisesRegex(CoordinatorError, "live-job count changed"):
                coordinator.disarm_for_recovery(
                    self.config(path),
                    expected_sync_generation=initial["sync_generation"],
                    expected_active_jobs=6,
                    expected_live_jobs=2,
                    reason="incorrect incident scope",
                    now=13,
                )

    def test_queue_resolves_auto_profile_to_exact_host_settings(self):
        path = self.write_queue(
            max_workers=20,
            queue_extra='performance_profile = "auto"',
        )
        host = HostCapacity(
            system="linux",
            architecture="x86_64",
            physical_cores=16,
            logical_cpus=32,
            smt_siblings=16,
            threads_per_core=2,
            total_memory_bytes=94 * GIB,
            available_memory_bytes=85 * GIB,
            memory_model="dedicated-system-memory",
            cpu_affinity_limited=False,
            cgroup_cpu_quota=None,
            cgroup_memory_limit_bytes=None,
            sources={},
        )
        with mock.patch(
            "fidb_poc.host_capacity.detect_host_capacity", return_value=host
        ):
            config = self.config(path)

        self.assertEqual(config.performance_profile.id, "auto")
        self.assertEqual(config.performance_profile.settings.workers, 20)
        self.assertEqual(
            config.performance_profile.resolution["selector_version"],
            "physical-smt-memory-v1",
        )

    def test_sync_rejects_materialized_queue_identity_drift(self):
        plan = self.project_root / "plans/coverage-baseline.toml"
        digest = hashlib.sha256(plan.read_bytes()).hexdigest()
        path = self.write_queue(
            batch_extra="\n".join(
                (
                    f'plan_sha256 = "{digest}"',
                    'queue_digest = "' + "0" * 64 + '"',
                    "executions = 6",
                )
            )
        )

        with Coordinator(self.database) as coordinator:
            with self.assertRaisesRegex(ValueError, "queue_digest mismatch"):
                coordinator.sync(self.config(path), now=10)

    def test_claim_follows_batch_then_job_order_and_skips_blocked_rows(self):
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
            leases = [
                coordinator.claim(f"worker-{index}", now=20) for index in range(4)
            ]
            self.assertEqual(
                [lease["job_position"] for lease in leases],
                [1, 2, 3, 5],
            )
            self.assertTrue(all(lease is not None for lease in leases))
            self.assertIsNone(coordinator.claim("worker-extra", now=20))
            snapshot = coordinator.snapshot()
            blocked = [job for job in snapshot["jobs"] if job["state"] == "blocked"]
            self.assertEqual([job["position"] for job in blocked], [4, 6])
            self.assertTrue(all(job["attempt_count"] == 0 for job in blocked))

    def test_durable_block_admission_drains_one_batch_per_schedule_window(self):
        path = self.write_queue(
            batches=(
                ("batch-mirai", "mirai", "plans/mirai-baseline.toml"),
                ("batch-bzip2", "bzip2", "plans/bzip2-native.toml"),
            )
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            block = coordinator.start_next_block(
                "2026-09-04T01:00:00+02:00", scheduled=True, now=20
            )
            self.assertEqual(block["batch_id"], "batch-mirai")
            self.assertEqual(
                coordinator.start_next_block(
                    "2026-09-04T01:00:00+02:00", scheduled=True, now=21
                )["batch_id"],
                "batch-mirai",
            )

            lease = coordinator.claim("worker", batch_id=block["batch_id"], now=22)
            self.assertEqual(lease["batch_id"], "batch-mirai")
            coordinator.complete(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                now=23,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=24))
            self.assertFalse(coordinator.execution_block()["active"])
            self.assertIsNone(
                coordinator.start_next_block(
                    "2026-09-04T01:00:00+02:00", scheduled=True, now=25
                )
            )

            manual = coordinator.start_next_block(
                "manual-2026-09-04T12:00:00+02:00", scheduled=False, now=26
            )
            self.assertEqual(manual["batch_id"], "batch-bzip2")
            events = coordinator.events()
            self.assertEqual(
                [
                    event["event_type"]
                    for event in events
                    if event["event_type"].startswith("batch.")
                ],
                ["batch.admitted", "batch.drained", "batch.admitted"],
            )

    def test_claim_fences_same_batch_with_exact_admission_identity(self):
        path = self.write_queue(batch_extra="executions = 1")
        plan = self.bsim_plan()
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
            )
            block = coordinator.start_next_block(
                "admission-one", scheduled=False, now=20
            )
            self.assertIsNotNone(block)
            assert block is not None
            before = coordinator.snapshot()

            with self.assertRaisesRegex(
                CoordinatorError, "differs from expected claim authority"
            ):
                coordinator.claim(
                    "stale-worker",
                    batch_id=str(block["batch_id"]),
                    expected_admission_id="admission-two",
                    workload="bsim",
                    now=21,
                )

            self.assertEqual(coordinator.snapshot(), before)
            lease = coordinator.claim(
                "current-worker",
                batch_id=str(block["batch_id"]),
                expected_admission_id="admission-one",
                workload="bsim",
                now=22,
            )
            self.assertIsNotNone(lease)
            self.assertEqual(
                coordinator.events()[-1]["payload"]["admission_id"],
                "admission-one",
            )

    def test_claim_rechecks_admission_after_read_to_claim_boundary(self):
        path = self.write_queue(
            batches=(
                ("batch-one", "one", "plans/mirai-baseline.toml"),
                ("batch-two", "two", "plans/bzip2-native.toml"),
            ),
            batch_extra="executions = 1",
        )
        plan = self.bsim_plan()
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
            )
            observed = coordinator.start_next_block(
                "admission-before-race", scheduled=False, now=20
            )
            assert observed is not None
            first = coordinator.claim(
                "first-worker",
                batch_id=str(observed["batch_id"]),
                expected_admission_id=str(observed["admission_id"]),
                workload="bsim",
                now=21,
            )
            assert first is not None
            coordinator.complete(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                now=22,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=23))
            current = coordinator.start_next_block(
                "admission-after-race", scheduled=False, now=24
            )
            assert current is not None
            before = coordinator.snapshot()

            with self.assertRaisesRegex(
                CoordinatorError, "differs from expected claim authority"
            ):
                coordinator.claim(
                    "stale-reader",
                    batch_id=str(observed["batch_id"]),
                    expected_admission_id=str(observed["admission_id"]),
                    workload="bsim",
                    now=25,
                )

            self.assertEqual(coordinator.snapshot(), before)
            self.assertEqual(
                coordinator.execution_block()["admission_id"],
                "admission-after-race",
            )

    def test_explicit_block_expectation_rejects_before_admission(self):
        path = self.write_queue(
            batches=(
                ("batch-mirai", "mirai", "plans/mirai-baseline.toml"),
                ("batch-bzip2", "bzip2", "plans/bzip2-native.toml"),
            )
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            events_before = coordinator.events()
            with self.assertRaisesRegex(
                CoordinatorError, "differs from explicit admission"
            ):
                coordinator.start_next_block(
                    "manual-wrong",
                    scheduled=False,
                    expected_batch_id="batch-bzip2",
                    now=20,
                )
            self.assertFalse(coordinator.execution_block()["active"])
            self.assertEqual(coordinator.events(), events_before)

    def test_chaining_schedule_admits_next_batch_after_durable_drain(self):
        path = self.write_queue(
            batches=(
                ("batch-mirai", "mirai", "plans/mirai-baseline.toml"),
                ("batch-bzip2", "bzip2", "plans/bzip2-native.toml"),
            )
        )
        window = "2026-09-04T01:00:00+02:00"
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            first = coordinator.start_next_block(
                window, scheduled=True, allow_scheduled_reentry=True, now=20
            )
            self.assertEqual(first["batch_id"], "batch-mirai")
            lease = coordinator.claim("worker", batch_id="batch-mirai", now=21)
            coordinator.complete(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                now=22,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=23))

            second = coordinator.start_next_block(
                window, scheduled=True, allow_scheduled_reentry=True, now=24
            )
            self.assertEqual(second["batch_id"], "batch-bzip2")

    def test_tail_fill_admits_only_successor_after_primary_queue_is_claimed(self):
        path = self.write_queue(
            batches=(
                ("batch-baseline", "coverage baseline", "plans/coverage-baseline.toml"),
                ("batch-mirai", "mirai", "plans/mirai-baseline.toml"),
            ),
            max_workers=4,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            primary = coordinator.start_next_block(
                "manual:tail-fill", scheduled=False, now=20
            )
            self.assertEqual(primary["batch_id"], "batch-baseline")

            primary_leases = [
                coordinator.claim(f"primary-{index}", batch_id="batch-baseline", now=21)
                for index in range(4)
            ]
            self.assertTrue(all(primary_leases))
            self.assertIsNone(
                coordinator.admit_lookahead_block(
                    "manual:too-busy", minimum_idle_slots=2, now=22
                )
            )
            for lease in primary_leases[:3]:
                coordinator.complete(
                    lease["job_id"],
                    lease["lease_token"],
                    lease["lease_generation"],
                    now=23,
                )

            block = coordinator.admit_lookahead_block(
                "manual:tail-fill:lookahead", minimum_idle_slots=2, now=24
            )
            self.assertEqual(block["lookahead"]["batch_id"], "batch-mirai")
            successor = coordinator.claim(
                "lookahead-worker",
                batch_ids=("batch-baseline", "batch-mirai"),
                now=25,
            )
            self.assertEqual(successor["batch_id"], "batch-mirai")

            final_primary = primary_leases[-1]
            coordinator.complete(
                final_primary["job_id"],
                final_primary["lease_token"],
                final_primary["lease_generation"],
                now=26,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=27))
            promoted = coordinator.execution_block()
            self.assertEqual(promoted["batch_id"], "batch-mirai")
            self.assertFalse(promoted["lookahead"]["active"])

    def test_completed_lookahead_is_cleared_and_legacy_state_recovers(self):
        path = self.write_queue(
            batches=(
                ("batch-one", "one", "plans/mirai-baseline.toml"),
                ("batch-two", "two", "plans/bzip2-native.toml"),
                ("batch-three", "three", "plans/mirai-baseline.toml"),
            ),
            max_workers=4,
            batch_extra="executions = 1",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            coordinator.start_next_block(
                "manual:completed-frontier", scheduled=False, now=20
            )
            primary = coordinator.claim("primary-worker", batch_id="batch-one", now=21)
            coordinator.admit_lookahead_block(
                "manual:completed-frontier:lookahead",
                minimum_idle_slots=1,
                now=22,
            )
            frontier = coordinator.claim(
                "frontier-worker", batch_id="batch-two", now=23
            )
            coordinator.complete(
                frontier["job_id"],
                frontier["lease_token"],
                frontier["lease_generation"],
                now=24,
            )
            coordinator.complete(
                primary["job_id"],
                primary["lease_token"],
                primary["lease_generation"],
                now=25,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=26))
            self.assertFalse(coordinator.execution_block()["lookahead"]["active"])

            coordinator._connection.execute(
                "UPDATE coordinator_state SET lookahead_batch_id = ?, "
                "lookahead_admission_id = ? WHERE singleton = 1",
                ("batch-two", "legacy:completed-frontier"),
            )
            recovered = coordinator.start_next_block(
                "manual:recovered-frontier", scheduled=False, now=27
            )

            self.assertEqual(recovered["batch_id"], "batch-three")
            self.assertFalse(recovered["lookahead"]["active"])
            self.assertEqual(
                [
                    event["event_type"]
                    for event in coordinator.events()
                    if event["event_type"] == "batch.stale-lookahead-cleared"
                ],
                ["batch.stale-lookahead-cleared"],
            )

    def test_tail_fill_rolls_frontier_past_running_pathological_tails(self):
        batches = (
            ("batch-one", "one", "plans/mirai-baseline.toml"),
            ("batch-two", "two", "plans/bzip2-native.toml"),
            ("batch-three", "three", "plans/mirai-baseline.toml"),
            ("batch-four", "four", "plans/mirai-baseline.toml"),
        )
        path = self.write_queue(
            batches=batches,
            max_workers=4,
            batch_extra="executions = 1",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            coordinator.start_next_block(
                "manual:rolling-frontier", scheduled=False, now=20
            )

            first = coordinator.claim("worker-one", batch_id="batch-one", now=21)
            self.assertIsNotNone(first)
            block = coordinator.admit_lookahead_block(
                "manual:rolling-frontier:two", minimum_idle_slots=1, now=22
            )
            self.assertEqual(block["lookahead"]["batch_id"], "batch-two")
            second = coordinator.claim("worker-two", batch_id="batch-two", now=23)
            self.assertIsNotNone(second)

            block = coordinator.admit_lookahead_block(
                "manual:rolling-frontier:three", minimum_idle_slots=1, now=24
            )
            self.assertEqual(block["lookahead"]["batch_id"], "batch-three")
            self.assertEqual(
                [tail["batch_id"] for tail in block["tails"]], ["batch-two"]
            )
            self.assertEqual(
                block["claim_batch_ids"],
                ["batch-one", "batch-two", "batch-three"],
            )
            third = coordinator.claim(
                "worker-three", batch_ids=tuple(block["claim_batch_ids"]), now=25
            )
            self.assertEqual(third["batch_id"], "batch-three")

            block = coordinator.admit_lookahead_block(
                "manual:rolling-frontier:four", minimum_idle_slots=1, now=26
            )
            self.assertEqual(block["lookahead"]["batch_id"], "batch-four")
            self.assertEqual(
                [tail["batch_id"] for tail in block["tails"]],
                ["batch-two", "batch-three"],
            )

            coordinator.complete(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                now=27,
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=28))
            promoted = coordinator.execution_block()

        self.assertEqual(promoted["batch_id"], "batch-two")
        self.assertEqual(promoted["lookahead"]["batch_id"], "batch-four")
        self.assertEqual(
            [tail["batch_id"] for tail in promoted["tails"]], ["batch-three"]
        )
        self.assertEqual(
            promoted["claim_batch_ids"],
            ["batch-two", "batch-three", "batch-four"],
        )

    def test_max_workers_caps_concurrent_leases(self):
        path = self.write_queue(max_workers=2)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            first = coordinator.claim("worker-one", now=20)
            second = coordinator.claim("worker-two", now=20)

            self.assertIsNotNone(first)
            self.assertIsNotNone(second)
            self.assertIsNone(coordinator.claim("worker-three", now=20))
            status = coordinator.status()
            self.assertEqual(status["max_workers"], 2)
            self.assertEqual(status["active_workers"], 2)
            self.assertEqual(status["available_worker_slots"], 0)

            coordinator.complete(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                now=21,
            )
            self.assertIsNotNone(coordinator.claim("worker-three", now=22))

    def test_two_connections_cannot_lease_the_same_job(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),)
        )
        first = Coordinator(self.database)
        second = Coordinator(self.database)
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        first.sync(self.config(path), now=10)

        lease = first.claim("worker-one", now=20)

        self.assertIsNotNone(lease)
        self.assertIsNone(second.claim("worker-two", now=20))
        self.assertEqual(second.get_job(lease["job_id"])["leased_by"], "worker-one")

    def test_library_local_pool_skips_earlier_qemu_and_malware_jobs_atomically(self):
        path = self.write_mixed_pool_queue()
        config = self.config(path)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(config, now=10)

            lease = coordinator.claim("library-worker", pool="library-local", now=20)

            self.assertIsNotNone(lease)
            self.assertEqual(lease["batch_id"], "batch-local")
            self.assertEqual(lease["cell"]["kind"], "native")
            self.assertEqual(lease["cell"]["routing"]["executor"], "native-local")
            snapshot = coordinator.snapshot()
            earlier = [
                job
                for job in snapshot["jobs"]
                if job["batch_id"] in {"batch-qemu", "batch-malware"}
                and job["state"] != "blocked"
            ]
            self.assertEqual(
                [
                    (job["batch_id"], job["state"], job["attempt_count"])
                    for job in earlier
                ],
                [
                    ("batch-qemu", "queued", 0),
                    ("batch-malware", "queued", 0),
                ],
            )
            claimed_event = [
                event
                for event in snapshot["events"]
                if event["event_type"] == "job.claimed"
            ][-1]
            self.assertEqual(claimed_event["payload"]["worker_pool"], "library-local")

            coordinator.claim("library-worker-2", pool="library-local", now=20)
            source_lease = coordinator.claim(
                "library-worker-3", pool="library-local", now=20
            )
            self.assertEqual(source_lease["batch_id"], "batch-local-source")
            self.assertEqual(source_lease["cell"]["kind"], "source-library")
            self.assertEqual(source_lease["cell"]["routing"]["executor"], "local")

        default_database = self.directory / "default-claim.sqlite3"
        with Coordinator(default_database) as coordinator:
            coordinator.sync(config, now=10)
            lease = coordinator.claim("general-worker", now=20)
            self.assertEqual(lease["batch_id"], "batch-qemu")
            self.assertEqual(lease["cell"]["routing"]["executor"], "qemu")

    def test_library_local_pool_accepts_typed_archive_extraction(self):
        self.assertTrue(
            worker_pool_accepts_cell(
                "library-local",
                {
                    "kind": "archive-library",
                    "routing": {"executor": "archive-local"},
                },
            )
        )

    def test_library_local_pool_accepts_qualified_runtime_archives(self):
        self.assertTrue(
            worker_pool_accepts_cell(
                "library-local",
                {
                    "kind": "runtime-library",
                    "routing": {"executor": "runtime-archive-local"},
                },
            )
        )

    def test_native_pools_are_separated_by_reviewed_routing(self):
        linux = {
            "kind": "native",
            "routing": {
                "executor": "native-local",
                "worker_pool": "library-local",
            },
        }
        macos = {
            "kind": "native",
            "routing": {
                "executor": "native-local",
                "worker_pool": "macos-native",
            },
        }
        self.assertTrue(worker_pool_accepts_cell("library-local", linux))
        self.assertFalse(worker_pool_accepts_cell("library-local", macos))
        self.assertTrue(worker_pool_accepts_cell("macos-native", macos))
        self.assertFalse(worker_pool_accepts_cell("macos-native", linux))
        self.assertFalse(
            worker_pool_accepts_cell(
                "library-local",
                {"kind": "archive-library", "routing": {"executor": "local"}},
            )
        )

    def test_bsim_pool_accepts_only_typed_sealed_object_cells(self):
        bsim = {
            "kind": "bsim-sealed",
            "routing": {
                "executor": "bsim-local",
                "worker_pool": "bsim-local",
            },
        }
        self.assertTrue(worker_pool_accepts_cell("bsim-local", bsim))
        self.assertFalse(worker_pool_accepts_cell("library-local", bsim))
        self.assertFalse(
            worker_pool_accepts_cell(
                "bsim-local",
                {
                    "kind": "native",
                    "routing": {
                        "executor": "native-local",
                        "worker_pool": "library-local",
                    },
                },
            )
        )
        self.assertFalse(
            worker_pool_accepts_cell(
                "bsim-local",
                {
                    "kind": "bsim-sealed",
                    "routing": {"executor": "bsim-local"},
                },
            )
        )

    def test_fid_and_bsim_workload_predicates_are_disjoint(self):
        fid = {
            "kind": "malware",
            "routing": {"executor": "qemu"},
        }
        bsim = {
            "kind": "bsim-sealed",
            "routing": {
                "executor": "bsim-local",
                "worker_pool": "bsim-local",
            },
        }
        self.assertEqual(FID_WORKER_POOLS, ("library-local", "macos-native"))
        self.assertEqual(BSIM_WORKER_POOLS, ("bsim-local",))
        self.assertTrue(worker_workload_accepts_cell("fid", fid))
        self.assertFalse(worker_workload_accepts_cell("bsim", fid))
        self.assertTrue(
            worker_workload_accepts_cell(
                "fid",
                {
                    "kind": "native",
                    "routing": {"executor": "native-local"},
                },
            )
        )
        self.assertTrue(worker_workload_accepts_cell("bsim", bsim))
        self.assertFalse(worker_workload_accepts_cell("fid", bsim))
        self.assertFalse(worker_workload_accepts_cell("unknown", fid))

    def test_claim_workload_fence_prevents_fid_worker_leasing_bsim_cell(self):
        plan = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "one-bsim-cell",
            "plan_digest": "b" * 64,
            "matrices": [{"id": "c10-openssl", "kind": "bsim-sealed"}],
            "cells": [
                {
                    "id": "sealed-cell",
                    "matrix": "c10-openssl",
                    "kind": "bsim-sealed",
                    "status": "planned",
                    "routing": {
                        "executor": "bsim-local",
                        "worker_pool": "bsim-local",
                    },
                }
            ],
            "queue_preview": [
                {
                    "position": 1,
                    "base_cell": "sealed-cell",
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
            ],
        }

        def resolve_bsim(*_args, **_kwargs):
            return plan

        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10, plan_resolver=resolve_bsim)
            self.assertIsNone(
                coordinator.claim("ordinary-worker", workload="fid", now=20)
            )
            self.assertEqual(coordinator.status()["counts"]["queued"], 1)
            self.assertEqual(coordinator.snapshot()["attempts"], [])

            lease = coordinator.claim(
                "bsim-worker",
                pool="bsim-local",
                workload="bsim",
                now=21,
            )
            self.assertIsNotNone(lease)
            assert lease is not None
            self.assertEqual(lease["cell"]["kind"], "bsim-sealed")
            identity = coordinator.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(identity), ("bsim", "sync"))

    def test_sync_rejects_mixed_fid_and_bsim_cells_before_state_change(self):
        plan = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "mixed-workload-plan",
            "plan_digest": "d" * 64,
            "matrices": [
                {"id": "ordinary", "kind": "native"},
                {"id": "signatures", "kind": "bsim-sealed"},
            ],
            "cells": [
                {
                    "id": "a-fid-cell",
                    "matrix": "ordinary",
                    "kind": "native",
                    "status": "planned",
                    "routing": {"executor": "native-local"},
                },
                {
                    "id": "z-bsim-cell",
                    "matrix": "signatures",
                    "kind": "bsim-sealed",
                    "status": "planned",
                    "routing": {
                        "executor": "bsim-local",
                        "worker_pool": "bsim-local",
                    },
                },
            ],
            "queue_preview": [
                {
                    "position": index,
                    "base_cell": cell_id,
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
                for index, cell_id in enumerate(("a-fid-cell", "z-bsim-cell"), start=1)
            ],
        }

        with Coordinator(self.database) as coordinator:
            with self.assertRaisesRegex(CoordinatorError, "cannot mix FID and BSim"):
                coordinator.sync(
                    self.config(),
                    now=10,
                    plan_resolver=lambda *_args, **_kwargs: plan,
                )
            self.assertEqual(coordinator.status()["sync_generation"], 0)
            self.assertEqual(sum(coordinator.status()["counts"].values()), 0)
            identity = coordinator.connection.execute(
                "SELECT workload FROM coordinator_workload_identity"
            ).fetchone()
            self.assertIsNone(identity)

    def test_workload_identity_migrates_legacy_fid_ledger_once(self):
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("DROP TABLE coordinator_workload_identity")
            connection.commit()
        finally:
            connection.close()

        with Coordinator(self.database, expected_workload="fid") as coordinator:
            identity = coordinator.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(identity), ("fid", "legacy-inference"))

        with Coordinator(self.database, expected_workload="fid") as coordinator:
            identity = coordinator.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(identity), ("fid", "legacy-inference"))

    def test_runtime_worker_requires_one_time_durable_workload_migration(self):
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("DROP TABLE coordinator_workload_identity")
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(CoordinatorError, "no durable workload identity"):
            Coordinator(
                self.database,
                initialize_schema=False,
                expected_workload="fid",
                require_durable_workload_identity=True,
            )

        with Coordinator(self.database, expected_workload="fid") as coordinator:
            identity = coordinator.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(identity), ("fid", "legacy-inference"))

        with Coordinator(
            self.database,
            initialize_schema=False,
            expected_workload="fid",
            require_durable_workload_identity=True,
        ) as coordinator:
            self.assertEqual(coordinator.status()["sync_generation"], 1)

    def test_durable_workload_identity_is_immutable(self):
        with Coordinator(self.database, expected_workload="fid") as coordinator:
            coordinator.sync(self.config(), now=10)
            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "workload identity is immutable"
            ):
                coordinator.connection.execute(
                    "UPDATE coordinator_workload_identity SET workload = 'bsim' "
                    "WHERE singleton = 1"
                )

        with Coordinator(self.database, expected_workload="fid") as coordinator:
            identity = coordinator.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(tuple(identity), ("fid", "sync"))

    def test_cross_workload_resync_is_rejected_atomically(self):
        bsim_plan = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "one-bsim-cell",
            "plan_digest": "e" * 64,
            "matrices": [{"id": "signatures", "kind": "bsim-sealed"}],
            "cells": [
                {
                    "id": "sealed-cell",
                    "matrix": "signatures",
                    "kind": "bsim-sealed",
                    "status": "planned",
                    "routing": {
                        "executor": "bsim-local",
                        "worker_pool": "bsim-local",
                    },
                }
            ],
            "queue_preview": [
                {
                    "position": 1,
                    "base_cell": "sealed-cell",
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
            ],
        }

        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
            before = coordinator.snapshot()
            with self.assertRaisesRegex(
                CoordinatorError, "differs from coordinator ledger identity"
            ):
                coordinator.sync(
                    self.config(),
                    now=20,
                    plan_resolver=lambda *_args, **_kwargs: bsim_plan,
                )
            after = coordinator.snapshot()

        self.assertEqual(after, before)

    def test_open_fid_coordinator_rechecks_identity_before_mutation(self):
        bsim_plan = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "one-bsim-cell",
            "plan_digest": "f" * 64,
            "matrices": [{"id": "signatures", "kind": "bsim-sealed"}],
            "cells": [
                {
                    "id": "sealed-cell",
                    "matrix": "signatures",
                    "kind": "bsim-sealed",
                    "status": "planned",
                    "routing": {
                        "executor": "bsim-local",
                        "worker_pool": "bsim-local",
                    },
                }
            ],
            "queue_preview": [
                {
                    "position": 1,
                    "base_cell": "sealed-cell",
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
            ],
        }

        fid = Coordinator(self.database, expected_workload="fid")
        bsim = Coordinator(self.database, expected_workload="bsim")
        try:
            with self.assertRaisesRegex(
                CoordinatorError, "differs from required coordinator workload"
            ):
                fid.sync(
                    self.config(),
                    now=9,
                    plan_resolver=lambda *_args, **_kwargs: bsim_plan,
                )
            self.assertEqual(fid.status()["sync_generation"], 0)
            bsim.sync(
                self.config(),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: bsim_plan,
            )
            with self.assertRaisesRegex(
                CoordinatorError, "differs from required workload"
            ):
                fid.status()
            with self.assertRaisesRegex(
                CoordinatorError, "differs from required workload"
            ):
                fid.pause("must not cross workload boundary", now=20)
            self.assertFalse(bsim.status()["paused"])
        finally:
            bsim.close()
            fid.close()

    def test_pristine_coordinator_can_bind_fid_workload_on_retry(self):
        with Coordinator(self.database) as coordinator:
            self.assertEqual(coordinator.status()["sync_generation"], 0)
        with Coordinator(self.database, expected_workload="fid") as coordinator:
            coordinator.sync(self.config(), now=10)
            identity = coordinator.connection.execute(
                "SELECT workload FROM coordinator_workload_identity "
                "WHERE singleton = 1"
            ).fetchone()
            self.assertEqual(identity["workload"], "fid")

    def test_unknown_worker_pool_fails_without_mutating_jobs(self):
        path = self.write_mixed_pool_queue()
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            before = coordinator.snapshot()

            with self.assertRaisesRegex(ValueError, "unsupported worker pool"):
                coordinator.claim("worker", pool="anything", now=20)

            after = coordinator.snapshot()
        self.assertEqual(before["counts"], after["counts"])
        self.assertEqual(before["attempts"], after["attempts"])

    def test_worker_registration_and_heartbeat_are_persistent_and_credential_free(self):
        with Coordinator(self.database) as coordinator:
            registered = coordinator.touch_worker(
                "remote-linux-1",
                transport="remote-http",
                pools=("library-local",),
                metadata={"last_operation": "claim"},
                now=10,
            )
            heartbeat = coordinator.touch_worker(
                "remote-linux-1",
                transport="remote-http",
                pools=("library-local",),
                metadata={"last_operation": "renew"},
                now=20,
            )

        with Coordinator(self.database) as reopened:
            snapshot = reopened.snapshot()
            identity = reopened.connection.execute(
                "SELECT workload, established_from "
                "FROM coordinator_workload_identity WHERE singleton = 1"
            ).fetchone()

        self.assertEqual(registered["registered_at"], "1970-01-01T00:00:10+00:00")
        self.assertEqual(heartbeat["last_seen_at"], "1970-01-01T00:00:20+00:00")
        self.assertEqual(heartbeat["metadata"]["last_operation"], "renew")
        self.assertEqual(len(snapshot["workers"]), 1)
        self.assertEqual(tuple(identity), ("fid", "worker-registration"))
        self.assertNotIn("token", json.dumps(snapshot["workers"]))
        self.assertEqual(
            len(
                [
                    event
                    for event in snapshot["events"]
                    if event["event_type"] == "worker.registered"
                ]
            ),
            1,
        )

    def test_expired_lease_requeues_then_stops_at_retry_cap(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=2,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            first = coordinator.claim("worker-one", now=100)
            self.assertEqual(coordinator.recover_expired(now=111), 1)
            self.assertEqual(coordinator.get_job(first["job_id"])["state"], "queued")

            second = coordinator.claim("worker-two", now=111)
            self.assertEqual(second["job_id"], first["job_id"])
            self.assertEqual(second["lease_generation"], 2)
            self.assertNotEqual(second["lease_token"], first["lease_token"])
            self.assertEqual(coordinator.recover_expired(now=122), 1)
            self.assertEqual(coordinator.get_job(first["job_id"])["state"], "failed")
            self.assertIsNone(coordinator.claim("worker-three", now=123))
            attempts = coordinator.snapshot()["attempts"]
            self.assertEqual([row["state"] for row in attempts], ["expired", "expired"])

            bounded = coordinator.snapshot(attempt_limit=1)
            self.assertEqual(len(bounded["attempts"]), 1)
            self.assertEqual(bounded["attempts_total"], 2)
            self.assertTrue(bounded["attempts_truncated"])
            self.assertEqual(bounded["attempts"][0]["attempt_number"], 2)

    def test_bsim_automatic_expiry_pauses_once_and_preserves_peer_progress(self):
        path = self.write_queue(
            max_workers=3,
            lease_seconds=10,
            max_attempts=2,
            batch_extra="executions = 3",
        )
        plan = self.bsim_plan(cells=3)
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
            )
            expired = coordinator.claim("expired-worker", workload="bsim", now=100)
            live = coordinator.claim("live-worker", workload="bsim", now=105)
            assert expired is not None
            assert live is not None

            self.assertIsNone(
                coordinator.claim("spare-worker", workload="bsim", now=111)
            )
            self.assertIsNone(
                coordinator.claim("second-spare-worker", workload="bsim", now=112)
            )
            stopped = coordinator.status()
            self.assertTrue(stopped["paused"])
            self.assertEqual(stopped["counts"]["leased"], 2)
            self.assertEqual(coordinator.get_job(expired["job_id"])["state"], "leased")
            self.assertEqual(
                [row["state"] for row in coordinator.snapshot()["attempts"]],
                ["leased", "leased"],
            )
            paused = [
                event
                for event in coordinator.events()
                if event["event_type"] == "queue.paused"
            ]
            self.assertEqual(len(paused), 1)
            self.assertFalse(paused[0]["payload"]["automatic_recovery"])
            self.assertTrue(paused[0]["payload"]["expired_evidence_preserved"])

            coordinator.complete(
                live["job_id"],
                live["lease_token"],
                live["lease_generation"],
                now=112,
            )
            self.assertEqual(coordinator.get_job(live["job_id"])["state"], "complete")
            self.assertEqual(
                coordinator.recover_expired(
                    now=112,
                    expected_count=1,
                    pause_reason="reviewed BSim expiry recovery",
                ),
                1,
            )
            recovered = coordinator.status()
            self.assertTrue(recovered["paused"])
            self.assertEqual(coordinator.get_job(expired["job_id"])["state"], "queued")
            attempts = {
                row["job_id"]: row["state"]
                for row in coordinator.snapshot()["attempts"]
            }
            self.assertEqual(attempts[expired["job_id"]], "expired")
            self.assertEqual(attempts[live["job_id"]], "complete")
            self.assertEqual(
                len(
                    [
                        event
                        for event in coordinator.events()
                        if event["event_type"] == "queue.paused"
                    ]
                ),
                1,
            )

    def test_fid_claim_still_recovers_expired_lease_automatically(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=2,
        )
        with Coordinator(self.database, expected_workload="fid") as coordinator:
            coordinator.sync(self.config(path), now=10)
            stale = coordinator.claim("stale-worker", workload="fid", now=100)
            current = coordinator.claim("current-worker", workload="fid", now=111)
            assert stale is not None
            assert current is not None
            self.assertEqual(current["job_id"], stale["job_id"])
            self.assertEqual(current["lease_generation"], 2)
            self.assertFalse(coordinator.status()["paused"])
            attempts = coordinator.snapshot()["attempts"]
            self.assertEqual([row["state"] for row in attempts], ["expired", "leased"])

    def test_expected_expired_recovery_count_rejects_before_mutation(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=2,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=100)
            before = coordinator.snapshot()

            with self.assertRaisesRegex(
                CoordinatorError, "recovery count differs from expectation"
            ):
                coordinator.recover_expired(now=111, expected_count=2)

            after = coordinator.snapshot()
            self.assertEqual(after, before)
            self.assertEqual(coordinator.get_job(lease["job_id"])["state"], "leased")
            self.assertEqual(coordinator.recover_expired(now=111, expected_count=1), 1)

    def test_expired_recovery_pauses_atomically_before_requeue(self):
        path = self.write_queue(lease_seconds=10)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=100)
            self.assertIsNotNone(lease)
            self.assertEqual(
                coordinator.recover_expired(
                    now=111,
                    expected_count=1,
                    pause_reason="BSim expiry stop",
                ),
                1,
            )
            self.assertTrue(coordinator.status()["paused"])
            self.assertIsNone(coordinator.claim("worker-two", now=112))
            events = coordinator.events()
            paused = [row for row in events if row["event_type"] == "queue.paused"]
            self.assertEqual(1, len(paused))
            self.assertTrue(paused[0]["payload"]["atomic_with_expired_recovery"])

    def test_retry_backoff_is_durable_exponential_and_capped(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=4,
            queue_extra="retry_backoff_seconds = 30\nretry_backoff_max_seconds = 60",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            first = coordinator.claim("worker-one", now=20)
            coordinator.fail(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                "transient one",
                now=21,
            )
            waiting = coordinator.get_job(first["job_id"])
            self.assertEqual(waiting["eligible_at"], 51)
            self.assertIsNone(coordinator.claim("worker-two", now=50.999))

        with Coordinator(self.database) as reopened:
            second = reopened.claim("worker-two", now=51)
            self.assertEqual(second["job_id"], first["job_id"])
            reopened.fail(
                second["job_id"],
                second["lease_token"],
                second["lease_generation"],
                "transient two",
                now=52,
            )
            self.assertEqual(reopened.get_job(first["job_id"])["eligible_at"], 112)
            self.assertIsNone(reopened.claim("worker-three", now=111.999))
            third = reopened.claim("worker-three", now=112)
            reopened.fail(
                third["job_id"],
                third["lease_token"],
                third["lease_generation"],
                "transient three",
                now=113,
            )
            self.assertEqual(reopened.get_job(first["job_id"])["eligible_at"], 173)
            event = reopened.events()[-1]
            self.assertEqual(event["payload"]["retry_delay_seconds"], 60)
            self.assertEqual(event["payload"]["eligible_at"], 173)

    def test_retry_backoff_configuration_fails_closed(self):
        valid_batch = (("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),)
        cases = (
            ("negative", "retry_backoff_seconds = -1", "non-negative integer"),
            (
                "max below base",
                "retry_backoff_seconds = 30\nretry_backoff_max_seconds = 10",
                "must be at least",
            ),
        )
        for label, extra, message in cases:
            with self.subTest(label=label):
                path = self.write_queue(
                    filename=f"retry-{label}.toml",
                    batches=valid_batch,
                    queue_extra=extra,
                )
                with self.assertRaisesRegex(ValueError, message):
                    QueueConfig.load(path, self.project_root)

    def test_authority_failure_circuit_breaker_pauses_new_claims(self):
        path = self.write_queue(
            queue_extra="authority_failure_threshold = 3",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            failed_jobs = []
            for position in range(3):
                lease = coordinator.claim(f"worker-{position}", now=20 + position)
                self.assertIsNotNone(lease)
                failed_jobs.append(lease["job_id"])
                coordinator.fail(
                    lease["job_id"],
                    lease["lease_token"],
                    lease["lease_generation"],
                    "queued authority no longer matches",
                    retryable=False,
                    failure_class="authority-resolution:CellResolutionError",
                    now=20.5 + position,
                )
                self.assertEqual(coordinator.status()["paused"], position == 2)

            self.assertIsNone(coordinator.claim("worker-blocked", now=30))
            self.assertEqual(
                coordinator.get_job(failed_jobs[-1])["failure_class"],
                "authority-resolution:CellResolutionError",
            )
            circuit_events = [
                event
                for event in coordinator.events()
                if event["event_type"] == "queue.circuit-opened"
            ]

        self.assertEqual(len(circuit_events), 1)
        self.assertEqual(circuit_events[0]["payload"]["failure_count"], 3)
        self.assertEqual(circuit_events[0]["payload"]["threshold"], 3)

    def test_success_only_drain_requires_exact_complete_population(self):
        plan = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "one-cell-plan",
            "plan_digest": "e" * 64,
            "matrices": [{"id": "one", "kind": "native"}],
            "cells": [
                {
                    "id": "one-cell",
                    "matrix": "one",
                    "kind": "native",
                    "status": "planned",
                    "blockers": [],
                    "routing": {"executor": "native-local"},
                }
            ],
            "queue_preview": [
                {
                    "position": 1,
                    "base_cell": "one-cell",
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
            ],
        }
        with Coordinator(self.database) as coordinator:
            coordinator.sync(
                self.config(),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
            )
            block = coordinator.start_next_block(
                "success-only", scheduled=False, now=11
            )
            lease = coordinator.claim("worker", batch_id=block["batch_id"], now=12)
            coordinator.complete(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                now=13,
            )
            self.assertFalse(
                coordinator.finish_active_block_if_drained(expected_complete=2, now=14)
            )
            self.assertTrue(coordinator.execution_block()["active"])
            self.assertTrue(
                coordinator.finish_active_block_if_drained(expected_complete=1, now=15)
            )
            self.assertFalse(coordinator.execution_block()["active"])

    def test_worker_failure_can_pause_atomically_before_another_claim(self):
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
            lease = coordinator.claim("worker-one", now=20)
            self.assertIsNotNone(lease)
            coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "capture failed",
                retryable=True,
                failure_class="bsim:test",
                pause_reason="BSim stop on first failure",
                now=21,
            )
            self.assertTrue(coordinator.status()["paused"])
            self.assertIsNone(coordinator.claim("worker-two", now=22))
            paused = [
                row
                for row in coordinator.events()
                if row["event_type"] == "queue.paused"
            ]
            self.assertEqual(1, len(paused))
            self.assertTrue(paused[0]["payload"]["atomic_with_job_failure"])

    def test_terminal_cell_failure_is_quarantined_without_pausing_batch(self):
        path = self.write_queue(
            max_attempts=2,
            batch_extra="executions = 1",
        )
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: self.bsim_plan(cells=1),
            )
            coordinator.start_next_block("a" * 64, scheduled=False, now=11)
            first = coordinator.claim("worker-one", now=20)
            coordinator.fail(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                "capture process failed",
                retryable=True,
                failure_class="bsim-cell:BSimCaptureProcessError",
                quarantine_on_terminal=True,
                now=21,
            )
            after_retry = coordinator.status()
            self.assertFalse(after_retry["paused"])
            self.assertEqual(0, after_retry["pathological_quarantines"])

            second = coordinator.claim("worker-two", now=400)
            self.assertEqual(first["job_id"], second["job_id"])
            coordinator.fail(
                second["job_id"],
                second["lease_token"],
                second["lease_generation"],
                "capture process failed again",
                retryable=True,
                failure_class="bsim-cell:BSimCaptureProcessError",
                quarantine_on_terminal=True,
                now=401,
            )
            terminal = coordinator.status()
            self.assertFalse(terminal["paused"])
            self.assertEqual(1, terminal["counts"]["failed"])
            self.assertEqual(1, terminal["pathological_quarantines"])
            sequencer = coordinator.sequencer_status()
            self.assertEqual("batch-baseline", sequencer["batches"][0]["batch_id"])
            self.assertEqual(1, sequencer["batches"][0]["counts"]["failed"])
            self.assertEqual(1, sequencer["batches"][0]["active_quarantines"])
            self.assertTrue(
                coordinator.finish_active_block_if_drained(
                    expected_terminal=1,
                    now=402,
                )
            )
            events = coordinator.events()

        quarantine = next(
            event
            for event in events
            if event["event_type"] == "job.pathological-quarantined"
        )
        self.assertEqual(
            "batch-baseline-failures",
            quarantine["payload"]["recovery_batch_id"],
        )

    def test_bsim_retries_are_breadth_first_attempt_rounds(self):
        path = self.write_queue(
            max_attempts=3,
            batch_extra="executions = 2",
        )
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: self.bsim_plan(cells=2),
            )
            coordinator.start_next_block("a" * 64, scheduled=False, now=11)
            first = coordinator.claim("round-one-a", workload="bsim", now=20)
            coordinator.fail(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                "first cell failed in round one",
                retryable=True,
                now=21,
            )

            untouched = coordinator.claim("round-one-b", workload="bsim", now=400)

            self.assertNotEqual(first["job_id"], untouched["job_id"])
            self.assertEqual(1, untouched["attempt_number"])
            coordinator.fail(
                untouched["job_id"],
                untouched["lease_token"],
                untouched["lease_generation"],
                "second cell failed in round one",
                retryable=True,
                now=401,
            )
            round_two = coordinator.claim("round-two-a", workload="bsim", now=800)
            self.assertEqual(first["job_id"], round_two["job_id"])
            self.assertEqual(2, round_two["attempt_number"])

    def test_terminal_drain_rejects_unquarantined_failure(self):
        path = self.write_queue(batch_extra="executions = 1")
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync(
                self.config(path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: self.bsim_plan(cells=1),
            )
            coordinator.start_next_block("a" * 64, scheduled=False, now=11)
            lease = coordinator.claim("worker", now=20)
            coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "systemic integrity failure",
                retryable=False,
                failure_class="bsim-systemic:BSimQueueCliError",
                now=21,
            )
            self.assertFalse(
                coordinator.finish_active_block_if_drained(
                    expected_terminal=1,
                    now=22,
                )
            )

    def test_authority_failure_circuit_breaker_groups_normalized_classes(self):
        path = self.write_queue(
            queue_extra="authority_failure_threshold = 3",
        )
        classes = (
            "authority-resolution:CellResolutionError",
            "authority-resolution:CellResolutionError",
            "authority-resolution:ValueError",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            for position, failure_class in enumerate(classes):
                lease = coordinator.claim(f"worker-{position}", now=20 + position)
                coordinator.fail(
                    lease["job_id"],
                    lease["lease_token"],
                    lease["lease_generation"],
                    "authority failure with cell-specific details",
                    retryable=False,
                    failure_class=failure_class,
                    now=20.5 + position,
                )

            self.assertFalse(coordinator.status()["paused"])
            self.assertIsNotNone(coordinator.claim("worker-next", now=30))

    def test_authority_failure_threshold_configuration_fails_closed(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            queue_extra="authority_failure_threshold = -1",
        )
        with self.assertRaisesRegex(ValueError, "non-negative integer"):
            QueueConfig.load(path, self.project_root)

    def test_operator_requeue_preserves_failed_attempt_evidence(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "deterministic authority failure",
                retryable=False,
                failure_class="authority-resolution:CellResolutionError",
                now=21,
            )
            coordinator.sync(self.config(disarmed_path), now=22)
            coordinator.pause("reviewed recovery", now=23)
            before = coordinator.snapshot()

            result = coordinator.requeue_failed_batch(
                "batch-baseline",
                1,
                "canonical resolver regression repaired",
                now=24,
            )
            after = coordinator.snapshot()

        self.assertEqual(result["requeued"], 1)
        self.assertTrue(result["attempt_evidence_preserved"])
        recovered = next(
            job for job in after["jobs"] if job["job_id"] == lease["job_id"]
        )
        self.assertEqual(recovered["state"], "queued")
        self.assertEqual(recovered["attempt_count"], 1)
        self.assertIsNone(recovered["error"])
        self.assertIsNone(recovered["failure_class"])
        self.assertEqual(after["attempts"], before["attempts"])
        self.assertEqual(after["counts"]["failed"], before["counts"]["failed"] - 1)
        self.assertEqual(after["counts"]["queued"], before["counts"]["queued"] + 1)
        self.assertEqual(
            [event["event_type"] for event in after["events"][-2:]],
            ["job.operator-requeued", "batch.failed-jobs-requeued"],
        )

    def test_operator_requeue_can_claim_after_automatic_attempt_ceiling(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True, max_attempts=1)
        disarmed_path = self.write_queue(
            filename="disarmed.toml", armed=False, max_attempts=1
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            first = coordinator.claim("worker-one", now=20)
            coordinator.fail(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                "exhausted failure",
                retryable=True,
                now=21,
            )
            coordinator.sync(self.config(disarmed_path), now=22)
            coordinator.pause("reviewed recovery", now=23)
            coordinator.requeue_failed_batch(
                "batch-baseline", 1, "verified repair", now=24
            )
            coordinator.sync(self.config(armed_path), now=25)
            coordinator.resume(now=26)

            recovered = coordinator.claim("worker-two", now=27)
            self.assertIsNotNone(recovered)
            self.assertEqual(recovered["attempt_number"], 2)
            terminal = coordinator.fail(
                recovered["job_id"],
                recovered["lease_token"],
                recovered["lease_generation"],
                "recovery still failed",
                retryable=True,
                now=28,
            )
            snapshot = coordinator.snapshot()

        self.assertEqual(terminal["state"], "failed")
        self.assertEqual(len(snapshot["attempts"]), 2)

    def test_operator_requeue_can_recover_the_paused_active_batch(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            block = coordinator.start_next_block(
                "manual:recovery-test", scheduled=False, now=11
            )
            lease = coordinator.claim("worker-one", batch_id=block["batch_id"], now=20)
            coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "failure in the active batch",
                retryable=False,
                now=21,
            )
            coordinator.sync(self.config(disarmed_path), now=22)
            coordinator.pause("review active batch recovery", now=23)

            result = coordinator.requeue_failed_batch(
                "batch-baseline", 1, "active batch repair verified", now=24
            )
            status = coordinator.status()

        self.assertEqual(result["requeued"], 1)
        self.assertEqual(status["execution_block"]["batch_id"], "batch-baseline")
        self.assertEqual(status["execution_block"]["counts"]["queued"], 4)
        self.assertEqual(status["execution_block"]["counts"]["failed"], 0)

    def test_pathological_timeout_is_quarantined_without_retry(self):
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(), now=10)
            lease = coordinator.claim("worker-one", now=20)
            terminal = coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "analysis exceeded both ceilings",
                retryable=True,
                failure_class="ghidra-import-analysis:PathologicalCellError",
                pathological=True,
                now=21,
            )
            event_types = [row["event_type"] for row in coordinator.events()]

        self.assertEqual(terminal["state"], "failed")
        self.assertEqual(terminal["attempt_count"], 1)
        self.assertIn("job.pathological-quarantined", event_types)

    def test_operator_quarantine_and_release_preserve_attempt_history(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            block = coordinator.start_next_block(
                "manual:pathology", scheduled=False, now=11
            )
            jobs = [
                row["job_id"]
                for row in coordinator.snapshot()["jobs"]
                if row["batch_id"] == block["batch_id"]
            ][:2]
            coordinator.sync(self.config(disarmed_path), now=12)
            coordinator.pause("review pathology", now=13)
            quarantined = coordinator.quarantine_pathological_jobs(
                "batch-baseline", tuple(jobs), 2, "measured timeout", now=14
            )
            self.assertTrue(coordinator.finish_active_block_if_drained(now=15) is False)
            released = coordinator.release_pathological_quarantine(
                "batch-baseline", 2, "fallback canary passed", now=16
            )
            snapshot = coordinator.snapshot()

        self.assertEqual(quarantined["quarantined"], 2)
        self.assertEqual(released["released"], 2)
        by_id = {row["job_id"]: row for row in snapshot["jobs"]}
        self.assertTrue(all(by_id[job_id]["state"] == "queued" for job_id in jobs))

    def test_pathological_quarantine_can_atomically_pause_disarmed_queue(self):
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(disarmed_path), now=10)
            job_id = coordinator.snapshot()["jobs"][0]["job_id"]
            quarantined = coordinator.quarantine_pathological_jobs(
                "batch-baseline",
                (job_id,),
                1,
                "reviewed deterministic failure",
                pause_if_disarmed=True,
                now=11,
            )
            status = coordinator.status()
            paused = [
                row
                for row in coordinator.events()
                if row["event_type"] == "queue.paused"
            ]

        self.assertEqual(1, quarantined["quarantined"])
        self.assertTrue(status["paused"])
        self.assertFalse(status["armed"])
        self.assertEqual(1, status["counts"]["failed"])
        self.assertEqual(1, len(paused))
        self.assertTrue(paused[0]["payload"]["atomic_with_pathological_quarantine"])

    def test_reviewed_recovery_quarantines_exact_retry_and_resumes_atomically(self):
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 2"
        )
        plan = self.bsim_plan(cells=2)
        config_sha256 = "a" * 64
        arm_authority_id = "b" * 64
        admission_id = "c" * 64
        failure = "BSimCaptureProcessError: deterministic reconciliation failure"
        failure_sha256 = hashlib.sha256(failure.encode("utf-8")).hexdigest()
        counts = {
            "blocked": 0,
            "complete": 1,
            "failed": 0,
            "leased": 0,
            "queued": 1,
            "running": 0,
        }

        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(armed_path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256=config_sha256,
                arm_authority_id=arm_authority_id,
                require_virgin_state=True,
            )
            coordinator.start_next_block(
                admission_id,
                scheduled=False,
                expected_batch_id="batch-baseline",
                now=11,
            )
            completed = coordinator.claim(
                "worker-one", batch_id="batch-baseline", now=20
            )
            coordinator.complete(
                completed["job_id"],
                completed["lease_token"],
                completed["lease_generation"],
                now=21,
            )
            failed = coordinator.claim("worker-two", batch_id="batch-baseline", now=22)
            coordinator.fail(
                failed["job_id"],
                failed["lease_token"],
                failed["lease_generation"],
                failure,
                retryable=True,
                failure_class="bsim:BSimCaptureProcessError",
                pause_reason="BSim dispatch stopped on first failure",
                now=23,
            )
            failed_job = coordinator.get_job(failed["job_id"])

            before = coordinator.snapshot()
            wrong_counts = dict(counts)
            wrong_counts["queued"] = 2
            with self.assertRaisesRegex(CoordinatorError, "batch counts drifted"):
                coordinator.recover_armed_pathological_retry(
                    "batch-baseline",
                    failed["job_id"],
                    "reviewed deterministic Ghidra failure",
                    expected_sync_generation=1,
                    expected_config_sha256=config_sha256,
                    expected_arm_authority_id=arm_authority_id,
                    expected_admission_id=admission_id,
                    expected_plan_digest=plan["plan_digest"],
                    expected_base_cell_id=failed_job["base_cell"],
                    expected_position=failed_job["position"],
                    expected_attempt_count=1,
                    expected_failure_class="bsim:BSimCaptureProcessError",
                    expected_error_sha256=failure_sha256,
                    expected_counts=wrong_counts,
                    expected_active_quarantines=0,
                    recovery_authority_sha256="d" * 64,
                    now=24,
                )
            self.assertEqual(before, coordinator.snapshot())

            result = coordinator.recover_armed_pathological_retry(
                "batch-baseline",
                failed["job_id"],
                "reviewed deterministic Ghidra failure",
                expected_sync_generation=1,
                expected_config_sha256=config_sha256,
                expected_arm_authority_id=arm_authority_id,
                expected_admission_id=admission_id,
                expected_plan_digest=plan["plan_digest"],
                expected_base_cell_id=failed_job["base_cell"],
                expected_position=failed_job["position"],
                expected_attempt_count=1,
                expected_failure_class="bsim:BSimCaptureProcessError",
                expected_error_sha256=failure_sha256,
                expected_counts=counts,
                expected_active_quarantines=0,
                recovery_authority_sha256="d" * 64,
                now=25,
            )
            after = coordinator.snapshot()

        recovered = next(
            row for row in after["jobs"] if row["job_id"] == failed["job_id"]
        )
        self.assertTrue(result["resumed"])
        self.assertFalse(after["paused"])
        self.assertEqual("failed", recovered["state"])
        self.assertEqual(failure, recovered["error"])
        self.assertEqual(
            "pathological:reviewed-reconciliation", recovered["failure_class"]
        )
        self.assertEqual(before["attempts"], after["attempts"])
        self.assertEqual(1, after["counts"]["complete"])
        self.assertEqual(1, after["counts"]["failed"])
        self.assertEqual(1, after["pathological_quarantines"])
        self.assertEqual(
            [
                "job.pathological-quarantined",
                "batch.pathological-jobs-quarantined",
                "queue.resumed",
            ],
            [event["event_type"] for event in after["events"][-3:]],
        )
        self.assertTrue(
            after["events"][-1]["payload"]["atomic_with_pathological_quarantine"]
        )

    def test_failure_batch_recovery_quarantines_exact_set_and_resumes(self):
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 3"
        )
        plan = self.bsim_plan(cells=3)
        config_sha256 = "a" * 64
        arm_authority_id = "b" * 64
        admission_id = "c" * 64
        failures = (
            "BSimCellFailure: first deterministic failure",
            "BSimCellFailure: second deterministic failure",
        )

        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(armed_path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256=config_sha256,
                arm_authority_id=arm_authority_id,
                require_virgin_state=True,
            )
            coordinator.start_next_block(
                admission_id,
                scheduled=False,
                expected_batch_id="batch-baseline",
                now=11,
            )
            completed = coordinator.claim(
                "worker-one", batch_id="batch-baseline", now=20
            )
            first = coordinator.claim("worker-two", batch_id="batch-baseline", now=20)
            second = coordinator.claim(
                "worker-three", batch_id="batch-baseline", now=20
            )
            coordinator.complete(
                completed["job_id"],
                completed["lease_token"],
                completed["lease_generation"],
                now=21,
            )
            coordinator.fail(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                failures[0],
                retryable=False,
                failure_class="bsim-cell:BSimCellFailure",
                pause_reason="legacy stop on first failure",
                now=22,
            )
            coordinator.fail(
                second["job_id"],
                second["lease_token"],
                second["lease_generation"],
                failures[1],
                retryable=False,
                failure_class="bsim-cell:BSimCellFailure",
                now=23,
            )
            failure_rows = []
            for lease, error in zip((first, second), failures, strict=True):
                job = coordinator.get_job(lease["job_id"])
                failure_rows.append(
                    {
                        "job_id": job["job_id"],
                        "base_cell_id": job["base_cell"],
                        "position": job["position"],
                        "attempt_count": job["attempt_count"],
                        "failure_class": job["failure_class"],
                        "error_sha256": hashlib.sha256(
                            error.encode("utf-8")
                        ).hexdigest(),
                    }
                )
            failure_rows.sort(key=lambda row: row["position"])
            counts = {
                "blocked": 0,
                "complete": 1,
                "failed": 2,
                "leased": 0,
                "queued": 0,
                "running": 0,
            }
            before = coordinator.snapshot()
            with self.assertRaisesRegex(
                CoordinatorError, "selection differs from unquarantined failures"
            ):
                coordinator.recover_armed_failure_batch(
                    "batch-baseline",
                    tuple(failure_rows[:1]),
                    "separate deterministic failures",
                    expected_sync_generation=1,
                    expected_config_sha256=config_sha256,
                    expected_arm_authority_id=arm_authority_id,
                    expected_admission_id=admission_id,
                    expected_plan_digest=plan["plan_digest"],
                    expected_counts=counts,
                    expected_active_quarantines=0,
                    recovery_authority_sha256="d" * 64,
                    now=24,
                )
            self.assertEqual(before, coordinator.snapshot())

            result = coordinator.recover_armed_failure_batch(
                "batch-baseline",
                tuple(failure_rows),
                "separate deterministic failures",
                expected_sync_generation=1,
                expected_config_sha256=config_sha256,
                expected_arm_authority_id=arm_authority_id,
                expected_admission_id=admission_id,
                expected_plan_digest=plan["plan_digest"],
                expected_counts=counts,
                expected_active_quarantines=0,
                recovery_authority_sha256="d" * 64,
                now=25,
            )
            status = coordinator.status()
            self.assertTrue(
                coordinator.finish_active_block_if_drained(
                    expected_terminal=3,
                    now=26,
                )
            )
            events = coordinator.events()

        self.assertTrue(result["resumed"])
        self.assertEqual("batch-baseline-failures", result["recovery_batch_id"])
        self.assertEqual(2, result["quarantined"])
        self.assertFalse(status["paused"])
        self.assertEqual(2, status["pathological_quarantines"])
        self.assertEqual(
            [
                "job.pathological-quarantined",
                "job.pathological-quarantined",
                "batch.pathological-jobs-quarantined",
                "queue.resumed",
            ],
            [event["event_type"] for event in events[-5:-1]],
        )
        self.assertTrue(events[-2]["payload"]["atomic_with_failure_batch_quarantine"])

    def test_successor_cutover_pauses_new_claims_and_preserves_live_attempt(self):
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 3"
        )
        plan = self.bsim_plan(cells=3)
        config_sha256 = "a" * 64
        arm_authority_id = "b" * 64
        admission_id = "c" * 64

        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(armed_path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256=config_sha256,
                arm_authority_id=arm_authority_id,
                require_virgin_state=True,
            )
            coordinator.start_next_block(
                admission_id,
                scheduled=False,
                expected_batch_id="batch-baseline",
                now=11,
            )
            completed = coordinator.claim(
                "worker-one", batch_id="batch-baseline", now=20
            )
            coordinator.complete(
                completed["job_id"],
                completed["lease_token"],
                completed["lease_generation"],
                now=21,
            )
            active = coordinator.claim("worker-two", batch_id="batch-baseline", now=22)
            before = coordinator.snapshot()
            with self.assertRaisesRegex(CoordinatorError, "authority identity drifted"):
                coordinator.pause_armed_successor_cutover(
                    "batch-baseline",
                    "campaign-v-next",
                    "split orchestration generations",
                    expected_sync_generation=1,
                    expected_config_sha256="d" * 64,
                    expected_arm_authority_id=arm_authority_id,
                    expected_admission_id=admission_id,
                    expected_plan_digest=plan["plan_digest"],
                    expected_batch_jobs=3,
                    minimum_complete=1,
                    expected_active_quarantines=0,
                    recovery_authority_sha256="e" * 64,
                    now=23,
                )
            self.assertEqual(before, coordinator.snapshot())

            result = coordinator.pause_armed_successor_cutover(
                "batch-baseline",
                "campaign-v-next",
                "split orchestration generations",
                expected_sync_generation=1,
                expected_config_sha256=config_sha256,
                expected_arm_authority_id=arm_authority_id,
                expected_admission_id=admission_id,
                expected_plan_digest=plan["plan_digest"],
                expected_batch_jobs=3,
                minimum_complete=1,
                expected_active_quarantines=0,
                recovery_authority_sha256="e" * 64,
                now=24,
            )
            paused = coordinator.status()
            self.assertIsNone(
                coordinator.claim("worker-three", batch_id="batch-baseline", now=25)
            )
            coordinator.complete(
                active["job_id"],
                active["lease_token"],
                active["lease_generation"],
                now=26,
            )
            after = coordinator.status()
            event = coordinator.events()[-2]

        self.assertTrue(result["paused"])
        self.assertEqual(1, result["active_workers_at_cutover"])
        self.assertTrue(paused["paused"])
        self.assertEqual(1, paused["active_workers"])
        self.assertTrue(after["paused"])
        self.assertEqual(0, after["active_workers"])
        self.assertEqual("queue.paused", event["event_type"])
        self.assertTrue(event["payload"]["successor_cutover"])
        self.assertEqual("campaign-v-next", event["payload"]["successor_campaign"])

    def test_paused_successor_cutover_fences_exact_stopped_worker_set(self):
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 3"
        )
        plan = self.bsim_plan(cells=3)
        config_sha256 = "a" * 64
        arm_authority_id = "b" * 64
        admission_id = "c" * 64

        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(armed_path),
                now=10,
                plan_resolver=lambda *_args, **_kwargs: plan,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256=config_sha256,
                arm_authority_id=arm_authority_id,
                require_virgin_state=True,
            )
            coordinator.start_next_block(
                admission_id,
                scheduled=False,
                expected_batch_id="batch-baseline",
                now=11,
            )
            completed = coordinator.claim(
                "worker-one", batch_id="batch-baseline", now=12
            )
            coordinator.complete(
                completed["job_id"],
                completed["lease_token"],
                completed["lease_generation"],
                now=13,
            )
            active = coordinator.claim(
                "stopped-worker", batch_id="batch-baseline", now=14
            )
            coordinator.record_stage(
                active["job_id"],
                active["lease_token"],
                active["lease_generation"],
                "import",
                now=15,
            )
            active_job = coordinator.get_job(active["job_id"])
            coordinator.pause("operator stopped worker services", now=16)
            source_pause = coordinator.events()[-1]
            before = coordinator.snapshot()
            expected_counts = before["execution_block"]["counts"]
            interrupted = (
                {
                    "job_id": active["job_id"],
                    "position": active_job["position"],
                    "attempt_count": active_job["attempt_count"],
                    "lease_generation": active["lease_generation"],
                    "leased_by": "stopped-worker",
                },
            )

            with self.assertRaisesRegex(CoordinatorError, "source pause drifted"):
                coordinator.finalize_paused_successor_cutover(
                    "batch-baseline",
                    "campaign-v-next",
                    "preserve exact unfinished population",
                    interrupted,
                    expected_source_pause_event_id=source_pause["event_id"] + 1,
                    expected_source_pause_actor="operator",
                    expected_source_pause_reason="operator stopped worker services",
                    expected_sync_generation=1,
                    expected_config_sha256=config_sha256,
                    expected_arm_authority_id=arm_authority_id,
                    expected_admission_id=admission_id,
                    expected_plan_digest=plan["plan_digest"],
                    expected_counts=expected_counts,
                    expected_active_quarantines=0,
                    recovery_authority_sha256="d" * 64,
                    now=17,
                )
            self.assertEqual(before, coordinator.snapshot())

            result = coordinator.finalize_paused_successor_cutover(
                "batch-baseline",
                "campaign-v-next",
                "preserve exact unfinished population",
                interrupted,
                expected_source_pause_event_id=source_pause["event_id"],
                expected_source_pause_actor="operator",
                expected_source_pause_reason="operator stopped worker services",
                expected_sync_generation=1,
                expected_config_sha256=config_sha256,
                expected_arm_authority_id=arm_authority_id,
                expected_admission_id=admission_id,
                expected_plan_digest=plan["plan_digest"],
                expected_counts=expected_counts,
                expected_active_quarantines=0,
                recovery_authority_sha256="d" * 64,
                now=18,
            )
            after = coordinator.snapshot()
            with self.assertRaises(LeaseConflictError):
                coordinator.complete(
                    active["job_id"],
                    active["lease_token"],
                    active["lease_generation"],
                    now=19,
                )

        self.assertTrue(result["attempt_evidence_preserved"])
        self.assertTrue(result["stale_workers_fenced"])
        self.assertEqual(1, result["interrupted_workers_at_cutover"])
        self.assertTrue(after["armed"])
        self.assertTrue(after["paused"])
        self.assertEqual(0, after["active_workers"])
        self.assertEqual(2, after["execution_block"]["counts"]["queued"])
        interrupted_attempt = next(
            row for row in after["attempts"] if row["job_id"] == active["job_id"]
        )
        self.assertEqual("failed", interrupted_attempt["state"])
        self.assertIn("successor cutover interrupted", interrupted_attempt["error"])
        stage = next(
            row
            for row in after["stage_attempts"]
            if row["job_id"] == active["job_id"]
        )
        self.assertEqual("interrupted", stage["state"])
        event = after["events"][-1]
        self.assertEqual("queue.paused", event["event_type"])
        self.assertTrue(event["payload"]["successor_cutover"])
        self.assertEqual("campaign-v-next", event["payload"]["successor_campaign"])

    def test_guarded_arm_atomically_resumes_exact_pathological_quarantine_pause(self):
        disarmed_path = self.write_queue(
            filename="disarmed.toml", armed=False, batch_extra="executions = 1"
        )
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 1"
        )
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(disarmed_path),
                now=10,
                plan_resolver=resolver,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            job_id = coordinator.snapshot()["jobs"][0]["job_id"]
            coordinator.quarantine_pathological_jobs(
                "batch-baseline",
                (job_id,),
                1,
                "reviewed deterministic failure",
                pause_if_disarmed=True,
                now=11,
            )
            armed = coordinator.sync_queue(
                self.config(armed_path),
                now=12,
                plan_resolver=resolver,
                expected_current_sync_generation=1,
                expected_current_config_path=disarmed_path,
                expected_current_armed=False,
                expected_current_config_sha256="a" * 64,
                expected_current_arm_authority_id=None,
                new_config_sha256="b" * 64,
                arm_authority_id="guarded-arm",
                resume_pathological_quarantine_on_guarded_arm=True,
            )
            resumed = [
                row
                for row in coordinator.events()
                if row["event_type"] == "queue.resumed"
            ]

        self.assertTrue(armed["armed"])
        self.assertFalse(armed["paused"])
        self.assertEqual(1, armed["counts"]["failed"])
        self.assertEqual(1, armed["pathological_quarantines"])
        self.assertEqual(1, len(resumed))
        self.assertTrue(resumed[0]["payload"]["atomic_with_guarded_arm"])

    def test_guarded_arm_refuses_to_resume_an_unexplained_pause(self):
        disarmed_path = self.write_queue(
            filename="disarmed.toml", armed=False, batch_extra="executions = 1"
        )
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 1"
        )
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(disarmed_path),
                now=10,
                plan_resolver=resolver,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            coordinator.pause("unexplained operator pause", now=11)
            before = coordinator.snapshot()
            with self.assertRaisesRegex(CoordinatorError, "non-quarantine pause"):
                coordinator.sync_queue(
                    self.config(armed_path),
                    now=12,
                    plan_resolver=resolver,
                    expected_current_sync_generation=1,
                    expected_current_config_path=disarmed_path,
                    expected_current_armed=False,
                    expected_current_config_sha256="a" * 64,
                    expected_current_arm_authority_id=None,
                    new_config_sha256="b" * 64,
                    arm_authority_id="guarded-arm",
                    resume_pathological_quarantine_on_guarded_arm=True,
                )
            self.assertEqual(before, coordinator.snapshot())

    def test_guarded_arm_refuses_manual_pause_with_active_quarantine(self):
        disarmed_path = self.write_queue(
            filename="disarmed.toml", armed=False, batch_extra="executions = 1"
        )
        armed_path = self.write_queue(
            filename="armed.toml", armed=True, batch_extra="executions = 1"
        )
        plan = self.bsim_plan()
        resolver = lambda *_args, **_kwargs: plan
        with Coordinator(self.database, expected_workload="bsim") as coordinator:
            coordinator.sync_queue(
                self.config(disarmed_path),
                now=10,
                plan_resolver=resolver,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256="a" * 64,
                arm_authority_id=None,
                require_virgin_state=True,
            )
            job_id = coordinator.snapshot()["jobs"][0]["job_id"]
            coordinator.quarantine_pathological_jobs(
                "batch-baseline",
                (job_id,),
                1,
                "reviewed deterministic failure",
                pause_if_disarmed=True,
                now=11,
            )
            coordinator.resume(now=12)
            coordinator.pause("manual review hold", now=13)
            before = coordinator.snapshot()
            with self.assertRaisesRegex(CoordinatorError, "non-quarantine pause"):
                coordinator.sync_queue(
                    self.config(armed_path),
                    now=14,
                    plan_resolver=resolver,
                    expected_current_sync_generation=1,
                    expected_current_config_path=disarmed_path,
                    expected_current_armed=False,
                    expected_current_config_sha256="a" * 64,
                    expected_current_arm_authority_id=None,
                    new_config_sha256="b" * 64,
                    arm_authority_id="guarded-arm",
                    resume_pathological_quarantine_on_guarded_arm=True,
                )
            self.assertEqual(before, coordinator.snapshot())

    def test_operator_requeue_interrupted_fences_worker_and_preserves_attempt(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            block = coordinator.start_next_block(
                "manual:interruption-test", scheduled=False, now=11
            )
            lease = coordinator.claim(
                "stopped-worker", batch_id=block["batch_id"], now=20
            )
            coordinator.record_stage(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "compile",
                now=21,
            )
            coordinator.sync(self.config(disarmed_path), now=22)
            coordinator.pause("worker pool stopped", now=23)

            result = coordinator.requeue_interrupted_batch(
                "batch-baseline", 1, "reviewed operator stop", now=24
            )
            snapshot = coordinator.snapshot()
            with self.assertRaises(LeaseConflictError):
                coordinator.complete(
                    lease["job_id"],
                    lease["lease_token"],
                    lease["lease_generation"],
                    result={"late": True},
                    now=25,
                )

        self.assertEqual(result["requeued"], 1)
        self.assertTrue(result["attempt_evidence_preserved"])
        self.assertTrue(result["stale_workers_fenced"])
        recovered = next(
            job for job in snapshot["jobs"] if job["job_id"] == lease["job_id"]
        )
        self.assertEqual(recovered["state"], "queued")
        self.assertEqual(recovered["attempt_count"], 1)
        self.assertEqual(snapshot["attempts"][0]["state"], "failed")
        self.assertIn("operator interrupted", snapshot["attempts"][0]["error"])
        self.assertEqual(snapshot["stage_attempts"][0]["state"], "interrupted")

    def test_operator_requeue_interrupted_fails_closed_on_count_drift(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            coordinator.claim("stopped-worker", now=20)
            coordinator.sync(self.config(disarmed_path), now=22)
            coordinator.pause("worker pool stopped", now=23)

            with self.assertRaisesRegex(CoordinatorError, "expected 2, found 1"):
                coordinator.requeue_interrupted_batch(
                    "batch-baseline", 2, "incorrect recovery set", now=24
                )

    def test_operator_requeues_exact_interrupted_set_across_admitted_batches(self):
        batches = (
            ("batch-mirai", "mirai", "plans/mirai-baseline.toml"),
            ("batch-bzip2", "bzip2", "plans/bzip2-native.toml"),
        )
        armed_path = self.write_queue(
            filename="armed.toml", batches=batches, batch_extra="executions = 1"
        )
        disarmed_path = self.write_queue(
            filename="disarmed.toml",
            batches=batches,
            armed=False,
            batch_extra="executions = 1",
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            block = coordinator.start_next_block(
                "manual:multi-batch-interruption", scheduled=False, now=11
            )
            primary = coordinator.claim(
                "primary-worker", batch_id="batch-mirai", now=12
            )
            self.assertIsNotNone(primary)
            block = coordinator.admit_lookahead_block(
                "manual:multi-batch-interruption:lookahead",
                minimum_idle_slots=1,
                now=13,
            )
            self.assertEqual(block["lookahead"]["batch_id"], "batch-bzip2")
            lookahead = coordinator.claim(
                "lookahead-worker", batch_id="batch-bzip2", now=14
            )
            self.assertIsNotNone(lookahead)
            coordinator.sync(self.config(disarmed_path), now=15)
            coordinator.pause("worker pool stopped", now=16)

            result = coordinator.requeue_interrupted_batches(
                {"batch-mirai": 1, "batch-bzip2": 1},
                "reviewed multi-batch operator stop",
                now=17,
            )
            snapshot = coordinator.snapshot()

        self.assertEqual(result["requeued"], 2)
        self.assertEqual(
            [row["batch_id"] for row in result["batches"]],
            ["batch-mirai", "batch-bzip2"],
        )
        self.assertEqual(snapshot["counts"]["queued"], 2)
        self.assertEqual(snapshot["counts"]["running"], 0)
        self.assertTrue(all(row["state"] == "failed" for row in snapshot["attempts"]))

    def test_operator_requeue_fails_closed_on_state_or_count_drift(self):
        armed_path = self.write_queue(filename="armed.toml", armed=True)
        disarmed_path = self.write_queue(filename="disarmed.toml", armed=False)
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(armed_path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            coordinator.fail(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "terminal failure",
                retryable=False,
                now=21,
            )
            with self.assertRaisesRegex(CoordinatorError, "disarmed"):
                coordinator.requeue_failed_batch("batch-baseline", 1, "repair")

            coordinator.sync(self.config(disarmed_path), now=22)
            with self.assertRaisesRegex(CoordinatorError, "paused"):
                coordinator.requeue_failed_batch("batch-baseline", 1, "repair")

            coordinator.pause("review", now=23)
            with self.assertRaisesRegex(CoordinatorError, "expected 2, found 1"):
                coordinator.requeue_failed_batch("batch-baseline", 2, "repair")

            failed = coordinator.get_job(lease["job_id"])

        self.assertEqual(failed["state"], "failed")
        self.assertEqual(failed["attempt_count"], 1)

    def test_stale_worker_is_fenced_after_requeue(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=3,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            stale = coordinator.claim("stale-worker", now=100)
            current = coordinator.claim("current-worker", now=111)

            with self.assertRaises(LeaseConflictError):
                coordinator.complete(
                    stale["job_id"],
                    stale["lease_token"],
                    stale["lease_generation"],
                    now=112,
                )
            coordinator.record_stage(
                current["job_id"],
                current["lease_token"],
                current["lease_generation"],
                "ghidra-ingest",
                details={"files": 1},
                now=112,
            )
            renewed = coordinator.renew(
                current["job_id"],
                current["lease_token"],
                current["lease_generation"],
                now=113,
            )
            coordinator.record_stage(
                current["job_id"],
                renewed["lease_token"],
                renewed["lease_generation"],
                "ghidra-ingest",
                status="completed",
                duration_ns=1_000_000_000,
                now=113.5,
            )
            completed = coordinator.complete(
                current["job_id"],
                renewed["lease_token"],
                renewed["lease_generation"],
                result={"fidb": "sealed"},
                now=114,
            )
            self.assertEqual(completed["state"], "complete")
            self.assertEqual(completed["result"], {"fidb": "sealed"})
            self.assertIn(
                "stage.started",
                [event["event_type"] for event in coordinator.events()],
            )

    def test_stage_attempt_schema_migrates_existing_ledger_and_adds_indexes(self):
        with Coordinator(self.database) as coordinator:
            coordinator.connection.execute("DROP TABLE stage_attempts")

        with Coordinator(self.database) as migrated:
            columns = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA table_info(stage_attempts)"
                ).fetchall()
            }
            indexes = {
                row["name"]: bool(row["unique"])
                for row in migrated.connection.execute(
                    "PRAGMA index_list(stage_attempts)"
                ).fetchall()
            }
            state_columns = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA table_info(coordinator_state)"
                ).fetchall()
            }
            job_columns = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA table_info(jobs)"
                ).fetchall()
            }
            job_indexes = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA index_list(jobs)"
                ).fetchall()
            }

        self.assertTrue(
            {
                "attempt_id",
                "job_id",
                "lease_generation",
                "sequence",
                "stage_attempt",
                "duration_ns",
                "duration_source",
                "wall_clock_regressed",
                "details_json",
                "metrics_json",
            }.issubset(columns)
        )
        self.assertIn("stage_attempts_attempt_history", indexes)
        self.assertIn("stage_attempts_one_open_per_attempt", indexes)
        self.assertTrue(indexes["stage_attempts_one_open_per_attempt"])
        self.assertIn("stage_attempts_stage_history", indexes)
        self.assertTrue(
            {
                "retry_backoff_seconds",
                "retry_backoff_max_seconds",
                "authority_failure_threshold",
                "operations_json",
            }.issubset(state_columns)
        )
        self.assertIn("eligible_at", job_columns)
        self.assertIn("failure_class", job_columns)
        self.assertIn("jobs_claim_eligibility", job_indexes)

    def test_retry_eligibility_migrates_a_pre_backoff_job_table(self):
        with Coordinator(self.database):
            pass
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("DROP INDEX jobs_claim_eligibility")
            connection.execute("ALTER TABLE jobs DROP COLUMN eligible_at")
            connection.commit()
        finally:
            connection.close()

        with Coordinator(self.database) as migrated:
            columns = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA table_info(jobs)"
                ).fetchall()
            }
            indexes = {
                row["name"]
                for row in migrated.connection.execute(
                    "PRAGMA index_list(jobs)"
                ).fetchall()
            }

        self.assertIn("eligible_at", columns)
        self.assertIn("jobs_claim_eligibility", indexes)

    def test_stage_spans_persist_monotonic_duration_details_and_metrics(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=30,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            started_event = coordinator.record_stage(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "compile",
                details={
                    "message": "compiling",
                    "started_at": "1970-01-01T00:00:21Z",
                    "finished_at": None,
                },
                now=21,
            )
            completed_event = coordinator.record_stage(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "compile",
                status="completed",
                duration_ns=2_500_000_123,
                details={
                    "message": "compiled",
                    "metrics": {"object_count": 42, "cache_hit": False},
                    "started_at": "1970-01-01T00:00:21Z",
                    "finished_at": "1970-01-01T00:00:24Z",
                },
                now=24,
            )
            coordinator.record_stage(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "clock-check",
                details={"started_at": "1970-01-01T00:00:30Z"},
                now=25,
            )
            coordinator.record_stage(
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
                "clock-check",
                status="completed",
                duration_ns=77,
                details={
                    "started_at": "1970-01-01T00:00:30Z",
                    "finished_at": "1970-01-01T00:00:29Z",
                },
                now=26,
            )

            snapshot = coordinator.snapshot()
            span = snapshot["stage_attempts"][0]
            regressed = snapshot["stage_attempts"][1]
            attempt = snapshot["attempts"][0]

        self.assertLess(started_event, completed_event)
        self.assertEqual(span["state"], "completed")
        self.assertEqual(span["stage_attempt"], 1)
        self.assertEqual(span["started_at"], "1970-01-01T00:00:21+00:00")
        self.assertEqual(span["ended_at"], "1970-01-01T00:00:24+00:00")
        self.assertEqual(span["duration_ns"], 2_500_000_123)
        self.assertEqual(span["duration_source"], "worker-monotonic")
        self.assertFalse(span["wall_clock_regressed"])
        self.assertEqual(span["metrics"]["object_count"], 42)
        self.assertEqual(regressed["duration_ns"], 77)
        self.assertTrue(regressed["wall_clock_regressed"])
        self.assertEqual(attempt["queue_wait_duration_ns"], 10_000_000_000)
        self.assertEqual(
            attempt["queue_wait_basis"],
            "wall-clock-includes-disarmed-paused-readiness",
        )

    def test_stage_retry_is_ordered_and_invalid_transitions_are_atomic(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=60,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            arguments = (
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
            )

            with self.assertRaisesRegex(CoordinatorError, "running stage"):
                coordinator.record_stage(
                    *arguments,
                    "compile",
                    status="completed",
                    duration_ns=1,
                    now=21,
                )
            coordinator.record_stage(*arguments, "compile", now=21)
            with self.assertRaisesRegex(CoordinatorError, "already running"):
                coordinator.record_stage(*arguments, "ghidra", now=22)
            with self.assertRaisesRegex(ValueError, "duration_ns"):
                coordinator.record_stage(
                    *arguments,
                    "compile",
                    status="failed",
                    now=22,
                )
            coordinator.record_stage(
                *arguments,
                "compile",
                status="failed",
                duration_ns=10,
                details={"message": "compiler exited"},
                now=22,
            )
            coordinator.record_stage(*arguments, "compile", now=23)
            coordinator.record_stage(
                *arguments,
                "compile",
                status="completed",
                duration_ns=20,
                now=24,
            )
            with self.assertRaisesRegex(ValueError, "stage status"):
                coordinator.record_stage(
                    *arguments,
                    "compile",
                    status="progress",
                    duration_ns=1,
                    now=25,
                )
            with self.assertRaisesRegex(ValueError, "zero for a skipped stage"):
                coordinator.record_stage(
                    *arguments,
                    "patch",
                    status="skipped",
                    duration_ns=1,
                    now=25,
                )
            with self.assertRaisesRegex(ValueError, "identical start and finish"):
                coordinator.record_stage(
                    *arguments,
                    "patch",
                    status="skipped",
                    duration_ns=0,
                    details={
                        "started_at": "1970-01-01T00:00:25Z",
                        "finished_at": "1970-01-01T00:00:26Z",
                    },
                    now=25,
                )
            spans = coordinator.snapshot()["stage_attempts"]
            terminal_event = [
                event
                for event in coordinator.events()
                if event["event_type"] == "stage.completed"
            ][-1]

        self.assertEqual(
            [(row["sequence"], row["stage_attempt"], row["state"]) for row in spans],
            [(1, 1, "failed"), (2, 2, "completed")],
        )
        self.assertEqual(spans[0]["error"], "compiler exited")
        self.assertEqual(
            terminal_event["payload"]["started_at"], spans[1]["started_at"]
        )
        self.assertFalse(terminal_event["payload"]["wall_clock_regressed"])

    def test_attempt_failure_and_expiry_interrupt_open_spans_with_provenance(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=10,
            max_attempts=2,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            first = coordinator.claim("worker-one", now=100)
            coordinator.record_stage(
                first["job_id"],
                first["lease_token"],
                first["lease_generation"],
                "ghidra-analysis",
                now=101,
            )
            coordinator.recover_expired(now=115)

            second = coordinator.claim("worker-two", now=116)
            coordinator.record_stage(
                second["job_id"],
                second["lease_token"],
                second["lease_generation"],
                "compile",
                now=117,
            )
            coordinator.fail(
                second["job_id"],
                second["lease_token"],
                second["lease_generation"],
                "worker crashed",
                retryable=False,
                now=119,
            )
            snapshot = coordinator.snapshot()

        expired, failed = snapshot["stage_attempts"]
        self.assertEqual(expired["state"], "interrupted")
        self.assertEqual(expired["ended_at"], "1970-01-01T00:01:50+00:00")
        self.assertEqual(expired["duration_ns"], 9_000_000_000)
        self.assertEqual(expired["duration_source"], "coordinator-wall-clock")
        self.assertEqual(failed["state"], "interrupted")
        self.assertEqual(failed["error"], "worker crashed")
        self.assertEqual(
            [row["state"] for row in snapshot["attempts"]],
            ["expired", "failed"],
        )
        self.assertEqual(
            snapshot["attempts"][0]["ended_at"],
            "1970-01-01T00:01:50+00:00",
        )

    def test_timing_aggregates_exclude_failed_and_interrupted_stage_spans(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=60,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            arguments = (
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
            )
            coordinator.record_stage(*arguments, "compile", now=21)
            coordinator.record_stage(
                *arguments,
                "compile",
                status="failed",
                duration_ns=999,
                details={"message": "retry"},
                now=22,
            )
            coordinator.record_stage(*arguments, "compile", now=23)
            coordinator.record_stage(
                *arguments,
                "compile",
                status="completed",
                duration_ns=100,
                now=24,
            )
            coordinator.record_stage(*arguments, "publish", now=25)
            coordinator.record_stage(
                *arguments,
                "publish",
                status="completed",
                duration_ns=10,
                now=26,
            )
            coordinator.complete(*arguments, now=27)
            timings = coordinator.timings(limit=2)

        compile_timing = next(
            row for row in timings["stages"] if row["stage"] == "compile"
        )
        self.assertEqual(compile_timing["sample_count"], 1)
        self.assertEqual(compile_timing["duration_ns"]["p50"], 100)
        self.assertEqual(compile_timing["state_counts"]["failed"], 1)
        self.assertEqual(timings["sample_counts"]["completed_workflows"], 1)
        self.assertIsNotNone(timings["throughput"])
        self.assertIsNone(timings["eta"])
        self.assertLessEqual(len(timings["recent"]), 2)

    def test_complete_rejects_open_stage_then_worker_failure_requeues(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai", "plans/mirai-baseline.toml"),),
            lease_seconds=60,
            max_attempts=2,
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            lease = coordinator.claim("worker-one", now=20)
            arguments = (
                lease["job_id"],
                lease["lease_token"],
                lease["lease_generation"],
            )
            coordinator.record_stage(*arguments, "publication", now=21)
            last_event_before_complete = coordinator.status()["last_event_id"]

            with self.assertRaisesRegex(CoordinatorError, "still running"):
                coordinator.complete(*arguments, result={"sealed": True}, now=22)

            unchanged = coordinator.snapshot()
            self.assertEqual(unchanged["jobs"][0]["state"], "running")
            self.assertEqual(unchanged["attempts"][0]["state"], "running")
            self.assertEqual(unchanged["stage_attempts"][0]["state"], "started")
            self.assertIsNone(unchanged["jobs"][0]["result"])
            self.assertEqual(unchanged["last_event_id"], last_event_before_complete)
            before_failure = coordinator.timings()
            self.assertEqual(before_failure["sample_counts"]["completed_workflows"], 0)
            self.assertIsNone(before_failure["throughput"])

            # This is the normal queue worker error path after complete()
            # fails: record an attempt failure, close the span and retry.
            coordinator.fail(
                *arguments,
                "CoordinatorError: publication stage remained open",
                retryable=True,
                now=23,
            )
            failed = coordinator.snapshot()
            after_failure = coordinator.timings()

        self.assertEqual(failed["jobs"][0]["state"], "queued")
        self.assertEqual(failed["attempts"][0]["state"], "failed")
        self.assertEqual(failed["stage_attempts"][0]["state"], "interrupted")
        self.assertEqual(after_failure["sample_counts"]["completed_workflows"], 0)
        self.assertIsNone(after_failure["throughput"])

    def test_pause_blocks_new_claims_until_resumed(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),)
        )
        with Coordinator(self.database) as coordinator:
            coordinator.sync(self.config(path), now=10)
            paused = coordinator.pause("maintenance", now=20)
            self.assertEqual(paused["status"], "paused")
            self.assertIsNone(coordinator.claim("worker", now=21))
            resumed = coordinator.resume(now=22)
            self.assertEqual(resumed["status"], "ready")
            self.assertIsNotNone(coordinator.claim("worker", now=23))

    def test_optional_matrix_filter_materializes_only_selected_cells(self):
        path = self.write_queue(batch_extra='matrices = ["native-libraries"]')
        with Coordinator(self.database) as coordinator:
            snapshot = coordinator.sync(self.config(path), now=10)
            self.assertEqual(len(snapshot["jobs"]), 2)
            self.assertEqual(snapshot["counts"]["blocked"], 0)
            matrices = {
                row[0]
                for row in coordinator.connection.execute(
                    "SELECT matrix_id FROM resolved_cells"
                ).fetchall()
            }
            self.assertEqual(matrices, {"native-libraries"})

    def test_disarmed_configuration_is_persisted_and_not_claimable(self):
        path = self.write_queue(
            batches=(("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),),
            armed=False,
        )
        with Coordinator(self.database) as coordinator:
            snapshot = coordinator.sync(self.config(path), now=10)
            self.assertEqual(snapshot["status"], "disarmed")
            self.assertEqual(snapshot["claimable"], 0)
            self.assertIsNone(coordinator.claim("worker", now=20))

    def test_queue_toml_validation_fails_closed(self):
        valid_batch = (("batch-mirai", "mirai baseline", "plans/mirai-baseline.toml"),)
        cases = (
            (
                "unknown queue field",
                self.write_queue(
                    filename="unknown-queue-field.toml",
                    batches=valid_batch,
                    queue_extra='command = "run whatever"',
                ),
                "unsupported fields",
            ),
            (
                "raw batch command",
                self.write_queue(
                    filename="raw-batch-command.toml",
                    batches=valid_batch,
                    batch_extra='command = "run whatever"',
                ),
                "unsupported fields",
            ),
            (
                "inexact order",
                self.write_queue(
                    filename="inexact-order.toml",
                    batches=valid_batch,
                    order=("invented",),
                ),
                "exactly once",
            ),
        )
        for label, path, message in cases:
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, message):
                    QueueConfig.load(path, self.project_root)

        escaped = self.directory / "escape.toml"
        escaped.write_text(
            """schema_version = "fidb-queue/v1"
name = "unsafe"
[queue]
armed = true
max_workers = 1
batch_order = ["escape"]
poll_seconds = 1
lease_seconds = 10
max_attempts = 1
[[batch]]
id = "escape"
name = "escape"
plan = "../outside.toml"
""",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "outside project root"):
            QueueConfig.load(escaped, self.project_root)


if __name__ == "__main__":
    unittest.main()
