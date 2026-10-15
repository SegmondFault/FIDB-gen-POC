from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import bsim_queue_cli, cli
from fidb_poc.bsim_queue import BSimQueueError
from fidb_poc.bsim_queue_cli import (
    BSimQueueCliError,
    WorkerAllocation,
    _arm,
    _bsim_disarm_for_recovery,
    _bsim_doctor,
    _capture_command,
    _capture_work_retention,
    _config_authority,
    _portable_catalogue_entry,
    _run_worker,
    _start_block,
    _sync,
    _validate_executor_code_identity,
    parser,
)
from fidb_poc.bsim_evidence import sha256_file
from fidb_poc.bsim_evidence import project_tree_snapshot
from fidb_poc.coordinator import Coordinator, CoordinatorError
from fidb_poc.coordinator_config import QueueConfig


class BSimQueueCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "scripts").mkdir()
        (self.root / "var").mkdir()
        (self.root / "recipes").mkdir()
        (self.root / "toolchains").mkdir()
        (self.root / "java/bin").mkdir(parents=True)
        (self.root / "java/bin/java").write_text("", encoding="utf-8")
        for relative in (
            "pyproject.toml",
            "worker.toml",
            "toolchains/registry.toml",
            "queue.toml",
            "manifest.json",
            "plan.toml",
            "allocation.json",
            "seal.json",
            "scripts/capture_bsim_objects.py",
        ):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def allocation(self) -> WorkerAllocation:
        return WorkerAllocation(
            receipt_path=self.root / "allocation.json",
            receipt_sha256="a" * 64,
            receipt={},
            resolved_workers=10,
            worker_ordinal=1,
            chunk={
                "chunk_id": "production-01-openssl",
                "library_id": "openssl",
                "workload_stratum_id": "c10-openssl",
                "cell_count": 1,
                "source_cell_ids": ["source-cell"],
            },
            batch_id="c10-openssl",
            queue_path=self.root / "queue.toml",
            queue_sha256="b" * 64,
            manifest_path=self.root / "manifest.json",
            manifest_sha256="c" * 64,
            plan_path=self.root / "plan.toml",
            plan_sha256="d" * 64,
            plan={},
            queued_cells=({},),
            executor_code_identity={
                "bsim_queue_cli_module": {
                    "path": "src/fidb_poc/bsim_queue_cli.py",
                    "bytes": 1,
                    "sha256": "f" * 64,
                }
            },
            capture_driver=self.root / "scripts/capture_bsim_objects.py",
            capture_driver_sha256="e" * 64,
            capture_timeout_seconds=60,
            outer_timeout_seconds=120,
            termination_grace_seconds=5,
            runtime_root=self.root / "var/runtime",
            production_root=self.root / "var/runtime/production",
            prune_work_after_pass=True,
        )

    @staticmethod
    def resolved_bsim_plan() -> dict[str, object]:
        cells = [
            {
                "id": f"sealed-cell-{index:03d}",
                "matrix": "c10-openssl",
                "kind": "bsim-sealed",
                "status": "planned",
                "routing": {
                    "executor": "bsim-local",
                    "worker_pool": "bsim-local",
                },
            }
            for index in range(222)
        ]
        return {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "c10-test-v5",
            "plan_digest": "a" * 64,
            "matrices": [{"id": "c10-openssl", "kind": "bsim-sealed"}],
            "cells": cells,
            "queue_preview": [
                {
                    "position": index,
                    "base_cell": cell["id"],
                    "factor_variants": [],
                    "state": "planned",
                    "blockers": [],
                }
                for index, cell in enumerate(cells, start=1)
            ],
        }

    def run_worker_with_fake(self, fake: object, *, once: bool = False) -> int:
        config = SimpleNamespace(
            armed=True,
            name="bsim-test",
            source_path=self.root / "queue.toml",
            lease_seconds=60,
            poll_seconds=1,
        )
        setattr(fake, "config", config)
        arguments = argparse.Namespace(
            project_root=self.root,
            state=Path("state.sqlite3"),
            queue=Path("queue.toml"),
            worker_id="worker-1",
            worker_ordinal=1,
            worker_allocation=Path("allocation.json"),
            chunk_id="production-01-openssl",
            once=once,
            use_synced_queue=True,
            java_home=self.root / "java",
            java_tool_options="-Xmx4g",
            vm_arg=[],
        )
        with (
            patch("fidb_poc.bsim_queue_cli.PRODUCTION_EXECUTION_ENABLED", True),
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(
                    self.root,
                    self.root / "state.sqlite3",
                    self.root / "queue.toml",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch("fidb_poc.bsim_queue_cli.QueueConfig.load", return_value=config),
            patch(
                "fidb_poc.bsim_queue_cli._config_authority",
                return_value=(
                    self.root / "manifest.json",
                    {},
                    self.root / "plan.toml",
                    {},
                    self.root / "var/runtime",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli.Coordinator", return_value=fake),
            patch(
                "fidb_poc.bsim_queue_cli._validate_worker_allocation",
                return_value=self.allocation(),
            ),
            patch(
                "fidb_poc.bsim_queue_cli._bind_worker_admission",
                return_value=self.allocation(),
            ),
            patch("fidb_poc.bsim_queue_cli.prepare_bsim_preflight_authority"),
            patch(
                "fidb_poc.bsim_queue_cli._worker_slot_lock",
                return_value=nullcontext(),
            ),
            patch("fidb_poc.bsim_queue_cli._execute_claim", return_value=True),
            patch("fidb_poc.bsim_queue_cli._print_json"),
        ):
            return _run_worker(arguments)

    def write_closed_config_authority(
        self, *, queue_name: str = "c10-test-v5", armed: bool = False
    ) -> tuple[QueueConfig, Path]:
        campaign_id = "c10-test-v5"
        runtime_relative = Path("var/fidb-bsim") / campaign_id
        runtime = self.root / runtime_relative
        runtime.mkdir(parents=True, exist_ok=True)
        plans = self.root / "plans"
        plans.mkdir()
        plan = plans / "plan.toml"
        manifest = runtime / "materialized-plan.json"
        disarmed_queue = self.root / "queue.toml"
        armed_queue = self.root / "armed.queue.toml"
        state = runtime / "coordinator.sqlite3"
        plan.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-bsim-backfill-plan/v2"',
                    f'id = "{campaign_id}"',
                    'state = "approved-disarmed"',
                    "portable_signatures_only = true",
                    "postgresql_materialization = false",
                    "",
                    "[sealed_inputs]",
                    'mode = "fresh-sealed-object-import"',
                    "",
                    "[outputs]",
                    f'runtime_root = "{runtime_relative.as_posix()}"',
                    f'coordinator_database = "{state.relative_to(self.root).as_posix()}"',
                    f'materialized_manifest = "{manifest.relative_to(self.root).as_posix()}"',
                    f'queue_authority = "{disarmed_queue.relative_to(self.root).as_posix()}"',
                    f'armed_queue_authority = "{armed_queue.relative_to(self.root).as_posix()}"',
                )
            )
            + "\n",
            encoding="utf-8",
        )
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
                    "state": "materialized-disarmed",
                    "campaign_id": campaign_id,
                    "plan": {
                        "path": plan.relative_to(self.root).as_posix(),
                        "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                    },
                    "input_capture": {"mode": "fresh-sealed-object-import"},
                    "execution": {
                        "campaign_root": runtime_relative.as_posix(),
                        "output_root": runtime_relative.as_posix(),
                    },
                    "chunks": {
                        "production_chunks": [
                            {
                                "chunk_id": "production-01-openssl",
                                "kind": "production",
                                "library_id": "openssl",
                                "cell_count": 222,
                                "source_cell_ids": [
                                    f"sealed-cell-{index:03d}" for index in range(222)
                                ],
                            }
                        ]
                    },
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        manifest_sha256 = hashlib.sha256(manifest.read_bytes()).hexdigest()

        def queue_text(is_armed: bool) -> str:
            return (
                "\n".join(
                    (
                        'schema_version = "fidb-queue/v1"',
                        f'name = "{queue_name}"',
                        "",
                        "[queue]",
                        f"armed = {'true' if is_armed else 'false'}",
                        "max_workers = 10",
                        'batch_order = ["c10-openssl"]',
                        "poll_seconds = 1",
                        "lease_seconds = 60",
                        "max_attempts = 2",
                        "",
                        "[schedule]",
                        "enabled = false",
                        'timezone = "Europe/Luxembourg"',
                        'days = ["mon"]',
                        'start = "00:00"',
                        'stop_claiming = "23:59"',
                        "finish_started_batch = true",
                        "chain_batches = false",
                        "",
                        "[schedule.tail_fill]",
                        "enabled = false",
                        "max_active_blocks = 1",
                        "minimum_idle_slots = 1",
                        "conservative_block_minutes = 60",
                        "require_estimated_fit_before_cutoff = true",
                        "",
                        "[[batch]]",
                        'id = "c10-openssl"',
                        'name = "C10 OpenSSL"',
                        f'plan = "{manifest.relative_to(self.root).as_posix()}"',
                        f'plan_sha256 = "{manifest_sha256}"',
                        'matrices = ["c10-openssl"]',
                        "executions = 222",
                    )
                )
                + "\n"
            )

        disarmed_queue.write_text(queue_text(False), encoding="utf-8")
        armed_queue.write_text(queue_text(True), encoding="utf-8")
        selected = armed_queue if armed else disarmed_queue
        return QueueConfig.load(selected, self.root), state

    def test_config_authority_closes_campaign_queue_runtime_and_state(self) -> None:
        config, state = self.write_closed_config_authority()
        _manifest, document, _plan_path, plan, runtime = _config_authority(
            self.root, config, state=state
        )
        self.assertEqual(config.name, document["campaign_id"])
        self.assertEqual(config.name, plan["id"])
        self.assertEqual(config.name, runtime.name)

    def test_config_authority_rejects_queue_campaign_mismatch(self) -> None:
        config, state = self.write_closed_config_authority(queue_name="wrong-name")
        with self.assertRaisesRegex(BSimQueueError, "queue name differs"):
            _config_authority(self.root, config, state=state)

    def test_config_authority_rejects_copied_queue_path(self) -> None:
        _config, state = self.write_closed_config_authority()
        copied = self.root / "copied.queue.toml"
        copied.write_bytes((self.root / "queue.toml").read_bytes())
        config = QueueConfig.load(copied, self.root)
        with self.assertRaisesRegex(BSimQueueCliError, "queue path differs"):
            _config_authority(self.root, config, state=state)

    def test_config_authority_rejects_coordinator_path_mismatch(self) -> None:
        config, _state = self.write_closed_config_authority()
        with self.assertRaisesRegex(BSimQueueCliError, "state path differs"):
            _config_authority(
                self.root, config, state=self.root / "other-coordinator.sqlite3"
            )

    def test_sync_checks_closed_authority_before_opening_coordinator(self) -> None:
        _config, state = self.write_closed_config_authority(queue_name="wrong-name")
        arguments = argparse.Namespace(
            project_root=self.root,
            state=state.relative_to(self.root),
            queue=Path("queue.toml"),
            full=False,
        )
        with (
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(self.root, state, self.root / "queue.toml"),
            ),
            patch("fidb_poc.bsim_queue_cli.Coordinator") as coordinator,
            self.assertRaisesRegex(BSimQueueError, "queue name differs"),
        ):
            _sync(arguments)
        coordinator.assert_not_called()
        self.assertFalse(state.exists())

    def test_guarded_arm_is_retry_safe_and_admits_only_openssl(self) -> None:
        _config, state = self.write_closed_config_authority()
        runtime = state.parent
        prearm = runtime / "prearm.json"
        prearm.write_text('{"status":"pass"}\n', encoding="utf-8")
        ledgers = tuple(runtime / f"ledger-{index}.sqlite3" for index in range(3))
        for ledger in ledgers:
            ledger.write_bytes(b"ledger")
        resolver = self.resolved_bsim_plan()
        sync_arguments = argparse.Namespace(
            project_root=self.root,
            state=state.relative_to(self.root),
            queue=Path("queue.toml"),
            full=False,
        )
        armed_config = QueueConfig.load(self.root / "armed.queue.toml", self.root)
        arm_document = bsim_queue_cli.build_arm_receipt(
            root=self.root,
            state=state,
            queue=self.root / "armed.queue.toml",
            predecessor_queue=self.root / "queue.toml",
            plan=self.root / "plans/plan.toml",
            manifest=runtime / "materialized-plan.json",
            preflight=prearm,
            config=armed_config,
            source_sync_generation=1,
            armed_sync_generation=2,
            expected_active_jobs=222,
        )
        arm_path = runtime / "admissions" / f"{arm_document['arm_id']}.json"
        arm_arguments = argparse.Namespace(
            project_root=self.root,
            state=state.relative_to(self.root),
            queue=Path("armed.queue.toml"),
            expected_sync_generation=1,
            expected_active_jobs=222,
            expected_queue_sha256=sha256_file(self.root / "armed.queue.toml"),
            expected_manifest_sha256=sha256_file(runtime / "materialized-plan.json"),
            predecessor_queue=Path("queue.toml"),
            expected_predecessor_queue_sha256=sha256_file(self.root / "queue.toml"),
            prearm_receipt=prearm.relative_to(self.root),
            arm_receipt=None,
        )
        with (
            patch("fidb_poc.bsim_queue_cli.resolve_bsim_plan", return_value=resolver),
            patch("fidb_poc.bsim_queue_cli._print_json"),
        ):
            self.assertEqual(_sync(sync_arguments), 0)
            with (
                patch(
                    "fidb_poc.bsim_queue_cli._preflight_ledger_paths",
                    return_value=ledgers,
                ),
                patch("fidb_poc.bsim_queue_cli.validate_preflight_receipt"),
                patch.object(
                    Coordinator,
                    "sync_queue",
                    side_effect=RuntimeError("synthetic pre-sync failure"),
                ),
                self.assertRaisesRegex(RuntimeError, "pre-sync failure"),
            ):
                _arm(arm_arguments)
            self.assertTrue(arm_path.is_file())
            with Coordinator(state, self.root, expected_workload="bsim") as coordinator:
                self.assertFalse(coordinator.status()["armed"])

            with (
                patch(
                    "fidb_poc.bsim_queue_cli._preflight_ledger_paths",
                    return_value=ledgers,
                ),
                patch("fidb_poc.bsim_queue_cli.validate_preflight_receipt"),
            ):
                self.assertEqual(_arm(arm_arguments), 0)
            with patch(
                "fidb_poc.bsim_queue_cli.validate_preflight_receipt",
                side_effect=AssertionError(
                    "completed arm replay must not rerun expiring preflight"
                ),
            ) as preflight:
                self.assertEqual(_arm(arm_arguments), 0)
            preflight.assert_not_called()

            with Coordinator(state, self.root, expected_workload="bsim") as coordinator:
                with self.assertRaisesRegex(CoordinatorError, "generation changed"):
                    coordinator.sync_queue(
                        armed_config,
                        plan_resolver=lambda *_args, **_kwargs: resolver,
                        expected_current_sync_generation=1,
                        expected_current_config_path=self.root / "queue.toml",
                        expected_current_armed=False,
                    )
                self.assertEqual(2, coordinator.status()["sync_generation"])

            stale = argparse.Namespace(
                **{
                    **vars(arm_arguments),
                    "expected_queue_sha256": "f" * 64,
                }
            )
            with self.assertRaisesRegex(BSimQueueCliError, "queue digest changed"):
                _arm(stale)

            start_arguments = argparse.Namespace(
                project_root=self.root,
                state=state.relative_to(self.root),
                queue=Path("armed.queue.toml"),
                batch="c10-openssl",
                expected_sync_generation=2,
                expected_active_jobs=222,
                arm_receipt=arm_path.relative_to(self.root),
                admission_receipt=None,
            )
            self.assertEqual(_start_block(start_arguments), 0)
            self.assertEqual(_start_block(start_arguments), 0)

        with Coordinator(state, self.root, expected_workload="bsim") as coordinator:
            status = coordinator.status()
        self.assertTrue(status["armed"])
        self.assertEqual(2, status["sync_generation"])
        self.assertEqual("c10-openssl", status["execution_block"]["batch_id"])
        self.assertEqual(["c10-openssl"], status["execution_block"]["claim_batch_ids"])
        self.assertFalse(status["execution_block"]["lookahead"]["active"])
        self.assertEqual(222, status["execution_block"]["counts"]["queued"])

    def test_generic_queue_errors_are_clean_bsim_cli_errors(self) -> None:
        errors = io.StringIO()
        with (
            patch(
                "fidb_poc.bsim_queue_cli._status",
                side_effect=bsim_queue_cli.QueueCliError(
                    "coordinator state does not exist; "
                    "run 'fidb-poc queue sync' first"
                ),
            ),
            patch("sys.stderr", errors),
        ):
            return_code = bsim_queue_cli.main(["status"])

        self.assertEqual(1, return_code)
        self.assertEqual(
            "error: coordinator state does not exist; "
            "run 'fidb-poc bsim-queue sync' first\n",
            errors.getvalue(),
        )
        self.assertNotIn("Traceback", errors.getvalue())

    def test_run_parser_requires_allocation_chunk_and_worker_ordinal(self) -> None:
        errors = io.StringIO()
        with self.assertRaises(SystemExit), patch("sys.stderr", errors):
            parser().parse_args(["run", "--worker-id", "worker-1"])
        self.assertIn("--worker-ordinal", errors.getvalue())
        self.assertIn("--worker-allocation", errors.getvalue())
        self.assertIn("--chunk-id", errors.getvalue())

    def test_start_block_uses_content_addressed_admission_path_by_default(self) -> None:
        arguments = parser().parse_args(
            [
                "start-block",
                "--batch",
                "c10-openssl",
                "--expected-sync-generation",
                "2",
                "--expected-active-jobs",
                "2220",
                "--arm-receipt",
                f"var/runtime/admissions/{'a' * 64}.json",
            ]
        )
        self.assertIsNone(arguments.admission_receipt)

    def test_arm_uses_content_addressed_receipt_path_by_default(self) -> None:
        arguments = parser().parse_args(
            [
                "arm",
                "--expected-sync-generation",
                "1",
                "--expected-active-jobs",
                "2220",
                "--expected-queue-sha256",
                "a" * 64,
                "--expected-manifest-sha256",
                "b" * 64,
                "--predecessor-queue",
                "bsim/disarmed.queue.toml",
                "--expected-predecessor-queue-sha256",
                "c" * 64,
                "--prearm-receipt",
                "var/runtime/prearm.json",
            ]
        )
        self.assertIsNone(arguments.arm_receipt)

    def test_capture_command_always_uses_h2_and_never_prunes_attempt_work(self) -> None:
        command = _capture_command(
            root=self.root,
            allocation=self.allocation(),
            lease={"job_id": "job-" + "1" * 64, "lease_generation": 1},
            checked={
                "cell_seal": self.root / "seal.json",
                "object_inventory": {
                    "inventory_sha256": "f" * 64,
                    "object_count": 2,
                    "object_bytes": 3,
                },
                "comparison_project": {"available": False},
            },
            capture_output=self.root / "var/capture",
            java_home=self.root / "java",
            java_tool_options="-Xmx4g",
            vm_arguments=("-Dexample=true",),
        )
        self.assertIn("--h2-round-trip", command)
        self.assertNotIn("--prune-work-after-pass", command)
        self.assertEqual(command[1], str(self.root / "scripts/capture_bsim_objects.py"))
        self.assertIn("--vm-arg=-Dexample=true", command)
        project_name = command[command.index("--project-name") + 1]
        self.assertEqual(project_name, "fresh_1111111111111111_g1")
        self.assertNotIn("-", project_name)

    def test_publication_retention_gate_rejects_pruned_or_legacy_work(self) -> None:
        capture_output = self.root / "var/capture"
        (capture_output / "work").mkdir(parents=True)
        expected = {
            "status": "retained-fid-retention-gates-pending",
            "relative_path": "work",
            "exists_after": True,
        }
        self.assertEqual(
            _capture_work_retention({"work_cleanup": expected}, capture_output),
            expected,
        )
        for invalid in (
            {"status": "retained-diagnostic"},
            {
                "status": "pruned-after-pass",
                "relative_path": "work",
                "exists_after": False,
            },
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(BSimQueueCliError, "work retention contract"),
            ):
                _capture_work_retention({"work_cleanup": invalid}, capture_output)
        (capture_output / "work").rmdir()
        with self.assertRaisesRegex(BSimQueueCliError, "unavailable or unsafe"):
            _capture_work_retention({"work_cleanup": expected}, capture_output)

    def test_retained_comparison_must_equal_plan_pinned_tree(self) -> None:
        parent = self.root / "retained"
        parent.mkdir()
        (parent / "sample.gpr").write_bytes(b"project")
        (parent / "sample.rep").mkdir()
        (parent / "sample.rep/data.bin").write_bytes(b"repository")
        snapshot = project_tree_snapshot(parent, "sample")
        checked = {
            "cell_seal": self.root / "seal.json",
            "object_inventory": {
                "inventory_sha256": "f" * 64,
                "object_count": 2,
                "object_bytes": 3,
            },
            "comparison_project": {
                "available": True,
                "source_project_parent": "retained",
                "project_name": "sample",
                "project_tree_snapshot": snapshot,
                "project_tree_sha256": snapshot["sha256"],
            },
        }
        arguments = dict(
            root=self.root,
            allocation=self.allocation(),
            lease={"job_id": "job-" + "1" * 64, "lease_generation": 1},
            checked=checked,
            capture_output=self.root / "var/capture",
            java_home=self.root / "java",
            java_tool_options="-Xmx4g",
            vm_arguments=(),
        )
        command = _capture_command(**arguments)
        self.assertIn(snapshot["sha256"], command)

        (parent / "sample.rep/data.bin").write_bytes(b"drift")
        with self.assertRaisesRegex(BSimQueueCliError, "changed since plan"):
            _capture_command(**arguments)

    def test_top_level_cli_dispatches_bsim_queue(self) -> None:
        with patch("fidb_poc.bsim_queue_cli.main", return_value=7) as target:
            self.assertEqual(cli.main(["bsim-queue", "status"]), 7)
        target.assert_called_once_with(["status"])

    def test_executor_code_chain_is_exact_and_rehashed(self) -> None:
        expected = {
            "coordinator_module": "src/fidb_poc/coordinator.py",
            "coordinator_config_module": "src/fidb_poc/coordinator_config.py",
            "plan_request_module": "src/fidb_poc/plan_request.py",
            "bsim_queue_module": "src/fidb_poc/bsim_queue.py",
            "bsim_queue_cli_module": "src/fidb_poc/bsim_queue_cli.py",
            "bsim_admission_module": "src/fidb_poc/bsim_admission.py",
            "bsim_preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
            "evidence_module": "src/fidb_poc/bsim_evidence.py",
            "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
            "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
            "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
            "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
            "queue_service_module": "src/fidb_poc/queue_cli.py",
            "operations_policy_module": "src/fidb_poc/operations_policy.py",
            "pipeline_module": "src/fidb_poc/pipeline.py",
            "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
        }
        execution = {}
        for index, (key, relative) in enumerate(expected.items(), start=1):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"module {index}\n", encoding="utf-8")
            execution[key] = relative
            execution[f"{key}_sha256"] = sha256_file(path)

        identities = _validate_executor_code_identity(self.root, execution)
        self.assertEqual(set(identities), set(expected))
        self.assertEqual(
            identities["collision_index_module"]["path"],
            "src/fidb_poc/bsim_collision_index.py",
        )

        (self.root / expected["plan_request_module"]).write_text(
            "drift\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(BSimQueueCliError, "plan_request_module differs"):
            _validate_executor_code_identity(self.root, execution)

    def test_portable_catalogue_entry_is_deterministic_and_separates_provenance(
        self,
    ) -> None:
        core = {
            "schema_version": "fidb-bsim-portable-catalogue-entry/v1",
            "status": "pass",
            "source_cell_id": "cell-one",
            "bundle": {
                "relative_path": "objects/bsim-signatures.tar.zst",
                "bytes": 12,
                "sha256": "a" * 64,
                "content_sha256": "b" * 64,
            },
            "provenance_receipt": {
                "relative_path": "provenance/capture-pass-before-cleanup.json",
                "bytes": 34,
                "sha256": "c" * 64,
            },
        }
        first = _portable_catalogue_entry(core)
        second = _portable_catalogue_entry(dict(reversed(list(core.items()))))
        self.assertEqual(first, second)
        self.assertNotEqual(
            first["bundle"]["relative_path"],
            first["provenance_receipt"]["relative_path"],
        )
        self.assertNotEqual(
            first["bundle"]["sha256"], first["provenance_receipt"]["sha256"]
        )
        self.assertEqual(len(first["entry_sha256"]), 64)
        with self.assertRaisesRegex(BSimQueueCliError, "own digest"):
            _portable_catalogue_entry(first)

    def test_bsim_worker_service_is_typed_guarded_and_retains_evidence(self) -> None:
        service = (
            Path(__file__).resolve().parents[1] / "operations/fidb-bsim-worker@.service"
        ).read_text(encoding="utf-8")
        self.assertIn("fidb-poc bsim-queue run", service)
        for argument in (
            "--worker-ordinal %i",
            "--worker-allocation ${FIDB_BSIM_WORKER_ALLOCATION}",
            "--chunk-id ${FIDB_BSIM_CHUNK_ID}",
            "--use-synced-queue",
        ):
            self.assertIn(argument, service)
        self.assertNotIn("fidb-poc queue run", service)
        self.assertNotIn("--prune-work-after-pass", service)

    def test_doctor_services_fail_closed_before_generic_fid_inspection(self) -> None:
        arguments = argparse.Namespace(services=True)
        with (
            patch("fidb_poc.bsim_queue_cli._paths") as paths,
            self.assertRaisesRegex(BSimQueueCliError, "fidb-bsim-worker"),
        ):
            _bsim_doctor(arguments)
        paths.assert_not_called()

    def test_doctor_operations_preflight_uses_synchronized_queue(self) -> None:
        state = self.root / "var/state.sqlite3"
        queue = self.root / "armed.queue.toml"
        arguments = argparse.Namespace(
            services=False,
            project_root=self.root,
            state=state.relative_to(self.root),
            batches=None,
            include_inactive=False,
            history_limit=20,
        )
        report = {
            "queue": {"config_path": str(queue)},
            "recovery": {"candidates": []},
        }
        with (
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(self.root, state, None),
            ),
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch(
                "fidb_poc.incident_report.compile_incident_report",
                return_value=report,
            ),
            patch("fidb_poc.bsim_queue_cli._print_json") as output,
        ):
            self.assertEqual(_bsim_doctor(arguments), 0)
        rendered = output.call_args.args[0]
        self.assertEqual(
            ".venv/bin/fidb-poc bsim-queue preflight --project-root . "
            "--queue armed.queue.toml --state var/state.sqlite3",
            rendered["recovery"]["commands"]["operations"],
        )

    def test_doctor_rejects_a_missing_synchronized_queue_path(self) -> None:
        state = self.root / "var/state.sqlite3"
        arguments = argparse.Namespace(
            services=False,
            project_root=self.root,
            state=state.relative_to(self.root),
            batches=None,
            include_inactive=False,
            history_limit=20,
        )
        with (
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(self.root, state, None),
            ),
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch(
                "fidb_poc.incident_report.compile_incident_report",
                return_value={
                    "queue": {"config_path": None},
                    "recovery": {"candidates": []},
                },
            ),
            self.assertRaisesRegex(BSimQueueCliError, "synchronized queue path"),
        ):
            _bsim_doctor(arguments)

    def test_worker_claim_is_typed_and_stops_after_one_cell(self) -> None:
        allocation = self.allocation()
        config = SimpleNamespace(
            armed=True,
            name="bsim-test",
            source_path=self.root / "queue.toml",
            lease_seconds=60,
            poll_seconds=1,
        )
        block = {
            "active": True,
            "batch_id": "c10-openssl",
            "claim_batch_ids": ["c10-openssl"],
        }

        class FakeCoordinator:
            def __init__(self) -> None:
                self.claims = 0

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": config.name,
                    "config_path": str(config.source_path),
                    "armed": True,
                }

            def execution_block(self):
                return block

            def claim(self, worker_id, *, pool, workload, batch_id):
                self.claims += 1
                self.pool = pool
                self.workload = workload
                self.batch_id = batch_id
                return {"job_id": "job-" + "1" * 64}

            def finish_active_block_if_drained(self, *, actor, expected_complete=None):
                return False

        fake = FakeCoordinator()
        arguments = argparse.Namespace(
            project_root=self.root,
            state=Path("state.sqlite3"),
            queue=Path("queue.toml"),
            worker_id="worker-1",
            worker_ordinal=1,
            worker_allocation=Path("allocation.json"),
            chunk_id="production-01-openssl",
            once=True,
            use_synced_queue=True,
            java_home=self.root / "java",
            java_tool_options="-Xmx4g",
            vm_arg=[],
        )
        with (
            patch("fidb_poc.bsim_queue_cli.PRODUCTION_EXECUTION_ENABLED", True),
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(
                    self.root,
                    self.root / "state.sqlite3",
                    self.root / "queue.toml",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch("fidb_poc.bsim_queue_cli.QueueConfig.load", return_value=config),
            patch(
                "fidb_poc.bsim_queue_cli._config_authority",
                return_value=(
                    self.root / "manifest.json",
                    {},
                    self.root / "plan.toml",
                    {},
                    self.root / "var/runtime",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli.Coordinator", return_value=fake),
            patch(
                "fidb_poc.bsim_queue_cli._validate_worker_allocation",
                return_value=allocation,
            ),
            patch(
                "fidb_poc.bsim_queue_cli._bind_worker_admission",
                return_value=allocation,
            ),
            patch("fidb_poc.bsim_queue_cli.prepare_bsim_preflight_authority"),
            patch(
                "fidb_poc.bsim_queue_cli._worker_slot_lock",
                return_value=nullcontext(),
            ),
            patch("fidb_poc.bsim_queue_cli._execute_claim", return_value=True),
        ):
            self.assertEqual(_run_worker(arguments), 0)
        self.assertEqual(fake.claims, 1)
        self.assertEqual(fake.pool, "bsim-local")
        self.assertEqual(fake.workload, "bsim")
        self.assertEqual(fake.batch_id, "c10-openssl")

    def test_worker_exits_cleanly_when_peer_closes_drained_admission(self) -> None:
        active = {
            "active": True,
            "batch_id": "c10-openssl",
            "claim_batch_ids": ["c10-openssl"],
        }
        inactive = {
            "active": False,
            "batch_id": None,
            "claim_batch_ids": [],
        }

        class FakeCoordinator:
            def __init__(self) -> None:
                self.blocks = iter((active, inactive))
                self.claimed = False

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": self.config.name,
                    "config_path": str(self.config.source_path),
                    "armed": True,
                    "paused": False,
                }

            def execution_block(self):
                return next(self.blocks)

            def claim(self, *_args, **_kwargs):
                self.claimed = True
                raise AssertionError("inactive admission must not claim")

        fake = FakeCoordinator()
        self.assertEqual(self.run_worker_with_fake(fake), 0)
        self.assertFalse(fake.claimed)

    def test_worker_exits_cleanly_when_queue_pauses_without_a_claim(self) -> None:
        block = {
            "active": True,
            "batch_id": "c10-openssl",
            "claim_batch_ids": ["c10-openssl"],
        }

        class FakeCoordinator:
            claims = 0

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": self.config.name,
                    "config_path": str(self.config.source_path),
                    "armed": True,
                    "paused": True,
                }

            def execution_block(self):
                return block

            def claim(self, *_args, **_kwargs):
                self.claims += 1
                return None

            def finish_active_block_if_drained(self, **_kwargs):
                return False

        fake = FakeCoordinator()
        with patch("fidb_poc.bsim_queue_cli.time.sleep") as sleep:
            self.assertEqual(self.run_worker_with_fake(fake), 0)
        self.assertEqual(1, fake.claims)
        sleep.assert_not_called()

    def test_worker_rejects_a_different_active_admission(self) -> None:
        initial = {
            "active": True,
            "batch_id": "c10-openssl",
            "claim_batch_ids": ["c10-openssl"],
        }
        changed = {
            "active": True,
            "batch_id": "c10-sqlite",
            "claim_batch_ids": ["c10-sqlite"],
        }

        class FakeCoordinator:
            def __init__(self) -> None:
                self.blocks = iter((initial, changed))

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": self.config.name,
                    "config_path": str(self.config.source_path),
                    "armed": True,
                    "paused": False,
                }

            def execution_block(self):
                return next(self.blocks)

        with self.assertRaisesRegex(BSimQueueCliError, "admission changed"):
            self.run_worker_with_fake(FakeCoordinator())

    def test_worker_retries_an_unpaused_active_block_with_no_claim(self) -> None:
        active = {
            "active": True,
            "batch_id": "c10-openssl",
            "claim_batch_ids": ["c10-openssl"],
        }
        inactive = {
            "active": False,
            "batch_id": None,
            "claim_batch_ids": [],
        }

        class FakeCoordinator:
            claims = 0

            def __init__(self) -> None:
                self.blocks = iter((active, active, inactive))

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": self.config.name,
                    "config_path": str(self.config.source_path),
                    "armed": True,
                    "paused": False,
                }

            def execution_block(self):
                return next(self.blocks)

            def claim(self, *_args, **_kwargs):
                self.claims += 1
                return None

            def finish_active_block_if_drained(self, **_kwargs):
                return False

        fake = FakeCoordinator()
        with patch("fidb_poc.bsim_queue_cli.time.sleep") as sleep:
            self.assertEqual(self.run_worker_with_fake(fake), 0)
        self.assertEqual(1, fake.claims)
        sleep.assert_called_once_with(1)

    def test_production_execution_is_enabled_for_reviewed_successor(self) -> None:
        self.assertTrue(bsim_queue_cli.PRODUCTION_EXECUTION_ENABLED)
        self.assertIsNone(bsim_queue_cli.PRODUCTION_EXECUTION_BLOCKER)

    def test_recovery_disarm_binds_exact_predecessor_to_armed_queue_path(self) -> None:
        armed, state = self.write_closed_config_authority(armed=True)
        predecessor = QueueConfig.load(self.root / "queue.toml", self.root)
        observed: dict[str, object] = {}

        class FakeCoordinator:
            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def disarm_for_recovery(self, config, **kwargs):
                observed["config"] = config
                observed["kwargs"] = kwargs
                return {"armed": False, "paused": True}

        arguments = argparse.Namespace(
            project_root=self.root,
            state=state.relative_to(self.root),
            queue=Path("armed.queue.toml"),
            expected_queue_sha256=sha256_file(self.root / "armed.queue.toml"),
            predecessor_queue=Path("queue.toml"),
            expected_predecessor_queue_sha256=sha256_file(self.root / "queue.toml"),
            expected_sync_generation=2,
            expected_active_jobs=222,
            expected_live_jobs=0,
            reason="bounded recovery test",
        )
        with (
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch(
                "fidb_poc.bsim_queue_cli.Coordinator",
                return_value=FakeCoordinator(),
            ),
            patch("fidb_poc.bsim_queue_cli._print_json"),
        ):
            self.assertEqual(_bsim_disarm_for_recovery(arguments), 0)

        recovery = observed["config"]
        self.assertFalse(recovery.armed)
        self.assertEqual(armed.source_path, recovery.source_path)
        self.assertEqual(predecessor.name, recovery.name)
        self.assertEqual(predecessor.batch_order, recovery.batch_order)
        self.assertEqual("operator:bsim-recovery", observed["kwargs"]["actor"])

    def test_executor_pin_drift_stops_worker_before_any_claim(self) -> None:
        config = SimpleNamespace(
            armed=True,
            name="bsim-test",
            source_path=self.root / "queue.toml",
        )

        class NoClaimCoordinator:
            claimed = False

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def status(self):
                return {
                    "config_name": config.name,
                    "config_path": str(config.source_path),
                    "armed": True,
                }

            def execution_block(self):
                return {
                    "active": True,
                    "batch_id": "c10-openssl",
                    "claim_batch_ids": ["c10-openssl"],
                }

            def claim(self, *_args, **_kwargs):
                self.claimed = True
                raise AssertionError("claim crossed a failed code-identity gate")

        fake = NoClaimCoordinator()
        arguments = argparse.Namespace(
            project_root=self.root,
            state=Path("state.sqlite3"),
            queue=Path("queue.toml"),
            worker_id="worker-1",
            worker_ordinal=1,
            worker_allocation=Path("allocation.json"),
            chunk_id="production-01-openssl",
            once=True,
            use_synced_queue=True,
            java_home=self.root / "java",
            java_tool_options=None,
            vm_arg=[],
        )
        with (
            patch("fidb_poc.bsim_queue_cli.PRODUCTION_EXECUTION_ENABLED", True),
            patch(
                "fidb_poc.bsim_queue_cli._paths",
                return_value=(
                    self.root,
                    self.root / "state.sqlite3",
                    self.root / "queue.toml",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli._existing_state"),
            patch("fidb_poc.bsim_queue_cli.QueueConfig.load", return_value=config),
            patch(
                "fidb_poc.bsim_queue_cli._config_authority",
                return_value=(
                    self.root / "manifest.json",
                    {},
                    self.root / "plan.toml",
                    {},
                    self.root / "var/runtime",
                ),
            ),
            patch("fidb_poc.bsim_queue_cli.Coordinator", return_value=fake),
            patch(
                "fidb_poc.bsim_queue_cli._validate_worker_allocation",
                side_effect=BSimQueueCliError(
                    "plan_request_module differs from generated authority"
                ),
            ),
            self.assertRaisesRegex(BSimQueueCliError, "plan_request_module differs"),
        ):
            _run_worker(arguments)
        self.assertFalse(fake.claimed)

    def test_disabled_production_rejects_all_forward_requeue_and_recovery_commands(
        self,
    ) -> None:
        commands = (
            ("resume",),
            (
                "reconfigure-runtime",
                "--expected-sync-generation",
                "1",
                "--expected-active-jobs",
                "1",
                "--reason",
                "test",
            ),
            (
                "requeue-failed",
                "--batch",
                "c10-openssl",
                "--expected-count",
                "1",
                "--reason",
                "test",
            ),
            (
                "requeue-interrupted",
                "--batch",
                "c10-openssl",
                "--expected-count",
                "1",
                "--reason",
                "test",
            ),
            (
                "requeue-interrupted-set",
                "--scope",
                "c10-openssl=1",
                "--reason",
                "test",
            ),
        )
        for command in commands:
            with self.subTest(command=command[0]):
                errors = io.StringIO()
                with (
                    patch("fidb_poc.bsim_queue_cli.Coordinator") as coordinator,
                    patch("fidb_poc.bsim_queue_cli._existing_state") as state,
                    patch("sys.stderr", errors),
                ):
                    self.assertEqual(bsim_queue_cli.main(command), 1)
                coordinator.assert_not_called()
                state.assert_not_called()
                self.assertIn("recovery mutations require", errors.getvalue())

    def test_disabled_production_keeps_pause_and_disarm_available(self) -> None:
        with patch("fidb_poc.bsim_queue_cli._pause", return_value=17) as pause:
            self.assertEqual(bsim_queue_cli.main(("pause",)), 17)
        pause.assert_called_once()

        arguments = (
            "disarm-for-recovery",
            "--expected-queue-sha256",
            "a" * 64,
            "--predecessor-queue",
            "queue.toml",
            "--expected-predecessor-queue-sha256",
            "b" * 64,
            "--expected-sync-generation",
            "1",
            "--expected-active-jobs",
            "1",
            "--expected-live-jobs",
            "0",
            "--reason",
            "safe stop",
        )
        with patch(
            "fidb_poc.bsim_queue_cli._bsim_disarm_for_recovery", return_value=19
        ) as disarm:
            self.assertEqual(bsim_queue_cli.main(arguments), 19)
        disarm.assert_called_once()


if __name__ == "__main__":
    unittest.main()
