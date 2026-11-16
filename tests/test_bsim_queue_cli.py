from __future__ import annotations

import argparse
from contextlib import ExitStack, nullcontext
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import bsim_queue_cli, cli
from fidb_poc.bsim_queue import BSimQueueError
from fidb_poc.bsim_queue_cli import (
    BSimCellFailure,
    BSimQueueCliError,
    WorkerAllocation,
    _arm,
    _admitted_reconciliation,
    _bsim_disarm_for_recovery,
    _bsim_doctor,
    _capture_command,
    _capture_work_retention,
    _config_authority,
    _durably_stop_failed_claim,
    _portable_catalogue_entry,
    _queue_contract,
    _rehash_worker_execution_authority,
    _run_capture_process,
    _run_worker,
    _start_block,
    _sync,
    _validate_executor_code_identity,
    _worker_cgroup_document,
    parser,
)
from fidb_poc.bsim_evidence import sha256_file
from fidb_poc.bsim_evidence import project_tree_snapshot
from fidb_poc.bsim_runtime import (
    OUTER_UNSET_ENVIRONMENT,
    isolated_bsim_cli_command,
)
from fidb_poc.coordinator import Coordinator, CoordinatorError
from fidb_poc.coordinator_config import QueueConfig
from fidb_poc.plan_request import queue_identity_digest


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
        (self.root / "python").write_text("", encoding="utf-8")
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
            runtime_identity={
                "sealed_runtime": {"python": {"executable": str(self.root / "python")}}
            },
            admission_id="a" * 64,
        )

    def test_reviewed_partial_reconciliation_is_publishable(self) -> None:
        admission = {
            "status": "admitted-partial",
            "function_errors": 1,
            "explicit_function_omissions": 1,
            "omission_rate_ppm": 46,
            "max_explicit_function_omissions_per_asset": 1,
            "max_explicit_function_omission_rate_ppm": 100,
        }
        capture = {
            "reconciliation": {
                "status": "partial",
                "admission": admission,
            }
        }
        self.assertEqual(admission, _admitted_reconciliation(capture))

    def test_reconciliation_admission_must_match_raw_status(self) -> None:
        for reconciliation_status, admission_status in (
            ("partial", "admitted-complete"),
            ("pass", "admitted-partial"),
            ("failed", "admitted-partial"),
        ):
            with self.subTest(
                reconciliation_status=reconciliation_status,
                admission_status=admission_status,
            ):
                with self.assertRaisesRegex(
                    BSimCellFailure, "reviewed completeness policy"
                ):
                    _admitted_reconciliation(
                        {
                            "reconciliation": {
                                "status": reconciliation_status,
                                "admission": {"status": admission_status},
                            }
                        }
                    )

    def test_per_claim_rehash_rejects_post_allocation_runtime_drift(self) -> None:
        source = self.root / "src/fidb_poc/bsim_runtime.py"
        source.parent.mkdir(parents=True)
        source.write_text("sealed = True\n", encoding="utf-8")
        allocation = self.allocation()
        allocation = replace(
            allocation,
            receipt_sha256=sha256_file(allocation.receipt_path),
            queue_sha256=sha256_file(allocation.queue_path),
            manifest_sha256=sha256_file(allocation.manifest_path),
            plan_sha256=sha256_file(allocation.plan_path),
            capture_driver_sha256=sha256_file(allocation.capture_driver),
            plan={"execution": {}, "profile": {}},
        )
        with (
            patch(
                "fidb_poc.bsim_queue_cli._validate_executor_code_identity",
                return_value=allocation.executor_code_identity,
            ),
            patch(
                "fidb_poc.bsim_queue_cli.validate_python_import_authority",
                return_value={
                    "python": allocation.runtime_identity["sealed_runtime"]["python"],
                    "native_runtime_libraries": None,
                },
            ) as runtime,
        ):
            _rehash_worker_execution_authority(self.root, allocation)
            source.write_text("sealed = False\n", encoding="utf-8")
            runtime.side_effect = bsim_queue_cli.BSimRuntimeError(
                "Python project source tree changed"
            )
            with self.assertRaisesRegex(
                BSimQueueCliError, "project source tree changed"
            ):
                _rehash_worker_execution_authority(self.root, allocation)

    def test_v46_forward_route_rejects_ambient_console_before_handler(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli.DEFAULT_QUEUE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("reviewed isolated BSim launcher", stderr.getvalue())

    def test_pathological_quarantine_is_a_typed_bsim_command(self) -> None:
        job_id = f"job-{'a' * 64}"
        with (
            patch("fidb_poc.bsim_queue_cli._require_sealed_entry"),
            patch(
                "fidb_poc.bsim_queue_cli._bsim_quarantine_pathological",
                return_value=29,
            ) as handler,
        ):
            result = bsim_queue_cli.main(
                [
                    "quarantine-pathological",
                    "--project-root",
                    str(self.root),
                    "--state",
                    str(self.root / bsim_queue_cli.DEFAULT_STATE),
                    "--batch",
                    "c10-openssl",
                    "--job",
                    job_id,
                    "--expected-count",
                    "1",
                    "--reason",
                    "reviewed deterministic failure",
                ]
            )
        self.assertEqual(29, result)
        arguments = handler.call_args.args[0]
        self.assertEqual("bsim", arguments.coordinator_workload)
        self.assertEqual([job_id], arguments.jobs)

    def test_preserved_v14_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V14_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V14_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v14 control/admission commands", stderr.getvalue())

    def test_preserved_v15_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V15_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V15_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v15 control/admission commands", stderr.getvalue())

    def test_v46_pause_requires_the_sealed_launcher(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._pause") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "pause",
                    "--project-root",
                    str(self.root),
                    "--state",
                    str(self.root / bsim_queue_cli.DEFAULT_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("reviewed isolated BSim launcher", stderr.getvalue())

    def test_every_disabled_recovery_route_is_rejected_without_path_access(
        self,
    ) -> None:
        for command in sorted(
            bsim_queue_cli._V37_DISABLED_DB_RECOVERY_COMMANDS - {"pause"}
        ):
            with (
                self.subTest(command=command),
                self.assertRaisesRegex(
                    BSimQueueCliError, "database recovery mutations are disabled"
                ),
            ):
                bsim_queue_cli._require_v46_sealed_entry(
                    argparse.Namespace(command=command)
                )

    def test_v46_state_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli.DEFAULT_STATE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-state")
        alias = self.root / "state-hardlink.sqlite3"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=alias, queue=None)
        self.assertTrue(bsim_queue_cli._targets_v46_authority(arguments, self.root))

    def test_v46_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli.DEFAULT_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-queue")
        alias = self.root / "queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v46_authority(arguments, self.root))

    def test_preserved_v45_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli._V45_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-v45-queue")
        alias = self.root / "v45-queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v45_authority(arguments, self.root))

    def test_preserved_v37_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli._V37_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-v37-queue")
        alias = self.root / "v37-queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v37_authority(arguments, self.root))

    def test_preserved_v38_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli._V38_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-v38-queue")
        alias = self.root / "v38-queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v38_authority(arguments, self.root))

    def test_preserved_v39_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli._V39_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-v39-queue")
        alias = self.root / "v39-queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v39_authority(arguments, self.root))

    def test_preserved_v40_queue_hardlink_targets_sealed_authority(self) -> None:
        canonical = self.root / bsim_queue_cli._V40_QUEUE
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_bytes(b"sealed-v40-queue")
        alias = self.root / "v40-queue-hardlink.toml"
        os.link(canonical, alias)
        arguments = argparse.Namespace(state=None, queue=alias)
        self.assertTrue(bsim_queue_cli._targets_v40_authority(arguments, self.root))

    def test_preserved_v31_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V31_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V31_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v31 control/admission commands", stderr.getvalue())

    def test_preserved_v32_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V32_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V32_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v32 control/admission commands", stderr.getvalue())

    def test_preserved_v33_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V33_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V33_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v33 control/admission commands", stderr.getvalue())

    def test_preserved_v34_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V34_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V34_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v34 control/admission commands", stderr.getvalue())

    def test_preserved_v35_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V35_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V35_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v35 control/admission commands", stderr.getvalue())

    def test_preserved_v26_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V26_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V26_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v26 control/admission commands", stderr.getvalue())

    def test_preserved_v26_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V26_QUEUE
        state = self.root / bsim_queue_cli._V26_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v26-queue")
        state.write_bytes(b"preserved-v26-state")
        queue_alias = self.root / "v26-queue-hardlink.toml"
        state_alias = self.root / "v26-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v26_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v26_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v27_forward_route_rejects_ambient_console(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._sync") as handler,
            patch("sys.stderr", io.StringIO()) as stderr,
        ):
            result = bsim_queue_cli.main(
                [
                    "sync",
                    "--project-root",
                    str(self.root),
                    "--queue",
                    str(self.root / bsim_queue_cli._V27_QUEUE),
                    "--state",
                    str(self.root / bsim_queue_cli._V27_STATE),
                ]
            )
        self.assertEqual(1, result)
        handler.assert_not_called()
        self.assertIn("v27 control/admission commands", stderr.getvalue())

    def test_preserved_v27_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V27_QUEUE
        state = self.root / bsim_queue_cli._V27_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v27-queue")
        state.write_bytes(b"preserved-v27-state")
        queue_alias = self.root / "v27-queue-hardlink.toml"
        state_alias = self.root / "v27-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v27_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v27_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v22_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V22_QUEUE
        state = self.root / bsim_queue_cli._V22_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v22-queue")
        state.write_bytes(b"preserved-v22-state")
        queue_alias = self.root / "v22-queue-hardlink.toml"
        state_alias = self.root / "v22-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v22_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v22_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v23_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V23_QUEUE
        state = self.root / bsim_queue_cli._V23_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v23-queue")
        state.write_bytes(b"preserved-v23-state")
        queue_alias = self.root / "v23-queue-hardlink.toml"
        state_alias = self.root / "v23-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v23_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v23_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v16_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V16_QUEUE
        state = self.root / bsim_queue_cli._V16_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v16-queue")
        state.write_bytes(b"preserved-v16-state")
        queue_alias = self.root / "v16-queue-hardlink.toml"
        state_alias = self.root / "v16-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v16_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v16_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v17_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V17_QUEUE
        state = self.root / bsim_queue_cli._V17_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v17-queue")
        state.write_bytes(b"preserved-v17-state")
        queue_alias = self.root / "v17-queue-hardlink.toml"
        state_alias = self.root / "v17-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v17_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v17_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v18_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V18_QUEUE
        state = self.root / bsim_queue_cli._V18_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v18-queue")
        state.write_bytes(b"preserved-v18-state")
        queue_alias = self.root / "v18-queue-hardlink.toml"
        state_alias = self.root / "v18-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v18_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v18_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v19_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V19_QUEUE
        state = self.root / bsim_queue_cli._V19_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v19-queue")
        state.write_bytes(b"preserved-v19-state")
        queue_alias = self.root / "v19-queue-hardlink.toml"
        state_alias = self.root / "v19-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v19_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v19_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v14_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V14_QUEUE
        state = self.root / bsim_queue_cli._V14_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v14-queue")
        state.write_bytes(b"preserved-v14-state")
        queue_alias = self.root / "v14-queue-hardlink.toml"
        state_alias = self.root / "v14-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v14_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v14_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
        )

    def test_preserved_v15_hardlinks_target_sealed_authority(self) -> None:
        queue = self.root / bsim_queue_cli._V15_QUEUE
        state = self.root / bsim_queue_cli._V15_STATE
        queue.parent.mkdir(parents=True, exist_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        queue.write_bytes(b"preserved-v15-queue")
        state.write_bytes(b"preserved-v15-state")
        queue_alias = self.root / "v15-queue-hardlink.toml"
        state_alias = self.root / "v15-state-hardlink.sqlite3"
        os.link(queue, queue_alias)
        os.link(state, state_alias)
        self.assertTrue(
            bsim_queue_cli._targets_v15_authority(
                argparse.Namespace(state=None, queue=queue_alias), self.root
            )
        )
        self.assertTrue(
            bsim_queue_cli._targets_v15_authority(
                argparse.Namespace(state=state_alias, queue=None), self.root
            )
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

    def write_typed_canary_authority(self) -> dict[str, object]:
        campaign_root = self.root / "var/fidb-bsim/c10-typed-test-v46"
        campaign_root.mkdir(parents=True, exist_ok=True)
        typed_root = campaign_root / "typed-canary"
        production_root = campaign_root / "production"
        production_state = campaign_root / "coordinator.sqlite3"
        manifest_path = campaign_root / "materialized-plan.json"
        plan_path = self.root / "plan.toml"
        typed_service = self.root / "operations/fidb-bsim-typed-canary-v46.service"
        typed_service.parent.mkdir(parents=True, exist_ok=True)
        typed_service.write_text("[Service]\nProtectSystem=strict\n", encoding="utf-8")
        terminal_recorder = self.root / "scripts/record_bsim_typed_terminal_v46.py"
        terminal_recorder.write_text("# reviewed recorder\n", encoding="utf-8")
        installed_service = self.root / "user-units/fidb-bsim-typed-canary-v46.service"
        installed_service.parent.mkdir(parents=True, exist_ok=True)
        installed_service.write_bytes(typed_service.read_bytes())
        source_cell_id = "sealed-cell-sqlite"
        descriptor = {
            "schema_version": "fidb-bsim-c10-typed-canary/v1",
            "mode": "isolated-one-cell-prearm",
            "selection": "minimum-program-count-among-exact-p95-canary-chunks",
            "chunk_id": "canary-02-sqlite",
            "chunk_sha256": "c" * 64,
            "library_id": "sqlite",
            "workload_stratum_id": "c10-sqlite",
            "source_cell_id": source_cell_id,
            "expected_cells": 1,
            "expected_programs": 1,
            "max_workers": 1,
            "require_h2_round_trip": True,
            "required_before_production_arm": True,
            "counts_toward_stratum_qualification": False,
            "require_terminal_evidence": True,
            "systemd_unit": "fidb-bsim-typed-canary-v46.service",
            "production_admission_effect": "none",
        }
        manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": "c10-typed-test-v46",
            "typed_canary": descriptor,
        }
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8"
        )
        queue_row = {
            "position": 1,
            "base_cell": source_cell_id,
            "factor_variants": [],
            "state": "planned",
            "blockers": [],
        }
        queue_digest = queue_identity_digest([queue_row])
        queue_path = self.root / "typed.queue.toml"
        queue_path.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-queue/v1"',
                    'name = "c10-typed-test-v46"',
                    "",
                    "[queue]",
                    "armed = true",
                    "max_workers = 1",
                    'batch_order = ["typed-canary-sqlite"]',
                    "poll_seconds = 5",
                    "lease_seconds = 7200",
                    "max_attempts = 1",
                    "retry_backoff_seconds = 60",
                    "retry_backoff_max_seconds = 300",
                    "authority_failure_threshold = 1",
                    "",
                    "[schedule]",
                    "enabled = false",
                    'timezone = "Europe/Luxembourg"',
                    'days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]',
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
                    'id = "typed-canary-sqlite"',
                    'name = "C10 fresh BSim · isolated SQLite typed canary"',
                    f'plan = "{manifest_path.relative_to(self.root).as_posix()}"',
                    f'plan_sha256 = "{sha256_file(manifest_path)}"',
                    'matrices = ["c10-sqlite"]',
                    f'queue_digest = "{queue_digest}"',
                    "executions = 1",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        config = QueueConfig.load(queue_path, self.root)
        cell = {
            "id": source_cell_id,
            "matrix": "c10-sqlite",
            "kind": "bsim-sealed",
            "status": "planned",
            "routing": {
                "executor": "bsim-local",
                "worker_pool": "bsim-local",
            },
            "library": {
                "id": "sqlite",
                "workload_stratum_id": "c10-sqlite",
            },
        }
        resolved = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "c10-typed-test-v46-typed-canary",
            "plan_digest": "d" * 64,
            "matrices": [
                {
                    "id": "c10-sqlite",
                    "kind": "bsim-sealed",
                    "library_id": "sqlite",
                    "position": 1,
                }
            ],
            "cells": [cell],
            "queue_preview": [queue_row],
            "queue_digest": queue_digest,
        }
        plan = {
            "execution": {
                "typed_canary_service_template": typed_service.relative_to(
                    self.root
                ).as_posix(),
                "typed_canary_service_template_sha256": sha256_file(typed_service),
                "typed_terminal_recorder": terminal_recorder.relative_to(
                    self.root
                ).as_posix(),
                "typed_terminal_recorder_sha256": sha256_file(terminal_recorder),
            },
            "typed_canary": {
                "require_terminal_evidence": True,
            },
            "outputs": {
                "coordinator_database": production_state.relative_to(
                    self.root
                ).as_posix(),
                "production_root": production_root.relative_to(self.root).as_posix(),
            },
            "profile": {},
        }
        authority = (manifest_path, manifest, plan_path, plan, typed_root)
        return {
            "config": config,
            "queue": queue_path,
            "plan": plan_path,
            "plan_document": plan,
            "manifest": manifest_path,
            "authority": authority,
            "descriptor": descriptor,
            "resolved": resolved,
            "cell": cell,
            "typed_root": typed_root,
            "state": typed_root / "coordinator.sqlite3",
            "production_root": production_root,
            "production_state": production_state,
            "service": typed_service,
            "installed_service": installed_service,
            "terminal_recorder": terminal_recorder,
        }

    def typed_canary_allocation(
        self,
        fixture: dict[str, object],
        receipt_path: Path,
    ) -> WorkerAllocation:
        typed_root = fixture["typed_root"]
        queue_path = fixture["queue"]
        manifest_path = fixture["manifest"]
        plan_path = fixture["plan"]
        assert isinstance(typed_root, Path)
        assert isinstance(queue_path, Path)
        assert isinstance(manifest_path, Path)
        assert isinstance(plan_path, Path)
        return replace(
            self.allocation(),
            receipt_path=receipt_path,
            receipt_sha256=sha256_file(receipt_path),
            receipt=json.loads(receipt_path.read_text(encoding="utf-8")),
            resolved_workers=1,
            worker_ordinal=1,
            chunk={
                "chunk_id": "canary-02-sqlite",
                "kind": "canary",
                "library_id": "sqlite",
                "workload_stratum_id": "c10-sqlite",
                "cell_count": 1,
                "source_cell_ids": ["sealed-cell-sqlite"],
            },
            batch_id="typed-canary-sqlite",
            queue_path=queue_path,
            queue_sha256=sha256_file(queue_path),
            manifest_path=manifest_path,
            manifest_sha256=sha256_file(manifest_path),
            plan_path=plan_path,
            plan_sha256=sha256_file(plan_path),
            plan=fixture["plan_document"],
            queued_cells=(fixture["cell"],),
            runtime_root=typed_root,
            production_root=typed_root / "publication",
            prune_work_after_pass=False,
        )

    def enter_typed_canary_prerequisites(
        self,
        stack: ExitStack,
        fixture: dict[str, object],
    ) -> dict[str, object]:
        checked = {
            "library_id": "sqlite",
            "workload_stratum_id": "c10-sqlite",
            "cell_seal": self.root / "seal.json",
            "object_inventory": {
                "inventory_sha256": "e" * 64,
                "object_count": 1,
                "object_bytes": 1,
            },
            "comparison_project": {"available": False},
        }
        stack.enter_context(
            patch(
                "fidb_poc.bsim_queue_cli._typed_canary_authority",
                return_value=(
                    fixture["authority"],
                    fixture["descriptor"],
                    fixture["typed_root"],
                    fixture["state"],
                ),
            )
        )
        stack.enter_context(
            patch(
                "fidb_poc.bsim_queue_cli.resolve_bsim_typed_canary_plan",
                return_value=fixture["resolved"],
            )
        )
        stack.enter_context(patch("fidb_poc.bsim_queue_cli.validate_runtime_identity"))
        stack.enter_context(
            patch("fidb_poc.bsim_queue_cli._validate_executor_code_identity")
        )
        stack.enter_context(
            patch(
                "fidb_poc.bsim_queue_cli.prepare_bsim_preflight_authority",
                return_value=object(),
            )
        )
        stack.enter_context(
            patch(
                "fidb_poc.bsim_queue_cli.preflight_bsim_cell",
                return_value=checked,
            )
        )
        stack.enter_context(
            patch(
                "fidb_poc.bsim_queue_cli.resolve_from_files",
                return_value={
                    "schema_version": "fidb-bsim-c10-worker-resolution/v2",
                    "status": "pass",
                    "blockers": [],
                    "resolved_workers": 1,
                },
            )
        )
        return checked

    def typed_runtime_document(self, fixture: dict[str, object]) -> dict[str, object]:
        typed_root = fixture["typed_root"]
        assert isinstance(typed_root, Path)
        service = fixture["installed_service"]
        reviewed_service = fixture["service"]
        assert isinstance(service, Path)
        assert isinstance(reviewed_service, Path)
        service_identity = {
            "path": str(service),
            "bytes": service.stat().st_size,
            "sha256": sha256_file(service),
        }
        return {
            "schema_version": "fidb-bsim-worker-runtime/v1",
            "status": "pass",
            "worker_id": "typed-canary-v46",
            "worker_ordinal": 1,
            "unit": "fidb-bsim-typed-canary-v46.service",
            "invocation_id": "a" * 32,
            "cgroup_path": ("/user.slice/app.slice/fidb-bsim-typed-canary-v46.service"),
            "limits": {
                "cpu_max": "400000 100000",
                "cpu_quota_ratio": 4,
                "memory_high": 6 * 1024**3,
                "memory_max": 8 * 1024**3,
                "pids_max": 2048,
            },
            "sandbox": {
                "schema_version": "fidb-bsim-typed-canary-systemd-sandbox/v1",
                "status": "pass",
                "unit": "fidb-bsim-typed-canary-v46.service",
                "fragment": service_identity,
                "reviewed_fragment": {
                    "path": "operations/fidb-bsim-typed-canary-v46.service",
                    "bytes": reviewed_service.stat().st_size,
                    "sha256": sha256_file(reviewed_service),
                },
                "properties": {
                    "FragmentPath": str(service),
                    "ProtectSystem": "strict",
                    "ReadWritePaths": str(typed_root),
                },
                "mount_namespace": {
                    "schema_version": ("fidb-bsim-typed-canary-mount-sandbox/v1"),
                    "status": "pass",
                    "targets": {},
                    "only_typed_root_writable_below_project": True,
                },
            },
        }

    def run_typed_canary_execution(
        self,
        fixture: dict[str, object],
        *,
        capture_error: BaseException | None = None,
    ) -> tuple[int, object]:
        typed_root = fixture["typed_root"]
        assert isinstance(typed_root, Path)
        typed_root.mkdir(mode=0o700)
        typed_root.chmod(0o700)
        arguments = parser().parse_args(
            [
                "typed-canary",
                "--project-root",
                str(self.root),
                "--queue",
                str(fixture["queue"]),
                "--execute",
            ]
        )
        verification = {
            "schema_version": "fidb-bsim-independent-capture-verification/v1",
            "status": "pass",
            "semantic_sha256": "1" * 64,
            "content_sha256": "2" * 64,
            "signature_count": 1,
            "unique_vector_count": 1,
        }

        def run_capture(
            _command,
            *,
            attempt_root,
            environment,
            timeout_seconds,
            termination_grace_seconds,
        ):
            del environment, timeout_seconds, termination_grace_seconds
            if capture_error is not None:
                raise capture_error
            output = attempt_root / "capture"
            output.mkdir()
            vector = output / "vector-index.bin"
            vector.write_bytes(b"vector")
            capture = {
                "schema_version": "fidb-bsim-project-capture-result/v1",
                "capture_method": "fresh-sealed-object-import/v1",
                "status": "pass",
                "vector_index": {
                    "path": vector.relative_to(self.root).as_posix(),
                    "bytes": vector.stat().st_size,
                    "sha256": sha256_file(vector),
                    "record_count": 1,
                },
            }
            (output / "capture-result.json").write_text(
                json.dumps(capture, sort_keys=True) + "\n", encoding="utf-8"
            )
            return {
                "returncode": 0,
                "timed_out": False,
                "duration_ns": 1,
                "stdout": str(attempt_root / "capture-driver.stdout.log"),
                "stderr": str(attempt_root / "capture-driver.stderr.log"),
            }

        seal = {
            "outputs": {
                "bundle": {"path": "bundle", "bytes": 1, "sha256": "3" * 64},
                "provenance_receipt": {
                    "path": "provenance",
                    "bytes": 1,
                    "sha256": "4" * 64,
                },
                "independent_verification": {
                    "path": "verification",
                    "bytes": 1,
                    "sha256": "5" * 64,
                },
            }
        }

        def publish(*, allocation, lease, staging, **_kwargs):
            final = bsim_queue_cli._publication_final(allocation, lease)
            final.parent.mkdir(parents=True, exist_ok=True)
            (staging / "cell-seal.json").write_text("{}\n", encoding="utf-8")
            staging.rename(final)
            return final, seal

        class CollisionIndex:
            def __init__(self, *_args, **_kwargs) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_error):
                return None

            def admit(
                self, *, vector_index, expected_sha256, expected_count, **_kwargs
            ):
                self.asserted_vector = vector_index
                return {
                    "admission_id": "6" * 64,
                    "vector_index": {
                        "sha256": expected_sha256,
                        "record_count": expected_count,
                    },
                }

        with ExitStack() as stack:
            self.enter_typed_canary_prerequisites(stack, fixture)
            stack.enter_context(
                patch("fidb_poc.bsim_queue_cli._typed_canary_environment")
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._worker_cgroup_document",
                    return_value=self.typed_runtime_document(fixture),
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._validate_worker_allocation",
                    side_effect=lambda **keywords: self.typed_canary_allocation(
                        fixture, keywords["receipt_path"]
                    ),
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._capture_command",
                    return_value=["sealed-capture"],
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._rehash_worker_execution_authority",
                    return_value={},
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli.minimal_runtime_environment",
                    return_value={"PATH": "/usr/bin"},
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._run_capture_process",
                    side_effect=run_capture,
                )
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli.verify_capture_output",
                    return_value=verification,
                )
            )
            stack.enter_context(
                patch("fidb_poc.bsim_queue_cli.BSimCollisionIndex", CollisionIndex)
            )
            stack.enter_context(
                patch("fidb_poc.bsim_queue_cli._publish_cell", side_effect=publish)
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._verify_published_cell",
                    return_value=(seal, verification),
                )
            )
            emitted = stack.enter_context(patch("fidb_poc.bsim_queue_cli._print_json"))
            stack.enter_context(patch("sys.stdout", io.StringIO()))
            stack.enter_context(patch("sys.stderr", io.StringIO()))
            result = bsim_queue_cli._typed_canary(arguments)
        return result, emitted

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
            patch("fidb_poc.bsim_queue_cli._require_production_read_only_handoff"),
        ):
            self.assertEqual(_sync(sync_arguments), 0)
            self.assertEqual(_sync(sync_arguments), 0)
            with Coordinator(state, self.root, expected_workload="bsim") as coordinator:
                self.assertEqual(1, coordinator.status()["sync_generation"])
                self.assertEqual(
                    1,
                    sum(
                        event["event_type"] == "queue.synced"
                        for event in coordinator.events()
                    ),
                )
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
                ) as guarded_sync,
                self.assertRaisesRegex(RuntimeError, "pre-sync failure"),
            ):
                _arm(arm_arguments)
            self.assertTrue(
                guarded_sync.call_args.kwargs[
                    "resume_pathological_quarantine_on_guarded_arm"
                ]
            )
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

            with self.assertRaisesRegex(BSimQueueCliError, "limited to virgin"):
                _sync(sync_arguments)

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
            copied_arm = self.root / "other" / arm_path.name
            copied_arm.parent.mkdir()
            copied_arm.write_bytes(arm_path.read_bytes())
            copied_start = argparse.Namespace(
                **{
                    **vars(start_arguments),
                    "arm_receipt": copied_arm.relative_to(self.root),
                }
            )
            with self.assertRaisesRegex(BSimQueueCliError, "arm receipt must use"):
                _start_block(copied_start)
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

    def test_run_parser_rejects_operator_java_overrides(self) -> None:
        with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
            parser().parse_args(
                [
                    "run",
                    "--worker-id",
                    "worker-1",
                    "--worker-ordinal",
                    "1",
                    "--worker-allocation",
                    "allocation.json",
                    "--chunk-id",
                    "production-01-openssl",
                    "--java-home",
                    "/tmp/unsealed-java",
                ]
            )

    def test_typed_canary_parser_exposes_only_closed_check_and_execute_modes(
        self,
    ) -> None:
        checked = parser().parse_args(["typed-canary", "--check"])
        executed = parser().parse_args(["typed-canary", "--execute"])
        self.assertTrue(checked.check)
        self.assertFalse(checked.execute)
        self.assertFalse(executed.check)
        self.assertTrue(executed.execute)
        for forbidden in (
            "state",
            "output",
            "java_home",
            "java_tool_options",
            "vm_arg",
        ):
            self.assertFalse(hasattr(checked, forbidden))
        for arguments in (
            ["typed-canary"],
            ["typed-canary", "--check", "--execute"],
            ["typed-canary", "--check", "--state", "state.sqlite3"],
            ["typed-canary", "--check", "--output", "result.json"],
            ["typed-canary", "--check", "--java-home", "/tmp/java"],
            ["typed-canary", "--check", "--java-tool-options=-Xmx1g"],
            ["typed-canary", "--check", "--vm-arg=-Dunsafe=true"],
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
                    parser().parse_args(arguments)

    def test_typed_canary_check_never_opens_or_creates_a_coordinator(self) -> None:
        fixture = self.write_typed_canary_authority()
        arguments = parser().parse_args(
            [
                "typed-canary",
                "--project-root",
                str(self.root),
                "--queue",
                str(fixture["queue"]),
                "--check",
            ]
        )
        with ExitStack() as stack:
            self.enter_typed_canary_prerequisites(stack, fixture)
            coordinator = stack.enter_context(
                patch("fidb_poc.bsim_queue_cli.Coordinator")
            )
            emitted = stack.enter_context(patch("fidb_poc.bsim_queue_cli._print_json"))
            self.assertEqual(0, bsim_queue_cli._typed_canary(arguments))
        coordinator.assert_not_called()
        emitted.assert_called_once()
        document = emitted.call_args.args[0]
        self.assertEqual("ready", document["status"])
        self.assertEqual("absent", document["bootstrap_state"])
        self.assertTrue(document["bootstrap_required_before_execute"])
        self.assertFalse(fixture["typed_root"].exists())
        self.assertFalse(fixture["production_root"].exists())
        self.assertFalse(fixture["production_state"].exists())

    def test_typed_canary_environment_and_cgroup_fail_before_root_creation(
        self,
    ) -> None:
        for boundary in ("environment", "cgroup"):
            with self.subTest(boundary=boundary):
                fixture = self.write_typed_canary_authority()
                arguments = parser().parse_args(
                    [
                        "typed-canary",
                        "--project-root",
                        str(self.root),
                        "--queue",
                        str(fixture["queue"]),
                        "--execute",
                    ]
                )
                with ExitStack() as stack:
                    self.enter_typed_canary_prerequisites(stack, fixture)
                    coordinator = stack.enter_context(
                        patch("fidb_poc.bsim_queue_cli.Coordinator")
                    )
                    if boundary == "environment":
                        stack.enter_context(
                            patch(
                                "fidb_poc.bsim_queue_cli._typed_canary_environment",
                                side_effect=BSimQueueCliError("unsafe environment"),
                            )
                        )
                        cgroup = stack.enter_context(
                            patch("fidb_poc.bsim_queue_cli._worker_cgroup_document")
                        )
                    else:
                        stack.enter_context(
                            patch("fidb_poc.bsim_queue_cli._typed_canary_environment")
                        )
                        cgroup = stack.enter_context(
                            patch(
                                "fidb_poc.bsim_queue_cli._worker_cgroup_document",
                                side_effect=BSimQueueCliError("unsafe cgroup"),
                            )
                        )
                    with self.assertRaisesRegex(BSimQueueCliError, "unsafe"):
                        bsim_queue_cli._typed_canary(arguments)
                coordinator.assert_not_called()
                if boundary == "environment":
                    cgroup.assert_not_called()
                else:
                    cgroup.assert_called_once()
                self.assertFalse(fixture["typed_root"].exists())
                self.assertFalse(fixture["production_root"].exists())
                self.assertFalse(fixture["production_state"].exists())

    def test_typed_canary_execute_requires_precreated_empty_bootstrap_root(
        self,
    ) -> None:
        fixture = self.write_typed_canary_authority()
        arguments = parser().parse_args(
            [
                "typed-canary",
                "--project-root",
                str(self.root),
                "--queue",
                str(fixture["queue"]),
                "--execute",
            ]
        )
        with ExitStack() as stack:
            self.enter_typed_canary_prerequisites(stack, fixture)
            stack.enter_context(
                patch("fidb_poc.bsim_queue_cli._typed_canary_environment")
            )
            stack.enter_context(
                patch(
                    "fidb_poc.bsim_queue_cli._worker_cgroup_document",
                    return_value=self.typed_runtime_document(fixture),
                )
            )
            coordinator = stack.enter_context(
                patch("fidb_poc.bsim_queue_cli.Coordinator")
            )
            with self.assertRaisesRegex(BSimQueueCliError, "precreated empty"):
                bsim_queue_cli._typed_canary(arguments)
        coordinator.assert_not_called()
        self.assertFalse(fixture["typed_root"].exists())

    def test_typed_canary_rejects_mutated_reviewed_queue_fields(self) -> None:
        fixture = self.write_typed_canary_authority()
        config = fixture["config"]
        assert isinstance(config, QueueConfig)
        mutations = {
            "disarmed": replace(config, armed=False),
            "workers": replace(config, max_workers=2),
            "poll": replace(config, poll_seconds=4),
            "lease": replace(config, lease_seconds=7199),
            "attempts": replace(config, max_attempts=2),
            "backoff": replace(config, retry_backoff_seconds=59),
            "batch-order": replace(config, batch_order=("c10-sqlite",)),
            "batch-name": replace(
                config,
                batches=(replace(config.batches[0], name="mutated"),),
            ),
            "matrix": replace(
                config,
                batches=(replace(config.batches[0], matrices=("c10-openssl",)),),
            ),
            "queue-digest": replace(
                config,
                batches=(replace(config.batches[0], queue_digest=None),),
            ),
        }
        for field, changed in mutations.items():
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(BSimQueueCliError, "exact one-cell authority"),
            ):
                bsim_queue_cli._typed_canary_authority(self.root, changed)

    def test_typed_canary_executes_one_real_coordinator_job_in_isolated_root(
        self,
    ) -> None:
        fixture = self.write_typed_canary_authority()
        return_code, emitted = self.run_typed_canary_execution(fixture)
        self.assertEqual(0, return_code)
        emitted.assert_called_once()
        result = emitted.call_args.args[0]
        self.assertEqual("pass", result["status"])
        self.assertEqual(1, result["queue_status"]["counts"]["complete"])
        self.assertFalse(result["execution_block"]["active"])
        typed_root = fixture["typed_root"]
        state = fixture["state"]
        assert isinstance(typed_root, Path)
        assert isinstance(state, Path)
        with Coordinator(
            state,
            self.root,
            initialize_schema=False,
            expected_workload="bsim",
            require_durable_workload_identity=True,
        ) as coordinator:
            status = coordinator.status()
            block = coordinator.execution_block()
        self.assertEqual(1, status["counts"]["complete"])
        self.assertEqual(0, status["counts"]["failed"])
        self.assertFalse(status["paused"])
        self.assertFalse(block["active"])
        for key in (
            "admission",
            "worker_allocation",
            "allocation_generation",
            "worker_runtime_evidence",
            "cell_seal",
        ):
            path = self.root / result[key]["path"]
            self.assertTrue(path.is_file(), key)
            self.assertTrue(path.resolve().is_relative_to(typed_root), key)
        self.assertFalse(fixture["production_root"].exists())
        self.assertFalse(fixture["production_state"].exists())

    def test_typed_terminal_evidence_binds_exact_exit_and_runtime_invocation(
        self,
    ) -> None:
        fixture = self.write_typed_canary_authority()
        typed_root = fixture["typed_root"]
        installed_service = fixture["installed_service"]
        terminal_recorder = fixture["terminal_recorder"]
        assert isinstance(typed_root, Path)
        assert isinstance(installed_service, Path)
        assert isinstance(terminal_recorder, Path)
        typed_root.mkdir(mode=0o700)
        runtime_path = typed_root / "worker-runtime.json"
        runtime = self.typed_runtime_document(fixture)
        runtime_path.write_text(json.dumps(runtime) + "\n", encoding="utf-8")
        result_path = typed_root / "typed-canary-result.json"
        result = {
            "completed_at": "2026-10-16T00:00:00+00:00",
            "worker_runtime_evidence": bsim_queue_cli._relative_identity(
                runtime_path, self.root
            ),
        }
        result_path.write_text(json.dumps(result) + "\n", encoding="utf-8")
        core = {
            "schema_version": bsim_queue_cli.TYPED_CANARY_TERMINAL_SCHEMA,
            "status": "pass",
            "recorded_at": "2026-10-16T00:00:01+00:00",
            "systemd_unit": "fidb-bsim-typed-canary-v46.service",
            "invocation_id": "a" * 32,
            "service_result": "success",
            "exit_code": "exited",
            "exit_status": "0",
            "typed_canary_result": bsim_queue_cli._relative_identity(
                result_path, self.root
            ),
            "recorder": bsim_queue_cli._relative_identity(terminal_recorder, self.root),
            "unit_fragment": {
                "path": str(installed_service),
                "bytes": installed_service.stat().st_size,
                "sha256": sha256_file(installed_service),
            },
            "failures": [],
        }
        terminal = {
            **core,
            "evidence_id": bsim_queue_cli._canonical_sha256(
                {
                    "domain": bsim_queue_cli.TYPED_CANARY_TERMINAL_DOMAIN,
                    "evidence": core,
                }
            ),
        }
        terminal_path = typed_root / "terminal-evidence.json"
        terminal_path.write_text(json.dumps(terminal) + "\n", encoding="utf-8")
        with patch.object(
            bsim_queue_cli, "TYPED_CANARY_UNIT_ROOT", installed_service.parent
        ):
            observed = bsim_queue_cli._validate_typed_terminal_evidence(
                root=self.root,
                typed_root=typed_root,
                result_path=result_path,
                result=result,
                authority=fixture["authority"],
                descriptor=fixture["descriptor"],
            )
        self.assertEqual("0", observed["exit_status"])

        failed_core = {**core, "status": "fail", "failures": ["exit-status"]}
        failed = {
            **failed_core,
            "evidence_id": bsim_queue_cli._canonical_sha256(
                {
                    "domain": bsim_queue_cli.TYPED_CANARY_TERMINAL_DOMAIN,
                    "evidence": failed_core,
                }
            ),
        }
        terminal_path.write_text(json.dumps(failed) + "\n", encoding="utf-8")
        with (
            patch.object(
                bsim_queue_cli, "TYPED_CANARY_UNIT_ROOT", installed_service.parent
            ),
            self.assertRaisesRegex(BSimQueueCliError, "exited/0 pass"),
        ):
            bsim_queue_cli._validate_typed_terminal_evidence(
                root=self.root,
                typed_root=typed_root,
                result_path=result_path,
                result=result,
                authority=fixture["authority"],
                descriptor=fixture["descriptor"],
            )
        self.assertTrue(terminal_path.is_file())

    def test_typed_canary_failure_pauses_and_retains_isolated_evidence(self) -> None:
        fixture = self.write_typed_canary_authority()
        return_code, emitted = self.run_typed_canary_execution(
            fixture,
            capture_error=OSError("synthetic capture failure"),
        )
        self.assertEqual(1, return_code)
        emitted.assert_not_called()
        typed_root = fixture["typed_root"]
        state = fixture["state"]
        assert isinstance(typed_root, Path)
        assert isinstance(state, Path)
        self.assertTrue(typed_root.is_dir())
        self.assertFalse((typed_root / "typed-canary-result.json").exists())
        retained_failures = tuple(
            typed_root.glob("coordinator-evidence/job-*/attempt-*/worker-failure.json")
        )
        retained_staging = tuple(
            typed_root.glob("coordinator-publication-staging/job-*-g1-*")
        )
        self.assertEqual(1, len(retained_failures))
        self.assertEqual(1, len(retained_staging))
        for path in (*retained_failures, *retained_staging):
            self.assertTrue(path.resolve().is_relative_to(typed_root))
        with Coordinator(
            state,
            self.root,
            initialize_schema=False,
            expected_workload="bsim",
            require_durable_workload_identity=True,
        ) as coordinator:
            status = coordinator.status()
            block = coordinator.execution_block()
        self.assertTrue(status["paused"])
        self.assertEqual(1, status["counts"]["failed"])
        self.assertEqual(0, status["counts"]["complete"])
        self.assertTrue(block["active"])
        self.assertFalse(fixture["production_root"].exists())
        self.assertFalse(fixture["production_state"].exists())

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

    def test_arm_and_start_require_exact_generations(self) -> None:
        with self.assertRaisesRegex(BSimQueueCliError, "source generation 1"):
            _arm(argparse.Namespace(expected_sync_generation=2))
        with self.assertRaisesRegex(BSimQueueCliError, "exact generation 2"):
            _start_block(argparse.Namespace(expected_sync_generation=3))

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
        )
        self.assertIn("--h2-round-trip", command)
        self.assertNotIn("--prune-work-after-pass", command)
        self.assertEqual(
            command[:7],
            [
                str(self.root / "python"),
                "-I",
                "-S",
                "-B",
                "-X",
                "pycache_prefix=/proc/fidb-bsim-disabled-pycache",
                str(self.root / "scripts/capture_bsim_objects.py"),
            ],
        )
        self.assertFalse(any(value.startswith("--vm-arg") for value in command))
        project_name = command[command.index("--project-name") + 1]
        self.assertEqual(project_name, "fresh_1111111111111111_g1")
        self.assertNotIn("-", project_name)

    def test_capture_interrupt_terminates_kills_and_reaps_process_group(self) -> None:
        attempt = self.root / "var/attempt"
        attempt.mkdir(parents=True)

        class Process:
            pid = 123

            def __init__(self) -> None:
                self.calls = 0

            def wait(self, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise KeyboardInterrupt
                if self.calls == 2:
                    raise subprocess.TimeoutExpired("capture", timeout)
                return -9

        process = Process()
        with (
            patch("fidb_poc.bsim_queue_cli.subprocess.Popen", return_value=process),
            patch("fidb_poc.bsim_queue_cli.os.killpg") as killpg,
            self.assertRaises(KeyboardInterrupt),
        ):
            _run_capture_process(
                ["capture"],
                attempt_root=attempt,
                environment={"PATH": "/usr/bin"},
                timeout_seconds=60,
                termination_grace_seconds=5,
            )
        self.assertEqual(
            [signal for (_pid, signal), _kwargs in killpg.call_args_list],
            [bsim_queue_cli.signal.SIGTERM, bsim_queue_cli.signal.SIGKILL],
        )
        self.assertEqual(3, process.calls)

    def test_failure_evidence_error_cannot_precede_or_mask_durable_stop(self) -> None:
        order: list[str] = []

        class FakeCoordinator:
            def fail(self, *_args, **_kwargs):
                order.append("durable-stop")

        lease = {
            "job_id": "job-" + "1" * 64,
            "lease_token": "token",
            "lease_generation": 1,
        }

        def evidence(*_args, **_kwargs):
            order.append("file-evidence")
            raise OSError("disk full")

        with (
            patch(
                "fidb_poc.bsim_queue_cli._write_failure_evidence",
                side_effect=evidence,
            ),
            patch("sys.stderr", io.StringIO()),
        ):
            _durably_stop_failed_claim(
                coordinator=FakeCoordinator(),
                lease=lease,
                attempt_root=self.root,
                error=OSError("capture failed"),
                durable_message="OSError: capture failed",
                retryable=True,
                failure_class="bsim:OSError",
                pause_reason="stop",
            )
        self.assertEqual(["durable-stop", "file-evidence"], order)

    def test_worker_requires_exact_systemd_cgroup_limits(self) -> None:
        proc = self.root / "proc-cgroup"
        proc.write_text(
            "0::/user.slice/app.slice/fidb-bsim-worker@3.service\n",
            encoding="ascii",
        )
        cgroup = self.root / "cgroup/user.slice/app.slice/fidb-bsim-worker@3.service"
        cgroup.mkdir(parents=True)
        for name, value in (
            ("cpu.max", "400000 100000\n"),
            ("memory.high", f"{6 * 1024**3}\n"),
            ("memory.max", f"{8 * 1024**3}\n"),
            ("pids.max", "2048\n"),
        ):
            (cgroup / name).write_text(value, encoding="ascii")
        document = _worker_cgroup_document(
            "worker-3",
            3,
            proc_cgroup=proc,
            cgroup_root=self.root / "cgroup",
        )
        self.assertEqual("fidb-bsim-worker@3.service", document["unit"])
        self.assertEqual(4, document["limits"]["cpu_quota_ratio"])

        (cgroup / "memory.max").write_text("max\n", encoding="ascii")
        with self.assertRaisesRegex(BSimQueueCliError, "exact integers"):
            _worker_cgroup_document(
                "worker-3",
                3,
                proc_cgroup=proc,
                cgroup_root=self.root / "cgroup",
            )

    def test_typed_systemd_sandbox_binds_effective_unit_and_rejects_drift(
        self,
    ) -> None:
        fixture = self.write_typed_canary_authority()
        typed_root = fixture["typed_root"]
        assert isinstance(typed_root, Path)
        service = self.root / "operations/fidb-bsim-typed-canary-v46.service"
        service_sha256 = sha256_file(service)
        unit = "fidb-bsim-typed-canary-v46.service"
        cgroup_path = f"/user.slice/app.slice/{unit}"
        expected_command = " ".join(
            isolated_bsim_cli_command(
                self.root,
                "bsim-queue",
                "typed-canary",
                "--project-root",
                self.root,
                "--queue",
                self.root / "bsim/backfill-c10-fresh-v46.typed-canary.queue.toml",
                "--execute",
            )
        )
        pre_commands = [
            f"/usr/bin/install -d -m 0700 {typed_root / name}"
            for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
        ]
        expected_stop = " ".join(
            bsim_queue_cli._typed_terminal_recorder_command(
                root=self.root, typed_root=typed_root, unit=unit
            )
        )
        properties = {
            "FragmentPath": str(service),
            "DropInPaths": "",
            "ExecStartPre": "\nExecStartPre=".join(
                f"{{ path=/usr/bin/install ; argv[]={command} ; "
                "ignore_errors=no ; }}"
                for command in pre_commands
            ),
            "ExecStart": (
                f"{{ path={self.root / '.venv/bin/python'} ; "
                f"argv[]={expected_command} ; ignore_errors=no ; }}"
            ),
            "ExecStopPost": (
                f"{{ path={self.root / '.venv/bin/python'} ; "
                f"argv[]={expected_stop} ; ignore_errors=no ; }}"
            ),
            "Environment": " ".join(
                f"{name}={value}"
                for name, value in {
                    "PATH": "/usr/bin:/bin",
                    "LANG": "C",
                    "LC_ALL": "C",
                    "TZ": "UTC",
                    "TMPDIR": str(typed_root / "tmp"),
                    "TMP": str(typed_root / "tmp"),
                    "TEMP": str(typed_root / "tmp"),
                    "HOME": str(typed_root / "home"),
                    "XDG_CACHE_HOME": str(typed_root / "xdg-cache"),
                    "XDG_CONFIG_HOME": str(typed_root / "xdg-config"),
                    "XDG_DATA_HOME": str(typed_root / "xdg-data"),
                }.items()
            ),
            "UnsetEnvironment": " ".join(OUTER_UNSET_ENVIRONMENT),
            "ControlGroup": cgroup_path,
            "MainPID": str(os.getpid()),
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ReadWritePaths": str(typed_root),
            "ReadOnlyPaths": "/tmp /var/tmp /dev/shm /sys/fs/cgroup",
            "PrivateTmp": "no",
            "PrivateDevices": "yes",
            "PrivateUsers": "yes",
            "ProtectKernelTunables": "yes",
            "NoNewPrivileges": "yes",
            "SystemCallFilter": "~@mount",
            "RestrictNamespaces": "yes",
            "LimitCORE": "0",
        }

        def result(overrides=None, omitted=()):
            observed = {**properties, **(overrides or {})}
            for key in omitted:
                observed.pop(key, None)
            return SimpleNamespace(
                returncode=0,
                stdout="\n".join(f"{key}={value}" for key, value in observed.items())
                + "\n",
            )

        with (
            patch(
                "fidb_poc.bsim_queue_cli.subprocess.run",
                return_value=result(),
            ) as systemctl,
            patch(
                "fidb_poc.bsim_queue_cli._typed_mount_sandbox_document",
                return_value={
                    "schema_version": ("fidb-bsim-typed-canary-mount-sandbox/v1"),
                    "status": "pass",
                    "targets": {},
                    "only_typed_root_writable_below_project": True,
                },
            ),
        ):
            document = bsim_queue_cli._typed_systemd_sandbox_document(
                root=self.root,
                typed_root=typed_root,
                unit=unit,
                cgroup_path=cgroup_path,
                service_source=service,
                service_sha256=service_sha256,
            )
        self.assertEqual("pass", document["status"])
        self.assertEqual(str(os.getpid()), document["properties"]["MainPID"])
        self.assertEqual(cgroup_path, document["properties"]["ControlGroup"])
        self.assertEqual(service_sha256, document["fragment"]["sha256"])
        self.assertEqual(5, document["properties"]["ExecStartPre"].count("argv[]="))
        self.assertEqual("", document["properties"]["ExecStartPost"])
        self.assertEqual(1, document["properties"]["ExecStopPost"].count("argv[]="))
        self.assertIn("--property=DropInPaths", systemctl.call_args.args[0])
        self.assertEqual("/usr/bin/systemctl", systemctl.call_args.args[0][0])

        drifts = (
            ({"DropInPaths": "/tmp/unreviewed.conf"}, service_sha256),
            ({"ProtectSystem": "full"}, service_sha256),
            ({"MainPID": str(os.getpid() + 1)}, service_sha256),
            ({"ControlGroup": "/wrong.slice/unit.service"}, service_sha256),
            ({}, "f" * 64),
        )
        for overrides, digest in drifts:
            with (
                self.subTest(overrides=overrides, digest=digest),
                patch(
                    "fidb_poc.bsim_queue_cli.subprocess.run",
                    return_value=result(overrides),
                ),
                patch("fidb_poc.bsim_queue_cli._typed_mount_sandbox_document"),
                self.assertRaisesRegex(BSimQueueCliError, "differ"),
            ):
                bsim_queue_cli._typed_systemd_sandbox_document(
                    root=self.root,
                    typed_root=typed_root,
                    unit=unit,
                    cgroup_path=cgroup_path,
                    service_source=service,
                    service_sha256=digest,
                )

        parser_rejections = (
            (
                {
                    "ExecStartPost": (
                        "{ path=/usr/bin/false ; argv[]=/usr/bin/false ; "
                        "ignore_errors=no ; }"
                    )
                },
                (),
                "has an ExecStartPost",
            ),
            (
                {
                    "ExecStopPost": (
                        "{ path=/usr/bin/false ; argv[]=/usr/bin/false ; "
                        "ignore_errors=no ; }"
                    )
                },
                (),
                "ExecStopPost differs",
            ),
            ({}, ("ProtectSystem",), "lacks required effective properties"),
            (
                {"ProtectSystem": "strict\nProtectSystem=strict"},
                (),
                "repeats scalar effective properties",
            ),
        )
        for overrides, omitted, error in parser_rejections:
            with (
                self.subTest(overrides=overrides, omitted=omitted),
                patch(
                    "fidb_poc.bsim_queue_cli.subprocess.run",
                    return_value=result(overrides, omitted),
                ),
                patch("fidb_poc.bsim_queue_cli._typed_mount_sandbox_document"),
                self.assertRaisesRegex(BSimQueueCliError, error),
            ):
                bsim_queue_cli._typed_systemd_sandbox_document(
                    root=self.root,
                    typed_root=typed_root,
                    unit=unit,
                    cgroup_path=cgroup_path,
                    service_source=service,
                    service_sha256=service_sha256,
                )

    def test_systemctl_show_parser_accepts_legacy_combined_command_lists(
        self,
    ) -> None:
        combined = (
            "{ argv[]=/usr/bin/first ; ignore_errors=no ; } "
            "{ argv[]=/usr/bin/second ; ignore_errors=no ; }"
        )
        observed = bsim_queue_cli._parse_systemctl_show_properties(
            f"ExecStartPre={combined}\nProtectSystem=strict\nExecStartPost=\n",
            ("ExecStartPre", "ExecStartPost", "ProtectSystem"),
            label="test worker",
        )
        self.assertEqual(combined, observed["ExecStartPre"])
        self.assertEqual("", observed["ExecStartPost"])
        self.assertEqual("strict", observed["ProtectSystem"])

    def test_systemctl_probe_ignores_environment_file_bus_overrides(self) -> None:
        hostile = {
            "XDG_RUNTIME_DIR": "/tmp/spoofed-runtime",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/spoofed-bus",
        }
        with (
            patch.dict(os.environ, hostile, clear=True),
            patch("fidb_poc.bsim_queue_cli.os.getuid", return_value=4242),
        ):
            environment = bsim_queue_cli._systemctl_probe_environment()
        self.assertEqual(environment["XDG_RUNTIME_DIR"], "/run/user/4242")
        self.assertEqual(
            environment["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/4242/bus",
        )

    def test_production_systemd_sandbox_binds_fragment_exec_and_paths(self) -> None:
        allocation = self.allocation()
        runtime = allocation.runtime_root
        immutable = (
            runtime / "materialized-plan.json",
            runtime / "qualification-ledger.sqlite3",
            runtime / "qualifications",
            runtime / "canaries",
            runtime / "receipts",
            runtime / "worker-resolutions",
            runtime / "qualification-worker-runtime",
            runtime / "qualification-terminal-evidence.json",
            runtime / "admissions",
            runtime / "typed-canary",
            runtime / ".c10-supervisor.lock",
        )
        for path in immutable:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix or path.name.startswith("."):
                path.write_text("sealed\n", encoding="utf-8")
            else:
                path.mkdir(exist_ok=True)
        service = self.root / "operations/fidb-bsim-worker@.service"
        service.parent.mkdir()
        service.write_text("sealed service\n", encoding="utf-8")
        service_sha256 = sha256_file(service)
        unit = "fidb-bsim-worker@1.service"
        cgroup_path = f"/user.slice/app.slice/{unit}"
        state = self.root / bsim_queue_cli.DEFAULT_STATE
        worker_id = "fidb-bsim-production-01-openssl-1"
        environment_root = runtime / "worker-runtime/worker-1"
        fixed_environment = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "TMPDIR": str(environment_root / "tmp"),
            "TMP": str(environment_root / "tmp"),
            "TEMP": str(environment_root / "tmp"),
            "HOME": str(environment_root / "home"),
            "XDG_CACHE_HOME": str(environment_root / "xdg-cache"),
            "XDG_CONFIG_HOME": str(environment_root / "xdg-config"),
            "XDG_DATA_HOME": str(environment_root / "xdg-data"),
        }
        dynamic_environment = {
            "FIDB_BSIM_QUEUE": str(allocation.queue_path),
            "FIDB_BSIM_STATE": str(state),
            "FIDB_BSIM_WORKER_ALLOCATION": str(allocation.receipt_path),
            "FIDB_BSIM_CHUNK_ID": str(allocation.chunk["chunk_id"]),
        }
        allocation = replace(
            allocation,
            plan={
                "outputs": {
                    "runtime_root": runtime.relative_to(self.root).as_posix(),
                    "work_ledger": (runtime / "qualification-ledger.sqlite3")
                    .relative_to(self.root)
                    .as_posix(),
                }
            },
        )
        expected_process_command = isolated_bsim_cli_command(
            self.root,
            "bsim-queue",
            "run",
            "--project-root",
            self.root,
            "--queue",
            dynamic_environment["FIDB_BSIM_QUEUE"],
            "--state",
            dynamic_environment["FIDB_BSIM_STATE"],
            "--worker-id",
            worker_id,
            "--worker-ordinal",
            1,
            "--worker-allocation",
            dynamic_environment["FIDB_BSIM_WORKER_ALLOCATION"],
            "--chunk-id",
            dynamic_environment["FIDB_BSIM_CHUNK_ID"],
            "--use-synced-queue",
        )
        expected_template_command = " ".join(
            isolated_bsim_cli_command(
                self.root,
                "bsim-queue",
                "run",
                "--project-root",
                self.root,
                "--queue",
                "${FIDB_BSIM_QUEUE}",
                "--state",
                "${FIDB_BSIM_STATE}",
                "--worker-id",
                "fidb-bsim-${FIDB_BSIM_CHUNK_ID}-1",
                "--worker-ordinal",
                1,
                "--worker-allocation",
                "${FIDB_BSIM_WORKER_ALLOCATION}",
                "--chunk-id",
                "${FIDB_BSIM_CHUNK_ID}",
                "--use-synced-queue",
            )
        )
        pre_commands = [
            f"/usr/bin/install -d -m 0700 {environment_root / name}"
            for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
        ]
        properties = {
            "FragmentPath": str(service),
            "DropInPaths": "",
            "EnvironmentFiles": "/home/grayadmin/.config/fidb-factory/bsim-worker.env (ignore_errors=no)",
            "ExecStartPre": "\nExecStartPre=".join(
                f"{{ path=/usr/bin/install ; argv[]={command} ; "
                "ignore_errors=no ; }}"
                for command in pre_commands
            ),
            "ExecStart": (
                f"{{ path={self.root / '.venv/bin/python'} ; "
                f"argv[]={expected_template_command} ; ignore_errors=no ; }}"
            ),
            "Environment": " ".join(
                f"{name}={value}" for name, value in fixed_environment.items()
            ),
            "UnsetEnvironment": " ".join(OUTER_UNSET_ENVIRONMENT),
            "ControlGroup": cgroup_path,
            "MainPID": str(os.getpid()),
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ReadWritePaths": str(runtime),
            "ReadOnlyPaths": " ".join(
                [
                    *(str(path) for path in immutable),
                    "/tmp",
                    "/var/tmp",
                    "/dev/shm",
                    "/sys/fs/cgroup",
                ]
            ),
            "PrivateTmp": "no",
            "PrivateDevices": "yes",
            "PrivateUsers": "yes",
            "ProtectKernelTunables": "yes",
            "NoNewPrivileges": "yes",
            "SystemCallFilter": "~@mount",
            "RestrictNamespaces": "yes",
            "LimitCORE": "0",
        }

        def result(overrides=None):
            observed = {**properties, **(overrides or {})}
            return SimpleNamespace(
                returncode=0,
                stdout="\n".join(f"{key}={value}" for key, value in observed.items())
                + "\n",
            )

        proc_cmdline = self.root / "proc-cmdline"
        proc_cmdline.write_bytes(
            b"\0".join(value.encode("utf-8") for value in expected_process_command)
            + b"\0"
        )

        with (
            patch("fidb_poc.bsim_queue_cli.subprocess.run", return_value=result()),
            patch.dict(
                os.environ,
                {**fixed_environment, **dynamic_environment},
                clear=False,
            ),
            patch(
                "fidb_poc.bsim_queue_cli._production_mount_sandbox_document",
                return_value={"status": "pass"},
            ),
        ):
            document = bsim_queue_cli._production_systemd_sandbox_document(
                root=self.root,
                runtime_root=runtime,
                state=state,
                allocation=allocation,
                worker_id=worker_id,
                unit=unit,
                cgroup_path=cgroup_path,
                service_source=service,
                service_sha256=service_sha256,
                proc_cmdline=proc_cmdline,
            )
        self.assertEqual("pass", document["status"])
        self.assertEqual([], document["properties"]["DropInPaths"].split())
        self.assertEqual(5, document["properties"]["ExecStartPre"].count("argv[]="))
        self.assertEqual("", document["properties"]["ExecStartPost"])

        with (
            patch(
                "fidb_poc.bsim_queue_cli.subprocess.run",
                return_value=result({"DropInPaths": "/tmp/unreviewed.conf"}),
            ),
            patch.dict(
                os.environ,
                {**fixed_environment, **dynamic_environment},
                clear=False,
            ),
            patch("fidb_poc.bsim_queue_cli._production_mount_sandbox_document"),
            self.assertRaisesRegex(BSimQueueCliError, "differ"),
        ):
            bsim_queue_cli._production_systemd_sandbox_document(
                root=self.root,
                runtime_root=runtime,
                state=state,
                allocation=allocation,
                worker_id=worker_id,
                unit=unit,
                cgroup_path=cgroup_path,
                service_source=service,
                service_sha256=service_sha256,
                proc_cmdline=proc_cmdline,
            )

    def test_typed_mount_sandbox_allows_only_typed_root_writes(self) -> None:
        fixture = self.write_typed_canary_authority()
        typed_root = fixture["typed_root"]
        assert isinstance(typed_root, Path)

        def row(mount_id, mount_point, options):
            return (
                f"{mount_id} 0 0:{mount_id} / {mount_point} {options} "
                f"- tmpfs sandbox-{mount_id} {options}"
            )

        base_rows = [
            row(1, "/", "ro,nosuid"),
            row(2, "/home/grayadmin", "ro,nosuid"),
            row(3, "/tmp", "ro,nosuid"),
            row(4, "/var/tmp", "ro,nosuid"),
            row(5, "/dev/shm", "ro,nosuid"),
            row(6, "/sys/fs/cgroup", "ro,nosuid"),
            row(7, self.root, "ro,nosuid"),
            row(8, typed_root, "rw,nosuid"),
        ]

        def write_mountinfo(name, rows):
            path = self.root / name
            path.write_text("\n".join(rows) + "\n", encoding="utf-8")
            return path

        document = bsim_queue_cli._typed_mount_sandbox_document(
            root=self.root,
            typed_root=typed_root,
            mountinfo=write_mountinfo("mountinfo-pass", base_rows),
        )
        self.assertTrue(document["only_typed_root_writable_below_project"])
        self.assertTrue(document["targets"]["typed_root"]["writable"])
        for name in ("project_root", "home", "tmp", "var_tmp", "dev_shm", "cgroup"):
            self.assertFalse(document["targets"][name]["writable"], name)

        rejected = {
            "typed-root-read-only": [*base_rows[:-1], row(8, typed_root, "ro")],
            "home-writable": [
                base_rows[0],
                row(2, "/home/grayadmin", "rw"),
                *base_rows[2:],
            ],
            "another-project-write": [
                *base_rows,
                row(9, self.root / "unreviewed", "rw"),
            ],
        }
        for name, rows in rejected.items():
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(BSimQueueCliError, "typed-canary"),
            ):
                bsim_queue_cli._typed_mount_sandbox_document(
                    root=self.root,
                    typed_root=typed_root,
                    mountinfo=write_mountinfo(f"mountinfo-{name}", rows),
                )

    def test_production_mount_sandbox_requires_exact_read_only_overlays(self) -> None:
        runtime = self.root / "var/runtime"
        immutable = (runtime / "materialized-plan.json", runtime / "admissions")
        for path in immutable:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix:
                path.write_text("sealed\n", encoding="utf-8")
            else:
                path.mkdir()

        def row(mount_id, mount_point, options):
            return (
                f"{mount_id} 0 0:{mount_id} / {mount_point} {options} "
                f"- tmpfs sandbox-{mount_id} {options}"
            )

        rows = [
            row(1, "/", "ro,nosuid"),
            row(2, "/home/grayadmin", "ro,nosuid"),
            row(3, "/tmp", "ro,nosuid"),
            row(4, "/var/tmp", "ro,nosuid"),
            row(5, "/dev/shm", "ro,nosuid"),
            row(6, "/sys/fs/cgroup", "ro,nosuid"),
            row(7, self.root, "ro,nosuid"),
            row(8, runtime, "rw,nosuid"),
            row(9, immutable[0], "ro,nosuid"),
            row(10, immutable[1], "ro,nosuid"),
        ]
        mountinfo = self.root / "production-mountinfo"
        mountinfo.write_text("\n".join(rows) + "\n", encoding="utf-8")
        document = bsim_queue_cli._production_mount_sandbox_document(
            root=self.root,
            runtime_root=runtime,
            immutable=immutable,
            mountinfo=mountinfo,
        )
        self.assertTrue(document["only_runtime_root_writable_below_project"])
        self.assertTrue(document["targets"]["runtime_root"]["writable"])

        mountinfo.write_text(
            "\n".join([*rows[:-1], row(10, immutable[1], "rw,nosuid")]) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BSimQueueCliError, "not an exact read-only"):
            bsim_queue_cli._production_mount_sandbox_document(
                root=self.root,
                runtime_root=runtime,
                immutable=immutable,
                mountinfo=mountinfo,
            )

    def test_queue_contract_includes_the_resolved_performance_profile(self) -> None:
        config, _state = self.write_closed_config_authority()
        profile = SimpleNamespace(document=lambda: {"id": "sealed-profile"})
        changed = replace(config, performance_profile=profile)
        self.assertIsNone(_queue_contract(config)["performance_profile"])
        self.assertEqual(
            {"id": "sealed-profile"},
            _queue_contract(changed)["performance_profile"],
        )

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
            "bsim_sequencer_module": "src/fidb_poc/bsim_sequencer.py",
            "evidence_module": "src/fidb_poc/bsim_evidence.py",
            "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
            "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
            "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
            "isolated_cli_launcher": "scripts/bsim_isolated_cli.py",
            "worker_service_template": "operations/fidb-bsim-worker@.service",
            "typed_canary_service_template": (
                "operations/fidb-bsim-typed-canary-v46.service"
            ),
            "typed_terminal_recorder": "scripts/record_bsim_typed_terminal_v46.py",
            "capture_support_driver": "scripts/capture_bsim_project.py",
            "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
            "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
            "runtime_module": "src/fidb_poc/bsim_runtime.py",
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
        self.assertIn("scripts/bsim_isolated_cli.py", service)
        self.assertIn(".venv/bin/python -I -S -B", service)
        self.assertIn("-- bsim-queue run", service)
        self.assertIn("Environment=PATH=/usr/bin:/bin", service)
        self.assertIn("UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH", service)
        for argument in (
            "--worker-ordinal %i",
            "--worker-allocation ${FIDB_BSIM_WORKER_ALLOCATION}",
            "--chunk-id ${FIDB_BSIM_CHUNK_ID}",
            "--use-synced-queue",
        ):
            self.assertIn(argument, service)
        self.assertNotIn("fidb-poc queue run", service)
        self.assertNotIn("--prune-work-after-pass", service)
        self.assertNotIn("--java-home", service)
        self.assertNotIn("--java-tool-options", service)
        self.assertIn("backfill-c10-fresh-v46", service)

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
            "admission_id": "a" * 64,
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
                    "config_sha256": sha256_file(config.source_path),
                    "armed": True,
                }

            def execution_block(self):
                return block

            def claim(
                self,
                worker_id,
                *,
                pool,
                workload,
                batch_id,
                expected_admission_id,
            ):
                self.claims += 1
                self.pool = pool
                self.workload = workload
                self.batch_id = batch_id
                self.admission_id = expected_admission_id
                return {"job_id": "job-" + "1" * 64}

            def finish_active_block_if_drained(
                self,
                *,
                actor,
                expected_complete=None,
                expected_terminal=None,
            ):
                self.expected_terminal = expected_terminal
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
            patch(
                "fidb_poc.bsim_queue_cli._execute_claim", return_value=True
            ) as execute,
        ):
            self.assertEqual(_run_worker(arguments), 0)
        self.assertEqual(fake.claims, 1)
        self.assertEqual(fake.pool, "bsim-local")
        self.assertEqual(fake.workload, "bsim")
        self.assertEqual(fake.batch_id, "c10-openssl")
        self.assertEqual(fake.admission_id, "a" * 64)
        self.assertEqual(fake.expected_terminal, 1)
        self.assertTrue(execute.call_args.kwargs["quarantine_local_failures"])

    def test_worker_exits_cleanly_when_peer_closes_drained_admission(self) -> None:
        active = {
            "active": True,
            "batch_id": "c10-openssl",
            "admission_id": "a" * 64,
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
                    "config_sha256": sha256_file(self.config.source_path),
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
            "admission_id": "a" * 64,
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
                    "config_sha256": sha256_file(self.config.source_path),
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
            "admission_id": "a" * 64,
            "claim_batch_ids": ["c10-openssl"],
        }
        changed = {
            "active": True,
            "batch_id": "c10-sqlite",
            "admission_id": "b" * 64,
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
                    "config_sha256": sha256_file(self.config.source_path),
                    "armed": True,
                    "paused": False,
                }

            def execution_block(self):
                return next(self.blocks)

        with self.assertRaisesRegex(BSimQueueCliError, "admission changed"):
            self.run_worker_with_fake(FakeCoordinator())

    def test_worker_rejects_same_batch_with_a_different_admission_id(self) -> None:
        initial = {
            "active": True,
            "batch_id": "c10-openssl",
            "admission_id": "a" * 64,
            "claim_batch_ids": ["c10-openssl"],
        }
        changed = {**initial, "admission_id": "b" * 64}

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
                    "config_sha256": sha256_file(self.config.source_path),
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
            "admission_id": "a" * 64,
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
                    "config_sha256": sha256_file(self.config.source_path),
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
                    "config_sha256": sha256_file(config.source_path),
                    "armed": True,
                }

            def execution_block(self):
                return {
                    "active": True,
                    "batch_id": "c10-openssl",
                    "admission_id": "a" * 64,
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
                self.assertIn(
                    "database recovery mutations are disabled", errors.getvalue()
                )

    def test_v46_pause_is_exposed_but_disarm_requires_recovery_authority(self) -> None:
        with (
            patch("fidb_poc.bsim_queue_cli._require_sealed_entry"),
            patch("fidb_poc.bsim_queue_cli._pause", return_value=17) as pause,
        ):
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
        with (
            patch(
                "fidb_poc.bsim_queue_cli._bsim_disarm_for_recovery", return_value=19
            ) as disarm,
            patch("sys.stderr", io.StringIO()),
        ):
            self.assertEqual(bsim_queue_cli.main(arguments), 1)
        disarm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
