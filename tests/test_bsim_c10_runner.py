from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import os
import signal
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fidb_poc.bsim_c10_resources import HardwareSnapshot, resolve_from_files
from scripts import bsim_c10_work as runner

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


class FakeProcess:
    next_pid = 40000

    def __init__(self, returncode):
        self.returncode = returncode
        self.pid = FakeProcess.next_pid
        FakeProcess.next_pid += 1

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


class BsimC10RunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.now = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
        verifier = patch.object(
            runner,
            "verify_capture_output",
            side_effect=lambda **arguments: {
                "schema_version": "fidb-bsim-independent-capture-verification/v1",
                "status": "pass",
                "semantic_sha256": arguments["capture"]["normalized"][
                    "semantic_sha256"
                ],
            },
        )
        self.capture_verifier = verifier.start()
        self.addCleanup(verifier.stop)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_fresh_canary_command_uses_sealed_objects_without_retained_project(
        self,
    ) -> None:
        seal = self.root / "attempt/artifacts/cell-seal.json"
        seal.parent.mkdir(parents=True, exist_ok=True)
        seal.write_text("{}\n", encoding="utf-8")
        capture_driver = self.root / "scripts/capture_bsim_objects.py"
        capture_driver.parent.mkdir(parents=True, exist_ok=True)
        capture_driver.write_text("# capture\n", encoding="utf-8")
        plan = self.root / "bsim/plan.toml"
        plan.parent.mkdir(parents=True, exist_ok=True)
        plan.write_text("plan\n", encoding="utf-8")
        item = {
            "source_cell_id": "job-" + "a" * 64 + "/attempt-1",
            "capture_input_mode": "fresh-sealed-object-import",
            "cell_seal": seal.relative_to(self.root).as_posix(),
            "sealed_object_inventory": {
                "inventory_sha256": "b" * 64,
                "object_count": 3,
                "object_bytes": 1234,
            },
            "comparison_project": {
                "available": False,
                "role": "comparison-only-out-of-band-qualification",
            },
        }
        context = SimpleNamespace(
            project_root=self.root,
            capture_driver=capture_driver,
            plan_path=plan,
            capture_timeout_seconds=3600,
            chunk={"kind": "canary"},
            prune_work_after_pass=False,
        )

        command = runner.capture_command(context, item, self.root / "output")

        self.assertEqual(str(seal), command[2])
        self.assertIn("--expected-inventory-sha256", command)
        self.assertIn("--expected-object-count", command)
        self.assertIn("--expected-object-bytes", command)
        self.assertIn("--h2-round-trip", command)
        self.assertNotIn("--retained-project-parent", command)

    @staticmethod
    def _write_json(path: Path, value: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    @staticmethod
    def _identity(path: Path) -> dict[str, object]:
        return {
            "path": str(path),
            "bytes": path.stat().st_size,
            "sha256": runner.sha256_file(path),
        }

    def _fixture(
        self,
        *,
        kind: str = "canary",
        cells: int = 1,
        workers: int = 1,
        termination_grace: int = 30,
    ):
        (self.root / "bsim").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        (self.root / "attempt/projects").mkdir(parents=True)
        (self.root / "attempt/inputs").mkdir()
        capture_driver = self.root / "scripts/capture_bsim_project.py"
        capture_driver.write_text("# fixture capture\n", encoding="utf-8")
        shutil.copy2(
            REPOSITORY_ROOT / "scripts/bsim_c10_work.py",
            self.root / "scripts/bsim_c10_work.py",
        )
        qualification_execution_files = {
            "work_module": "src/fidb_poc/bsim_c10_work.py",
            "hardware_worker_resolver": "scripts/resolve_bsim_c10_workers.py",
            "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
            "work_ledger_schema": "bsim/work-ledger-v2.sql",
        }
        evidence_module = self.root / "src/fidb_poc/bsim_evidence.py"
        evidence_module.parent.mkdir(parents=True, exist_ok=True)
        evidence_module.write_text("fixture evidence_module\n", encoding="utf-8")
        for key, relative in qualification_execution_files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture {key}\n", encoding="utf-8")
        authority_files = (
            "bsim/workload-dispatch-c10-v1.toml",
            "bsim/worker-scaling-v1.toml",
            "bsim/worker-scaling-medium-v1.toml",
            "bsim/worker-scaling-large-openssl-v1.toml",
            "bsim/concurrency-canary-openssl-large-2026-10-08.json",
            "var/diagnostics/bsim-capture-concurrency-20261008-v1/benchmark-result.json",
            "var/diagnostics/bsim-capture-concurrency-libssh2-20261008-v1/benchmark-result.json",
        )
        for relative in authority_files:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPOSITORY_ROOT / relative, destination)
        dispatch_path = self.root / "bsim/workload-dispatch-c10-v1.toml"
        ledger = self.root / "var/campaign/work-ledger.sqlite3"
        ledger.parent.mkdir(parents=True)
        ledger.touch()
        plan_path = self.root / "bsim/plan.toml"
        plan_path.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-bsim-backfill-plan/v2"',
                    'id = "runner-test"',
                    'state = "approved-disarmed"',
                    "portable_signatures_only = true",
                    "postgresql_materialization = false",
                    "",
                    "[dispatch]",
                    'path = "bsim/workload-dispatch-c10-v1.toml"',
                    f'sha256 = "{runner.sha256_file(dispatch_path)}"',
                    "",
                    "[execution]",
                    "hard_max_workers = 10",
                    "capture_stage_timeout_seconds = 5",
                    "outer_cell_timeout_seconds = 10",
                    f"termination_grace_seconds = {termination_grace}",
                    'capture_driver = "scripts/capture_bsim_project.py"',
                    f'capture_driver_sha256 = "{runner.sha256_file(capture_driver)}"',
                    'evidence_module = "src/fidb_poc/bsim_evidence.py"',
                    f'evidence_module_sha256 = "{runner.sha256_file(evidence_module)}"',
                    "",
                    "[qualification_execution]",
                    'work_runner = "scripts/bsim_c10_work.py"',
                    f'work_runner_sha256 = "{runner.sha256_file(REPOSITORY_ROOT / "scripts/bsim_c10_work.py")}"',
                    *(
                        value
                        for key, relative in qualification_execution_files.items()
                        for value in (
                            f'{key} = "{relative}"',
                            f'{key}_sha256 = "{runner.sha256_file(self.root / relative)}"',
                        )
                    ),
                    "",
                    "[outputs]",
                    'runtime_root = "var/campaign"',
                    'work_ledger = "var/campaign/work-ledger.sqlite3"',
                    'canary_root = "var/campaign/canaries"',
                    'production_root = "var/campaign/production"',
                    'qualification_root = "var/campaign/qualifications"',
                    'receipt_root = "var/campaign/receipts"',
                    'report_root = "var/fidb-bsim/scheduled-c10-test"',
                    "",
                    "[retention]",
                    "prune_disposable_copied_work_after_durable_pass_receipt = true",
                    "",
                )
            ),
            encoding="utf-8",
        )
        seal = self.root / "attempt/cell-seal.json"
        seal.write_text("{}\n", encoding="utf-8")
        source_ids = [f"cell-{ordinal}" for ordinal in range(1, cells + 1)]
        items = []
        snapshot = {
            "schema_version": "fidb-bsim-project-tree-sha256/v1",
            "sha256": "a" * 64,
            "files": 2,
            "directories": 1,
            "bytes": 10,
        }
        for source_id in source_ids:
            items.append(
                {
                    "source_cell_id": source_id,
                    "exact_identity": f"sqlite@3.53.4:route:{source_id}",
                    "library_id": "sqlite",
                    "library_version": "3.53.4",
                    "workload_stratum_id": "c10-sqlite",
                    "program_count": 1,
                    "source_project_parent": "attempt/projects",
                    "project_name": "fixture",
                    "project_tree_snapshot": snapshot,
                    "input_root": "attempt/inputs",
                    "cell_seal": "attempt/cell-seal.json",
                    "cell_seal_sha256": runner.sha256_file(seal),
                    "resolved_cell_sha256": "b" * 64,
                    "pipeline_manifest": {"path": "unused", "sha256": "c" * 64},
                }
            )
        chunk_id = f"{kind}-02-sqlite-0001"
        chunk = {
            "chunk_id": chunk_id,
            "kind": kind,
            "ordinal": 1,
            "library_rank": 2,
            "library_id": "sqlite",
            "library_version": "3.53.4",
            "workload_stratum_id": "c10-sqlite",
            "cell_count": cells,
            "program_count_min": 1,
            "program_count_max": 1,
            "requires_h2_round_trip": kind == "canary",
            "source_cell_ids": source_ids,
            "exact_identities": [item["exact_identity"] for item in items],
        }
        manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "campaign_id": "runner-test",
            "plan": {
                "path": "bsim/plan.toml",
                "sha256": runner.sha256_file(plan_path),
            },
            "work_items": items,
            "chunks": {
                "canary_chunks": [chunk] if kind == "canary" else [],
                "production_chunks": [chunk] if kind == "production" else [],
            },
        }
        manifest_path = self.root / "var/campaign/materialized-plan.json"
        self._write_json(manifest_path, manifest)
        qualification_path = self.root / "var/campaign/qualifications/c10-sqlite.json"
        if kind == "production":
            h2_path = (
                self.root
                / "var/campaign/qualifications/c10-sqlite-h2-canary-result.json"
            )
            self._write_json(
                h2_path,
                {
                    "schema_version": "fidb-bsim-c10-h2-canary-result/v1",
                    "status": "pass",
                    "completed": True,
                    "h2_round_trip": True,
                    "library_id": "sqlite",
                    "library_version": "3.53.4",
                    "workload_stratum_id": "c10-sqlite",
                },
            )
            self._write_json(
                qualification_path,
                {
                    "schema_version": "fidb-bsim-c10-stratum-qualification/v1",
                    "status": "pass",
                    "plan": {
                        "path": "bsim/plan.toml",
                        "sha256": runner.sha256_file(plan_path),
                    },
                    "manifest": {
                        "path": "var/campaign/materialized-plan.json",
                        "sha256": runner.sha256_file(manifest_path),
                    },
                    "dispatch": {
                        "path": "bsim/workload-dispatch-c10-v1.toml",
                        "sha256": runner.sha256_file(dispatch_path),
                    },
                    "library_id": "sqlite",
                    "library_version": "3.53.4",
                    "workload_stratum_id": "c10-sqlite",
                    "canary_result": {
                        "path": "var/campaign/qualifications/c10-sqlite-h2-canary-result.json",
                        "sha256": runner.sha256_file(h2_path),
                        "status": "pass",
                        "completed": True,
                        "h2_round_trip": True,
                    },
                },
            )
        hardware = HardwareSnapshot(
            logical_cpus=workers + 4,
            physical_cores=max(1, (workers + 4) // 2),
            memory_available_bytes=256 * 1024**3,
            disk_free_bytes=1024 * 1024**3,
            load1=0.5,
            cpu_temperature_c=45.0,
        )
        resolution = resolve_from_files(
            project_root=self.root,
            plan_path=plan_path,
            manifest_path=manifest_path,
            chunk_id=chunk_id,
            qualification_path=(qualification_path if kind == "production" else None),
            hardware=hardware,
            now=self.now - timedelta(seconds=10),
        )
        resolution_path = self.root / "var/campaign/resolution.json"
        self._write_json(resolution_path, resolution)
        status = {
            "schema_version": "fidb-bsim-c10-work-ledger-status/v2",
            "campaign": {
                "campaign_id": "runner-test",
                "plan_sha256": runner.sha256_file(plan_path),
                "manifest_sha256": runner.sha256_file(manifest_path),
                "dispatch_sha256": runner.sha256_file(dispatch_path),
                "work_ledger_path": str(ledger),
                "state": "disarmed" if kind == "canary" else "armed",
            },
            "running_chunks": [],
            "next_chunk": {"chunk_id": chunk_id, "kind": kind, "state": "planned"},
            "qualifications": (
                [
                    {
                        "library_id": "sqlite",
                        "workload_stratum_id": "c10-sqlite",
                        "state": "qualified",
                        "receipt_sha256": runner.sha256_file(qualification_path),
                    }
                ]
                if kind == "production"
                else []
            ),
        }
        return {
            "plan": plan_path,
            "manifest": manifest_path,
            "ledger": ledger,
            "resolution": resolution_path,
            "resolution_document": resolution,
            "status": status,
            "chunk": chunk,
            "items": items,
        }

    def _context(self, fixture):
        return runner.load_context(
            project_root=self.root,
            plan_path=fixture["plan"],
            manifest_path=fixture["manifest"],
            ledger=fixture["ledger"],
            chunk_id=fixture["chunk"]["chunk_id"],
            worker_resolution_path=fixture["resolution"],
            now=self.now,
            ledger_status=lambda _: fixture["status"],
        )

    def _write_passing_capture(self, context, item, output, log_stream) -> None:
        output.mkdir(parents=True)
        vector = output / "evidence/vector-index.bin"
        bundle = output / "objects/bsim-signatures.tar.zst"
        pass_receipt = output / "evidence/capture-pass-before-cleanup.json"
        vector.parent.mkdir(parents=True)
        bundle.parent.mkdir(parents=True)
        vector.write_bytes(b"vector")
        bundle.write_bytes(b"bundle")
        pass_receipt.write_text("{}\n", encoding="utf-8")
        semantic = "d" * 64
        result = {
            "schema_version": "fidb-bsim-project-capture-result/v1",
            "status": "pass",
            "plan": self._identity(context.plan_path),
            "source_cell": {
                "source_cell_id": item["source_cell_id"],
                "exact_identity": item["exact_identity"],
                "library_id": item["library_id"],
                "library_version": item["library_version"],
                "resolved_cell_sha256": item["resolved_cell_sha256"],
                "pipeline_manifest_sha256": item["pipeline_manifest"]["sha256"],
                "cell_seal": self._identity(self.root / item["cell_seal"]),
            },
            "source": {
                "project_tree": item["project_tree_snapshot"],
                "project_tree_final": item["project_tree_snapshot"],
            },
            "normalized": {
                "semantic_sha256": semantic,
                "program_count": 1,
                "signature_count": 2,
                "omitted_function_count": 0,
                "unique_vector_count": 1,
                "vector_hash_collision_count": 0,
            },
            "reconciliation": {
                "status": "pass",
                "admission": {
                    "status": "admitted-complete",
                    "function_errors": 0,
                    "explicit_function_omissions": 0,
                    "omission_rate_ppm": 0,
                },
                "totals": {
                    "programs_expected": item["program_count"],
                    "programs_vectorized": 1,
                    "programs_zero_signature": item["program_count"] - 1,
                },
            },
            "vector_index": {**self._identity(vector), "record_count": 1},
            "bundle": {"bundle": self._identity(bundle)},
            "pre_cleanup_pass_receipt": self._identity(pass_receipt),
        }
        if context.chunk["kind"] == "canary":
            result["h2_round_trip"] = {
                "status": "pass",
                "semantic_sha256": semantic,
                "program_count": 1,
                "signature_count": 2,
                "omitted_function_count": 0,
            }
        self._write_json(output / "capture-result.json", result)
        log_stream.write(b"capture log\n")
        log_stream.flush()

    def test_zero_signature_programs_reconcile_without_becoming_vectorized(
        self,
    ) -> None:
        fixture = self._fixture()
        context = self._context(fixture)
        item = fixture["items"][0]
        item["program_count"] = 2
        output = context.chunk_output / "zero-signature-fixture"
        log = context.chunk_output / "zero-signature-fixture.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("wb") as stream:
            self._write_passing_capture(context, item, output, stream)

        result = runner.validate_capture_result(context, item, output, log)

        self.assertEqual(result["status"], "pass")

    def test_fresh_program_aliases_count_one_canonical_executable(self) -> None:
        document = {
            "schema_version": "fidb-bsim-fresh-program-mapping/v1",
            "program_count": 3,
            "programs": [
                {"executable_md5": "a" * 32},
                {"executable_md5": "a" * 32},
                {"executable_md5": "b" * 32},
            ],
        }

        self.assertEqual(runner._canonical_program_count(document), 2)

        document["program_count"] = 2
        with self.assertRaisesRegex(ValueError, "row count is inconsistent"):
            runner._canonical_program_count(document)

    def test_canary_command_binds_plan_tree_and_writes_qualification(self) -> None:
        fixture = self._fixture()
        context = self._context(fixture)
        commands = []

        def process_factory(command, **kwargs):
            commands.append((command, kwargs))
            self._write_passing_capture(
                context, fixture["items"][0], Path(command[5]), kwargs["stdout"]
            )
            return FakeProcess(0)

        claims = Mock(
            side_effect=[
                {"source_cell_id": fixture["items"][0]["source_cell_id"]},
                None,
            ]
        )

        def atomic_finish(*_arguments):
            self.assertTrue(context.receipt_path.is_file())
            self.assertTrue(
                (
                    self.root
                    / "var/campaign/qualifications/c10-sqlite-h2-canary-result.json"
                ).is_file()
            )
            self.assertTrue(
                (self.root / "var/campaign/qualifications/c10-sqlite.json").is_file()
            )
            return "complete"

        with (
            patch.object(runner.work, "begin_canary_chunk") as begin,
            patch.object(runner.work, "claim_next_job", claims),
            patch.object(runner.work, "admit_vector_index") as admit,
            patch.object(runner.work, "finish_job") as finish_job,
            patch.object(
                runner.work,
                "finish_canary_and_record_qualification",
                side_effect=atomic_finish,
            ) as atomic,
        ):
            receipt = runner.execute_chunk(context, process_factory=process_factory)

        self.assertEqual(receipt["status"], "pass")
        self.capture_verifier.assert_called_once()
        begin.assert_called_once()
        admit.assert_called_once()
        finish_job.assert_called_once()
        atomic.assert_called_once()
        command, arguments = commands[0]
        self.assertTrue(arguments["start_new_session"])
        self.assertEqual(command[command.index("--plan") + 1], str(context.plan_path))
        self.assertEqual(
            command[command.index("--expected-project-tree-sha256") + 1], "a" * 64
        )
        self.assertIn("--h2-round-trip", command)
        qualification = self.root / "var/campaign/qualifications/c10-sqlite.json"
        h2_result = (
            self.root / "var/campaign/qualifications/c10-sqlite-h2-canary-result.json"
        )
        self.assertTrue(qualification.is_file())
        self.assertTrue(h2_result.is_file())
        document = json.loads(qualification.read_text(encoding="utf-8"))
        self.assertEqual(document["status"], "pass")
        self.assertEqual(
            document["canary_result"]["sha256"], runner.sha256_file(h2_result)
        )

    def test_independent_capture_verification_failure_rejects_result(self) -> None:
        fixture = self._fixture()
        context = self._context(fixture)
        item = fixture["items"][0]
        output = context.chunk_output / "direct-verification-fixture"
        log = context.chunk_output / "direct-verification-fixture.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("wb") as stream:
            self._write_passing_capture(context, item, output, stream)
        self.capture_verifier.side_effect = ValueError(
            "bundle verifier rejected tamper"
        )

        with self.assertRaisesRegex(ValueError, "verifier rejected tamper"):
            runner.validate_capture_result(context, item, output, log)

    def test_first_failure_stops_claims_and_cancels_active_processes(self) -> None:
        fixture = self._fixture(kind="production", cells=3, workers=2)
        context = self._context(fixture)
        processes = []

        def process_factory(command, **kwargs):
            kwargs["stdout"].write(b"failure evidence\n")
            kwargs["stdout"].flush()
            process = FakeProcess(1 if not processes else None)
            processes.append(process)
            return process

        claims = Mock(
            side_effect=[
                {"source_cell_id": fixture["items"][0]["source_cell_id"]},
                {"source_cell_id": fixture["items"][1]["source_cell_id"]},
                {"source_cell_id": fixture["items"][2]["source_cell_id"]},
                None,
            ]
        )
        terminated = []

        def terminate(process):
            terminated.append(process.pid)
            process.returncode = -15

        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(runner.work, "claim_next_job", claims),
            patch.object(runner.work, "finish_job") as finish_job,
            patch.object(runner.work, "finish_chunk", return_value="failed"),
        ):
            receipt = runner.execute_chunk(
                context,
                process_factory=process_factory,
                terminate_process=terminate,
            )
        self.assertEqual(receipt["status"], "failed")
        self.assertEqual(claims.call_count, 2)
        self.assertEqual(len(terminated), 1)
        self.assertEqual(finish_job.call_count, 2)
        self.assertEqual(receipt["unclaimed_source_cell_ids"], ["cell-3"])

    def test_outer_timeout_terminates_process_and_fails_chunk(self) -> None:
        fixture = self._fixture()
        context = self._context(fixture)
        process = FakeProcess(None)

        def factory(command, **kwargs):
            kwargs["stdout"].write(b"timeout evidence\n")
            kwargs["stdout"].flush()
            return process

        clock = Mock(side_effect=[0.0, 11.0])

        def terminate(candidate):
            candidate.returncode = -9

        with (
            patch.object(runner.work, "begin_canary_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}, None],
            ),
            patch.object(runner.work, "finish_job") as finish_job,
            patch.object(runner.work, "finish_chunk", return_value="failed"),
        ):
            receipt = runner.execute_chunk(
                context,
                process_factory=factory,
                monotonic=clock,
                terminate_process=terminate,
            )
        self.assertEqual(receipt["status"], "failed")
        self.assertIn("outer-cell timeout", receipt["results"][0]["error"])
        finish_job.assert_called_once()

    def test_exception_after_begin_kills_all_children_closes_logs_and_aborts(
        self,
    ) -> None:
        fixture = self._fixture(kind="production", cells=2, workers=2)
        context = self._context(fixture)
        processes: list[FakeProcess] = []
        log_streams = []

        def factory(_command, **kwargs):
            log_streams.append(kwargs["stdout"])
            kwargs["stdout"].write(b"preserved partial evidence\n")
            kwargs["stdout"].flush()
            process = FakeProcess(None)
            processes.append(process)
            return process

        terminated: list[int] = []

        def terminate(process):
            terminated.append(process.pid)
            process.returncode = -15

        def observed(state):
            return {
                "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
                "chunk": {"chunk_id": context.chunk["chunk_id"], "state": state},
                "jobs": {},
                "qualification": {},
            }

        abort = Mock(return_value={"state": "failed"})
        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[
                    {"source_cell_id": "cell-1"},
                    {"source_cell_id": "cell-2"},
                ],
            ),
            patch.object(
                runner.work,
                "chunk_status",
                side_effect=[observed("running"), observed("failed")],
            ),
            patch.object(runner.work, "abort_chunk", abort),
        ):
            with self.assertRaisesRegex(RuntimeError, "poll-loop failure"):
                runner.execute_chunk(
                    context,
                    process_factory=factory,
                    sleeper=Mock(side_effect=RuntimeError("poll-loop failure")),
                    terminate_process=terminate,
                )

        self.assertCountEqual(terminated, [process.pid for process in processes])
        self.assertTrue(all(stream.closed for stream in log_streams))
        abort.assert_called_once()
        abort_sha = abort.call_args.kwargs["receipt_sha256"]
        self.assertEqual(abort_sha, runner.sha256_file(context.receipt_path))
        document = json.loads(context.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual("failed", document["status"])
        self.assertEqual(2, len(document["results"]))

    def test_sigterm_enters_the_same_supported_cleanup_boundary(self) -> None:
        fixture = self._fixture(kind="production", cells=1, workers=1)
        context = self._context(fixture)
        process = FakeProcess(None)

        def factory(_command, **kwargs):
            kwargs["stdout"].write(b"signal evidence\n")
            kwargs["stdout"].flush()
            return process

        def interrupt(_seconds):
            handler = signal.getsignal(signal.SIGTERM)
            self.assertTrue(callable(handler))
            handler(signal.SIGTERM, None)

        def observed(state):
            return {
                "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
                "chunk": {"chunk_id": context.chunk["chunk_id"], "state": state},
                "jobs": {},
                "qualification": {},
            }

        abort = Mock(return_value={"state": "failed"})
        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}],
            ),
            patch.object(
                runner.work,
                "chunk_status",
                side_effect=[observed("running"), observed("failed")],
            ),
            patch.object(runner.work, "abort_chunk", abort),
            self.assertRaises(runner.RunnerInterrupted),
        ):
            runner.execute_chunk(
                context,
                process_factory=factory,
                sleeper=interrupt,
                terminate_process=lambda candidate: setattr(
                    candidate, "returncode", -15
                ),
            )
        self.assertEqual(-15, process.returncode)
        abort.assert_called_once()

    def test_canary_post_commit_exception_is_recoverable_without_abort(self) -> None:
        fixture = self._fixture()
        context = self._context(fixture)

        def factory(command, **kwargs):
            self._write_passing_capture(
                context, fixture["items"][0], Path(command[5]), kwargs["stdout"]
            )
            return FakeProcess(0)

        committed = {
            "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
            "chunk": {
                "chunk_id": context.chunk["chunk_id"],
                "state": "complete",
            },
            "jobs": {"complete": 1},
            "qualification": {"state": "qualified"},
        }
        abort = Mock()
        with (
            patch.object(runner.work, "begin_canary_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}, None],
            ),
            patch.object(runner.work, "admit_vector_index"),
            patch.object(runner.work, "finish_job"),
            patch.object(
                runner.work,
                "finish_canary_and_record_qualification",
                side_effect=RuntimeError("connection lost after commit"),
            ),
            patch.object(runner.work, "chunk_status", return_value=committed),
            patch.object(runner.work, "abort_chunk", abort),
        ):
            with self.assertRaisesRegex(RuntimeError, "connection lost after commit"):
                runner.execute_chunk(context, process_factory=factory)
        self.assertTrue(context.receipt_path.is_file())
        self.assertTrue(
            (self.root / "var/campaign/qualifications/c10-sqlite.json").is_file()
        )
        abort.assert_not_called()

    def test_cleanup_failure_never_aborts_a_running_chunk(self) -> None:
        fixture = self._fixture(kind="production", cells=1, workers=1)
        context = self._context(fixture)
        process = FakeProcess(None)

        def factory(_command, **kwargs):
            kwargs["stdout"].write(b"partial evidence\n")
            kwargs["stdout"].flush()
            return process

        running = {
            "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
            "chunk": {"chunk_id": context.chunk["chunk_id"], "state": "running"},
            "jobs": {},
            "qualification": {},
        }
        abort = Mock()
        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}],
            ),
            patch.object(runner.work, "chunk_status", return_value=running),
            patch.object(runner.work, "abort_chunk", abort),
            self.assertRaisesRegex(RuntimeError, "could not prove every child stopped"),
        ):
            runner.execute_chunk(
                context,
                process_factory=factory,
                sleeper=Mock(side_effect=RuntimeError("poll-loop failure")),
                terminate_process=Mock(
                    side_effect=RuntimeError("termination proof unavailable")
                ),
            )

        abort.assert_not_called()
        self.assertIsNone(process.returncode)
        receipt = json.loads(context.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual("failed", receipt["status"])
        self.assertTrue(
            any(
                value.startswith("capture termination failed")
                for value in receipt["cleanup_errors"]
            )
        )

    def test_abort_receipt_publication_failure_leaves_running_chunk(self) -> None:
        fixture = self._fixture(kind="production", cells=1, workers=1)
        context = self._context(fixture)
        process = FakeProcess(None)

        def factory(_command, **kwargs):
            kwargs["stdout"].write(b"partial evidence\n")
            kwargs["stdout"].flush()
            return process

        running = {
            "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
            "chunk": {"chunk_id": context.chunk["chunk_id"], "state": "running"},
            "jobs": {},
            "qualification": {},
        }
        abort = Mock()
        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}],
            ),
            patch.object(runner.work, "chunk_status", return_value=running),
            patch.object(runner.work, "abort_chunk", abort),
            patch.object(
                runner,
                "write_json_exclusive_durable",
                side_effect=OSError("evidence filesystem unavailable"),
            ),
            self.assertRaisesRegex(RuntimeError, "could not prove every child stopped"),
        ):
            runner.execute_chunk(
                context,
                process_factory=factory,
                sleeper=Mock(side_effect=RuntimeError("poll-loop failure")),
                terminate_process=lambda candidate: setattr(
                    candidate, "returncode", -signal.SIGTERM
                ),
            )

        abort.assert_not_called()
        self.assertEqual(-signal.SIGTERM, process.returncode)
        self.assertFalse(context.receipt_path.exists())

    def test_archived_resolution_is_revalidated_at_issue_time(self) -> None:
        fixture = self._fixture(kind="production", cells=1, workers=1)
        context = self._context(fixture)

        def factory(command, **kwargs):
            self._write_passing_capture(
                context, fixture["items"][0], Path(command[5]), kwargs["stdout"]
            )
            return FakeProcess(0)

        with (
            patch.object(runner.work, "begin_production_chunk"),
            patch.object(
                runner.work,
                "claim_next_job",
                side_effect=[{"source_cell_id": "cell-1"}, None],
            ),
            patch.object(runner.work, "admit_vector_index"),
            patch.object(runner.work, "finish_job"),
            patch.object(runner.work, "finish_chunk", return_value="complete"),
        ):
            runner.execute_chunk(context, process_factory=factory)

        validate_resolution = Mock(return_value={"receipt": {}})
        archived = runner.validate_archived_chunk_receipt(
            project_root=self.root,
            plan_path=fixture["plan"],
            manifest_path=fixture["manifest"],
            chunk_id=fixture["chunk"]["chunk_id"],
            receipt_path=context.receipt_path,
            resolution_validator=validate_resolution,
        )

        self.assertEqual("pass", archived["status"])
        validate_resolution.assert_called_once()
        arguments = validate_resolution.call_args.kwargs
        self.assertEqual(
            datetime.fromisoformat(fixture["resolution_document"]["created_at"]),
            arguments["now"],
        )
        self.assertEqual(
            (self.root / "var/campaign/qualifications/c10-sqlite.json").resolve(),
            arguments["qualification_path"].resolve(),
        )
        self.assertEqual(fixture["resolution_document"], arguments["receipt"])

    def test_resolution_rejects_stale_or_more_than_ten_workers(self) -> None:
        fixture = self._fixture(kind="production", cells=3, workers=2)
        fixture["resolution_document"]["resolved_workers"] = 11
        self._write_json(fixture["resolution"], fixture["resolution_document"])
        with self.assertRaisesRegex(ValueError, "worker count differs"):
            self._context(fixture)

        fixture["resolution_document"]["resolved_workers"] = 2
        fixture["resolution_document"]["created_at"] = (
            self.now - timedelta(minutes=10)
        ).isoformat()
        fixture["resolution_document"]["valid_until"] = (
            self.now - timedelta(minutes=5)
        ).isoformat()
        self._write_json(fixture["resolution"], fixture["resolution_document"])
        with self.assertRaisesRegex(ValueError, "stale"):
            self._context(fixture)

    def test_termination_grace_must_remain_pinned(self) -> None:
        fixture = self._fixture(termination_grace=29)
        with self.assertRaisesRegex(ValueError, "pinned to 30"):
            self._context(fixture)

    def test_capture_launcher_eof_never_executes_the_capture(self) -> None:
        sentinel = self.root / "capture-executed"
        read_fd, write_fd = os.pipe()
        process = subprocess.Popen(
            [
                sys.executable,
                str(REPOSITORY_ROOT / "scripts/bsim_c10_work.py"),
                "--capture-launcher-fd",
                str(read_fd),
                "--",
                sys.executable,
                "-c",
                f"from pathlib import Path; Path({str(sentinel)!r}).write_text('bad')",
            ],
            pass_fds=(read_fd,),
            start_new_session=True,
        )
        os.close(read_fd)
        os.close(write_fd)
        self.assertEqual(125, process.wait(timeout=3))
        self.assertFalse(sentinel.exists())

    def test_capture_launcher_unblocks_stop_signals_before_exec(self) -> None:
        ready = self.root / "capture-ready"
        read_fd, write_fd = os.pipe()
        previous = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(REPOSITORY_ROOT / "scripts/bsim_c10_work.py"),
                    "--capture-launcher-fd",
                    str(read_fd),
                    "--",
                    sys.executable,
                    "-c",
                    (
                        "from pathlib import Path; import time; "
                        f"Path({str(ready)!r}).write_text('ready'); time.sleep(30)"
                    ),
                ],
                pass_fds=(read_fd,),
                start_new_session=True,
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            os.close(read_fd)
        try:
            self.assertEqual(1, os.write(write_fd, b"G"))
            os.close(write_fd)
            write_fd = -1
            deadline = time.monotonic() + 3
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.is_file())
            os.killpg(process.pid, signal.SIGTERM)
            self.assertEqual(-signal.SIGTERM, process.wait(timeout=3))
        finally:
            if write_fd >= 0:
                os.close(write_fd)
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)

    def test_registry_tracks_descendant_process_groups_in_the_same_session(
        self,
    ) -> None:
        identity_file = self.root / "session-members.json"
        program = (
            "import json, os, signal, subprocess, sys, time; "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],"
            "preexec_fn=lambda: os.setpgid(0,0)); "
            f"open({str(identity_file)!r},'w').write(json.dumps({{'child':child.pid}})); "
            "signal.signal(signal.SIGTERM, lambda *_: "
            "(child.terminate(), child.wait(), sys.exit(0))); time.sleep(30)"
        )
        leader = subprocess.Popen(
            [sys.executable, "-c", program], start_new_session=True
        )
        try:
            deadline = time.monotonic() + 3
            while not identity_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            child_pid = json.loads(identity_file.read_text(encoding="utf-8"))["child"]
            leader_identity = runner.process_identity(leader.pid)
            self.assertIsNotNone(leader_identity)
            entry = {
                "source_cell_id": "fixture-cell",
                "pid": leader.pid,
                "process_group_id": leader.pid,
                "session_id": leader.pid,
                "start_ticks": leader_identity["start_ticks"],
                "boot_id": leader_identity["boot_id"],
                "state": "active",
            }
            members = runner._capture_group_members(entry)
            groups = {row["process_group_id"] for row in members}
            self.assertIn(leader.pid, groups)
            self.assertIn(child_pid, groups)
            runner._signal_capture_session(entry, signal.SIGTERM)
            self.assertEqual(0, leader.wait(timeout=3))
        finally:
            if leader.poll() is None:
                os.killpg(leader.pid, signal.SIGKILL)
                leader.wait(timeout=3)

    def test_registry_refuses_a_reused_capture_pid_before_signal(self) -> None:
        capture = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        try:
            identity = runner.process_identity(capture.pid)
            entry = {
                "source_cell_id": "fixture-cell",
                "pid": capture.pid,
                "process_group_id": capture.pid,
                "session_id": capture.pid,
                "start_ticks": identity["start_ticks"] + 1,
                "boot_id": identity["boot_id"],
                "state": "active",
            }
            with self.assertRaisesRegex(ValueError, "reused|identity"):
                runner._signal_capture_session(entry, signal.SIGKILL)
            self.assertIsNone(capture.poll())
        finally:
            if capture.poll() is None:
                os.killpg(capture.pid, signal.SIGKILL)
                capture.wait(timeout=3)

    def test_registry_fails_closed_when_leader_is_gone_but_members_remain(
        self,
    ) -> None:
        entry = {
            "source_cell_id": "fixture-cell",
            "pid": 42000,
            "process_group_id": 42000,
            "session_id": 42000,
            "start_ticks": 100,
            "boot_id": "fixture-boot",
            "state": "active",
        }
        member = {
            "pid": 42001,
            "parent_pid": 1,
            "process_group_id": 42001,
            "session_id": 42000,
            "start_ticks": 101,
            "state": "S",
            "boot_id": "fixture-boot",
        }

        def identity(pid):
            return None if pid == 42000 else member

        with (
            patch.object(runner, "_boot_id", return_value="fixture-boot"),
            patch.object(runner, "process_identity", side_effect=identity),
            patch.object(runner.Path, "iterdir", return_value=[Path("/proc/42001")]),
            self.assertRaisesRegex(ValueError, "leader vanished"),
        ):
            runner._capture_group_members(entry)

    def test_registry_rejects_content_drift_across_complete_reads(self) -> None:
        registry = self.root / "active-capture-registry.json"
        identity = {
            "pid": 43000,
            "process_group_id": 43000,
            "session_id": 43000,
            "start_ticks": 100,
            "boot_id": runner._boot_id(),
        }
        document = {
            "schema_version": runner.CAPTURE_REGISTRY_SCHEMA,
            "status": "active",
            "revision": 0,
            "plan_sha256": "a" * 64,
            "manifest_sha256": "b" * 64,
            "chunk_id": "fixture-chunk",
            "runner": identity,
            "captures": [],
            "closed_by": None,
            "closure_reason": None,
        }
        first = (json.dumps(document, sort_keys=True) + "\n").encode("utf-8")
        document["revision"] = 1
        second = (json.dumps(document, sort_keys=True) + "\n").encode("utf-8")
        self.assertEqual(len(first), len(second))
        registry.write_bytes(first)

        with (
            patch.object(runner.os, "read", side_effect=[first, b"", second, b""]),
            self.assertRaisesRegex(ValueError, "drifted across reads"),
        ):
            runner.load_capture_registry(registry)

    def test_registry_reconciliation_signals_new_process_groups_until_clear(
        self,
    ) -> None:
        registry = self.root / "active-capture-registry.json"
        registry.write_text("{}\n", encoding="utf-8")
        document = {
            "status": "active",
            "revision": 0,
            "captures": [{"state": "active"}],
        }
        first_survivor = {
            "pid": 41001,
            "process_group_id": 41001,
            "session_id": 41000,
            "start_ticks": 2,
            "boot_id": "fixture",
        }
        with (
            patch.object(runner, "load_capture_registry", return_value=document),
            patch.object(
                runner,
                "_signal_capture_session",
                side_effect=[[41000], [41001]],
            ) as signal_session,
            patch.object(
                runner,
                "_capture_group_members",
                side_effect=[[first_survivor], []],
            ),
            patch.object(
                runner,
                "_validate_registry_document",
                side_effect=lambda value, **_: value,
            ),
            patch.object(runner, "_replace_json_durable"),
            patch.object(runner.time, "monotonic", side_effect=[0.0, 0.0]),
            patch.object(runner.time, "sleep"),
        ):
            result = runner.reconcile_registered_capture_groups(
                registry,
                expected_plan_sha256="a" * 64,
                expected_manifest_sha256="b" * 64,
                expected_chunk_id="fixture-chunk",
                expected_runner_pid=40000,
                expected_runner_start_ticks=1,
                signum=signal.SIGKILL,
                wait_seconds=1,
                close_if_clear=True,
                closure_reason="fixture-reconciliation",
            )

        self.assertEqual(2, signal_session.call_count)
        self.assertEqual([41000, 41001], result["signaled_process_groups"])
        self.assertEqual([], result["surviving_process_groups"])
        self.assertEqual("closed", result["status"])


if __name__ == "__main__":
    unittest.main()
