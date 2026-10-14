from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc.bsim_c10_preflight import (
    C10PreflightError,
    _connect_sqlite_read_only,
    _fid_status_from_connection,
    _generation_intent,
    _repository_builders,
    _stable_sqlite_status,
    read_fid_queue_status,
    run_preflight,
    validate_preflight_receipt,
    sha256_file,
)
from scripts.plan_bsim_c10 import render_manifest

NOW = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
SELECTED_SHA = "a" * 64
C53_PLAN_SHA = "c" * 64
C53_MANIFEST_SHA = "d" * 64
C53_POPULATION_SHA = "e" * 64


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


class C10PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.intent = self.root / "bsim/backfill-c10-v1.intent.toml"
        self.intent.parent.mkdir(parents=True)
        self.intent.write_text("intent\n", encoding="utf-8")
        self.dispatch = self.root / "bsim/dispatch.toml"
        self.dispatch.write_text("schema_version = 'test'\n", encoding="utf-8")
        self.runtime = self.root / "var/fidb-bsim/campaign"
        self.report_root = self.root / "var/fidb-bsim/scheduled-c10-20261012"
        self.plan_path = self.root / "bsim/backfill-c10-v1.toml"
        self.manifest_path = self.runtime / "materialized-plan.json"
        self.c10_ledger = self.runtime / "work-ledger.sqlite3"
        self.c53_ledger = self.root / "var/fidb-bsim/c53.sqlite3"
        self.fid_ledger = self.root / "var/fidb-coordinator/ledger.sqlite3"
        self.output = self.report_root / "preflight.json"
        self.c10_ledger.parent.mkdir(parents=True, exist_ok=True)
        self.c10_ledger.write_bytes(b"test C10 ledger")
        self._create_c53_ledger(self.c53_ledger)
        self._create_fid_ledger(self.fid_ledger)

        outputs = {
            "runtime_root": "var/fidb-bsim/campaign",
            "work_ledger": "var/fidb-bsim/campaign/work-ledger.sqlite3",
            "coordinator_database": "var/fidb-bsim/campaign/coordinator.sqlite3",
            "materialized_manifest": "var/fidb-bsim/campaign/materialized-plan.json",
            "canary_root": "var/fidb-bsim/campaign/canaries",
            "production_root": "var/fidb-bsim/campaign/production",
            "qualification_root": "var/fidb-bsim/campaign/qualifications",
            "worker_resolution_root": "var/fidb-bsim/campaign/worker-resolutions",
            "report_root": "var/fidb-bsim/scheduled-c10-20261012",
            "object_root": "var/fidb-bsim/campaign/objects/sha256",
            "input_object_root": "var/fidb-bsim/campaign/inputs/sha256",
            "receipt_root": "var/fidb-bsim/campaign/receipts",
            "evidence_catalogue": "var/fidb-bsim/campaign/catalogue.sqlite3",
        }
        ordered = [
            "openssl",
            "sqlite",
            "xz",
            "zstd",
            "pcre2",
            "lz4",
            "gettext",
            "nghttp2",
            "readline",
            "gmp",
        ]
        lines = [
            'schema_version = "fidb-bsim-backfill-plan/v2"',
            'id = "c10-test"',
            'state = "approved-disarmed"',
            "portable_signatures_only = true",
            "postgresql_materialization = false",
            "",
            "[generation]",
            'intent = "bsim/backfill-c10-v1.intent.toml"',
            f'intent_sha256 = "{sha256_file(self.intent)}"',
            "",
            "[selection]",
            'source_authority = "sources/c-top10-v1.toml"',
            f'ordered_libraries = [{", ".join(json.dumps(row) for row in ordered)}]',
            "expected_libraries = 10",
            "expected_exact_cells = 2220",
            "expected_cells_per_library = 222",
            "",
            "[dispatch]",
            'path = "bsim/dispatch.toml"',
            f'sha256 = "{sha256_file(self.dispatch)}"',
            "",
            "[execution]",
            "hard_max_workers = 10",
            "production_workers = 10",
            "max_active_chunks = 1",
            "stop_on_first_failure = true",
            "require_idle_fid_ledger_before_arm = true",
            "require_historical_c53_ledger_disarmed = true",
            f'historical_c53_work_ledger = "{self.c53_ledger.relative_to(self.root).as_posix()}"',
            f'historical_c53_work_ledger_sha256 = "{sha256_file(self.c53_ledger)}"',
            'historical_c53_campaign_id = "c53"',
            f'historical_c53_expected_plan_digest = "{C53_PLAN_SHA}"',
            f'historical_c53_expected_manifest_digest = "{C53_MANIFEST_SHA}"',
            f'historical_c53_expected_source_population_digest = "{C53_POPULATION_SHA}"',
            f'main_fid_work_ledger = "{self.fid_ledger.relative_to(self.root).as_posix()}"',
            "",
            "[catalogue]",
            'live_backend = "disabled-portable-signatures-only"',
            'live_materialization_state = "not-authorized"',
            "",
            "[outputs]",
            *[f"{key} = {json.dumps(value)}" for key, value in outputs.items()],
        ]
        self.plan_text = "\n".join(lines) + "\n"
        self.plan_path.write_text(self.plan_text, encoding="utf-8")

        self.libraries = [
            {
                "library_rank": rank,
                "library_id": library,
                "library_version": "1.0",
                "workload_stratum_id": f"c10-{library}",
                "cell_count": 222,
            }
            for rank, library in enumerate(ordered, start=1)
        ]
        canaries = [
            {
                "chunk_id": f"canary-{rank:02d}-{library}-000{rank}",
                "kind": "canary",
                "library_id": library,
                "workload_stratum_id": f"c10-{library}",
                "source_cell_ids": [f"{library}-canary"],
                "cell_count": 1,
            }
            for rank, library in enumerate(ordered, start=1)
        ]
        productions = [
            {
                "chunk_id": "production-01-openssl-0001",
                "kind": "production",
                "library_id": "openssl",
                "library_version": "1.0",
                "workload_stratum_id": "c10-openssl",
                "source_cell_ids": ["openssl-production"],
                "cell_count": 1,
                "program_count_min": 1,
                "program_count_max": 1,
            },
            {
                "chunk_id": "production-02-sqlite-0002",
                "kind": "production",
                "library_id": "sqlite",
                "library_version": "1.0",
                "workload_stratum_id": "c10-sqlite",
                "source_cell_ids": ["sqlite-production"],
                "cell_count": 1,
                "program_count_min": 1,
                "program_count_max": 1,
            },
        ]
        self.manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": "c10-test",
            "plan": {
                "path": "bsim/backfill-c10-v1.toml",
                "sha256": sha256_file(self.plan_path),
            },
            "selected_population_sha256": SELECTED_SHA,
            "counts": {
                "libraries": 10,
                "work_items": 2_220,
                "canary_chunks": 10,
                "production_chunks": 2,
                "chunks": 12,
            },
            "libraries": self.libraries,
            "chunks": {
                "canary_chunks": canaries,
                "production_chunks": productions,
            },
            "explicit_chunk_order": [
                *[row["chunk_id"] for row in canaries],
                *[row["chunk_id"] for row in productions],
            ],
        }
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(render_manifest(self.manifest), encoding="utf-8")
        self.qualifications = []
        for ordinal, library in enumerate(ordered, start=1):
            stratum = f"c10-{library}"
            receipt = self.runtime / f"qualifications/{stratum}.json"
            _write_json(receipt, {"stratum": stratum, "status": "pass"})
            self.qualifications.append(
                {
                    "library_id": library,
                    "workload_stratum_id": stratum,
                    "library_ordinal": ordinal,
                    "expected_jobs": 222,
                    "state": "qualified",
                    "receipt_sha256": sha256_file(receipt),
                    "qualified_at": NOW.isoformat(),
                }
            )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_generation_intent_comes_from_digest_bound_plan(self) -> None:
        successor = self.root / "bsim/successor.intent.toml"
        successor.write_text("successor intent\n", encoding="utf-8")
        plan = {
            "generation": {
                "intent": successor.relative_to(self.root).as_posix(),
                "intent_sha256": sha256_file(successor),
            }
        }

        self.assertEqual(successor, _generation_intent(self.root, plan))

        plan["generation"]["intent_sha256"] = "0" * 64
        with self.assertRaisesRegex(C10PreflightError, "intent digest changed"):
            _generation_intent(self.root, plan)

    def test_repository_builders_load_exact_reviewed_files_lazily(self) -> None:
        project_root = Path(__file__).resolve().parents[1]
        authority_path = project_root / "scripts/materialize_bsim_c10_authority.py"
        planner_path = project_root / "scripts/plan_bsim_c10.py"
        plan = {
            "execution": {
                "authority_generator": authority_path.relative_to(
                    project_root
                ).as_posix(),
                "authority_generator_sha256": sha256_file(authority_path),
                "work_materializer": planner_path.relative_to(project_root).as_posix(),
                "work_materializer_sha256": sha256_file(planner_path),
            }
        }
        build_authority, build_manifest, render = _repository_builders(
            project_root, plan
        )

        self.assertEqual(
            authority_path,
            Path(build_authority.__globals__["__file__"]).resolve(),
        )
        self.assertEqual(
            planner_path, Path(build_manifest.__globals__["__file__"]).resolve()
        )
        self.assertEqual(planner_path, Path(render.__globals__["__file__"]).resolve())

        plan["execution"]["work_materializer_sha256"] = "0" * 64
        with self.assertRaisesRegex(C10PreflightError, "materializer digest changed"):
            _repository_builders(project_root, plan)

    def test_repository_builders_verify_every_pin_before_execution(self) -> None:
        scripts = self.root / "scripts"
        scripts.mkdir()
        authority = scripts / "materialize_bsim_c10_authority.py"
        authority.write_text(
            "raise AssertionError('authority executed before all pins passed')\n",
            encoding="utf-8",
        )
        planner = scripts / "plan_bsim_c10.py"
        planner.write_text("# planner\n", encoding="utf-8")
        plan = {
            "execution": {
                "authority_generator": authority.relative_to(self.root).as_posix(),
                "authority_generator_sha256": sha256_file(authority),
                "work_materializer": planner.relative_to(self.root).as_posix(),
                "work_materializer_sha256": "0" * 64,
            }
        }

        with self.assertRaisesRegex(C10PreflightError, "materializer digest changed"):
            _repository_builders(self.root, plan)

    @staticmethod
    def _create_c53_ledger(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.executescript("""
                CREATE TABLE campaign (
                  campaign_id TEXT PRIMARY KEY,
                  schema_version TEXT NOT NULL,
                  plan_sha256 TEXT NOT NULL,
                  manifest_sha256 TEXT NOT NULL,
                  source_population_sha256 TEXT NOT NULL,
                  state TEXT NOT NULL,
                  created_at TEXT NOT NULL
                );
                CREATE TABLE chunk (chunk_id TEXT PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE job (source_cell_id TEXT PRIMARY KEY, state TEXT NOT NULL);
                """)
            connection.execute(
                "INSERT INTO campaign VALUES (?,?,?,?,?,?,?)",
                (
                    "c53",
                    "fidb-bsim-work-ledger/v1",
                    C53_PLAN_SHA,
                    C53_MANIFEST_SHA,
                    C53_POPULATION_SHA,
                    "disarmed",
                    NOW.isoformat(),
                ),
            )
            connection.execute("INSERT INTO chunk VALUES ('done','complete')")
            connection.execute("INSERT INTO job VALUES ('done','complete')")
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _create_fid_ledger(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.executescript("""
                CREATE TABLE coordinator_state (
                  singleton INTEGER PRIMARY KEY,
                  armed INTEGER NOT NULL,
                  paused INTEGER NOT NULL
                );
                CREATE TABLE batches (
                  batch_id TEXT PRIMARY KEY,
                  active INTEGER NOT NULL
                );
                CREATE TABLE jobs (
                  job_id TEXT PRIMARY KEY,
                  batch_id TEXT NOT NULL,
                  state TEXT NOT NULL,
                  active INTEGER NOT NULL
                );
                CREATE TABLE plans (plan_digest TEXT PRIMARY KEY);
                CREATE TABLE resolved_cells (
                  plan_digest TEXT NOT NULL,
                  cell_id TEXT NOT NULL,
                  cell_json TEXT NOT NULL,
                  PRIMARY KEY (plan_digest,cell_id)
                );
                CREATE TABLE coordinator_workload_identity (
                  singleton INTEGER PRIMARY KEY,
                  workload TEXT NOT NULL
                );
                INSERT INTO coordinator_state VALUES (1,0,1);
                INSERT INTO coordinator_workload_identity VALUES (1,'fid');
                """)
            connection.commit()
        finally:
            connection.close()

    def _c10_status(self) -> dict[str, object]:
        return {
            "schema_version": "fidb-bsim-c10-work-ledger-status/v2",
            "campaign": {
                "campaign_id": "c10-test",
                "state": "disarmed",
                "plan_sha256": sha256_file(self.plan_path),
                "manifest_sha256": sha256_file(self.manifest_path),
                "selected_population_sha256": SELECTED_SHA,
                "dispatch_sha256": sha256_file(self.dispatch),
                "expected_libraries": 10,
                "expected_jobs": 2_220,
                "expected_canary_chunks": 10,
                "expected_production_chunks": 2,
                "expected_chunks": 12,
                "preflight_receipt_sha256": None,
            },
            "chunks": {"complete": 10, "planned": 2},
            "jobs": {"complete": 10, "planned": 2_210},
            "qualifications": self.qualifications,
            "running_chunks": [],
            "next_chunk": {
                "chunk_id": "production-01-openssl-0001",
                "kind": "production",
                "library_id": "openssl",
                "workload_stratum_id": "c10-openssl",
                "state": "planned",
            },
        }

    @staticmethod
    def _c53_status() -> dict[str, object]:
        return {
            "schema_version": "fidb-bsim-work-ledger-status/v1",
            "campaign": {
                "campaign_id": "c53",
                "state": "disarmed",
                "plan_sha256": C53_PLAN_SHA,
                "manifest_sha256": C53_MANIFEST_SHA,
                "source_population_sha256": C53_POPULATION_SHA,
            },
            "chunks": {"complete": 1, "planned": 468},
            "jobs": {"complete": 5, "planned": 9_745},
            "running_chunks": [],
        }

    def _worker_receipt(self, *, sensor: bool = True) -> dict[str, object]:
        valid_until = NOW + timedelta(seconds=300)
        return {
            "schema_version": "fidb-bsim-c10-worker-resolution/v2",
            "status": "pass" if sensor else "blocked",
            "created_at": NOW.isoformat(),
            "valid_until": valid_until.isoformat(),
            "qualification": {
                "path": "var/fidb-bsim/campaign/qualifications/c10-openssl.json",
                "sha256": self.qualifications[0]["receipt_sha256"],
            },
            "resolved_workers": 1 if sensor else 0,
            "live_snapshot": {
                "logical_cpus": 64,
                "physical_cores": 32,
                "memory_available_bytes": 256 * 1024**3,
                "disk_free_bytes": 2 * 1024**4,
                "load1": 0.5,
                "cpu_temperature_c": 45.0 if sensor else None,
            },
            "limits": {"hard_max_workers": 10},
            "blockers": [] if sensor else ["cpu-temperature-unavailable"],
        }

    def _fid_status(self) -> dict[str, object]:
        return {
            "path": self.fid_ledger.relative_to(self.root).as_posix(),
            "sha256": sha256_file(self.fid_ledger),
            "status_sha256": "b" * 64,
            "status": {
                "status": "disarmed",
                "armed": False,
                "paused": True,
                "counts": {"queued": 0, "leased": 0, "running": 0, "failed": 0},
            },
        }

    def _run(
        self,
        *,
        output: Path | None = None,
        worker: dict | None = None,
        c53_ledger: Path | None = None,
        fid_ledger: Path | None = None,
        c53_status: dict[str, object] | None = None,
    ):
        with (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(self.manifest),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_plan_pins",
                return_value={"binding_count": 1, "bindings": []},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_runtime_tree",
                return_value={"manifest_sha256": "c" * 64, "files": 100},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_source_cache",
                return_value={
                    "summary": {
                        "selected_sources": 10,
                        "verified_cached_sources": 10,
                        "missing_or_broken_sources": 0,
                        "ready": True,
                    }
                },
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=c53_status or self._c53_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.read_fid_queue_status",
                return_value=self._fid_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.resolve_from_files",
                return_value=worker or self._worker_receipt(),
            ),
        ):
            return run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=c53_ledger or self.c53_ledger,
                fid_ledger=fid_ledger or self.fid_ledger,
                output=output or self.output,
                now=NOW,
            )

    def test_pass_receipt_binds_every_gate_and_is_create_only(self) -> None:
        receipt = self._run()

        self.assertEqual("pass", receipt["status"])
        self.assertEqual(300, receipt["validity_seconds"])
        self.assertEqual(
            [
                "generated-plan-recompute",
                "ignored-runtime-roots",
                "materialized-manifest-recompute",
                "plan-pinned-files",
                "full-runtime-rehash",
                "source-cache-10-of-10",
                "c10-ledger-post-canary-state",
                "historical-c53-ledger-idle",
                "main-fid-queue-idle",
                "live-hardware-and-first-production-chunk",
            ],
            [row["gate"] for row in receipt["checks"]],
        )
        self.assertTrue(all(row["status"] == "pass" for row in receipt["checks"]))
        self.assertEqual(
            SELECTED_SHA, receipt["bindings"]["selected_population"]["sha256"]
        )
        self.assertEqual(
            self.c53_ledger.relative_to(self.root).as_posix(),
            receipt["bindings"]["historical_c53_ledger"]["path"],
        )
        self.assertEqual(
            self.fid_ledger.relative_to(self.root).as_posix(),
            receipt["bindings"]["fid_queue"]["path"],
        )
        worker_path = (
            self.root / receipt["bindings"]["worker_resolution"]["receipt"]["path"]
        )
        self.assertTrue(worker_path.is_file())
        self.assertEqual(receipt, json.loads(self.output.read_text(encoding="utf-8")))
        with self.assertRaisesRegex(C10PreflightError, "already exists"):
            self._run()

    def test_passing_receipt_is_recomputed_before_arm(self) -> None:
        receipt = self._run()
        worker_path = (
            self.root / receipt["bindings"]["worker_resolution"]["receipt"]["path"]
        )
        with (
            _PatchStack(self._base_patches()),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=self._c53_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.validate_resolution_receipt",
                return_value={"resolved_workers": 10},
            ),
        ):
            validated = validate_preflight_receipt(
                project_root=self.root,
                receipt_path=self.output,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                now=NOW,
            )
        self.assertEqual(receipt, validated["receipt"])
        self.assertEqual(worker_path, validated["worker_receipt"])

    def test_stale_generated_plan_writes_blocked_receipt(self) -> None:
        with patch(
            "fidb_poc.bsim_c10_preflight._recompute_plan",
            return_value=self.plan_text + "# drift\n",
        ):
            receipt = run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                output=self.output,
                now=NOW,
            )

        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("generated-plan-recompute", receipt["blockers"][0]["gate"])
        self.assertTrue(self.output.is_file())

    def test_manifest_drift_is_blocked_before_ledger_or_hardware(self) -> None:
        changed = {**self.manifest, "campaign_id": "wrong"}
        with (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(changed),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
        ):
            receipt = run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                output=self.output,
                now=NOW,
            )

        self.assertEqual("blocked", receipt["status"])
        self.assertEqual(
            "materialized-manifest-recompute", receipt["blockers"][0]["gate"]
        )

    def test_existing_production_root_blocks_preflight(self) -> None:
        (self.runtime / "production").mkdir(parents=True)
        receipt = self._run()
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("ignored-runtime-roots", receipt["blockers"][0]["gate"])

    def test_c10_ledger_running_or_failed_state_is_blocked(self) -> None:
        bad = self._c10_status()
        bad["chunks"] = {"complete": 10, "planned": 1, "running": 1}
        with patch("fidb_poc.bsim_c10_preflight.c10_ledger_status", return_value=bad):
            with self._patched_except_c10():
                receipt = self._direct_run(self.output)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("c10-ledger-post-canary-state", receipt["blockers"][0]["gate"])

    def test_historical_c53_running_work_is_blocked(self) -> None:
        bad = self._c53_status()
        bad["jobs"] = {"running": 1}
        with patch(
            "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
            return_value=bad,
        ):
            with self._patched_except_c53():
                receipt = self._direct_run(self.output)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])

    def test_historical_c53_path_digest_and_campaign_authority_are_bound(self) -> None:
        alternate = self.root / "var/fidb-bsim/alternate-c53.sqlite3"
        alternate.write_bytes(b"alternate")
        receipt = self._run(c53_ledger=alternate)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn(
            "differs from the generated plan", receipt["blockers"][0]["message"]
        )

        self.output.unlink()
        self.c53_ledger.write_bytes(b"historical ledger drift")
        receipt = self._run()
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn("ledger digest", receipt["blockers"][0]["message"])

    def test_historical_c53_campaign_authority_drift_is_blocked(self) -> None:
        bad = self._c53_status()
        bad["campaign"] = {
            **bad["campaign"],
            "manifest_sha256": "f" * 64,
        }
        receipt = self._run(c53_status=bad)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn("manifest_sha256", receipt["blockers"][0]["message"])

    def test_main_fid_ledger_path_is_bound_but_not_static_file_digest(self) -> None:
        alternate = self.root / "var/fidb-coordinator/alternate.sqlite3"
        alternate.write_bytes(b"alternate")
        receipt = self._run(fid_ledger=alternate)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("main-fid-queue-idle", receipt["blockers"][0]["gate"])
        self.assertIn(
            "differs from the generated plan", receipt["blockers"][0]["message"]
        )

    def test_missing_temperature_sensor_preserves_blocked_worker_receipt(self) -> None:
        receipt = self._run(worker=self._worker_receipt(sensor=False))
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual(
            "live-hardware-and-first-production-chunk",
            receipt["blockers"][0]["gate"],
        )
        worker = receipt["bindings"]["worker_resolution"]
        self.assertEqual("blocked", worker["status"])
        self.assertIsNone(worker["live_snapshot"]["cpu_temperature_c"])
        self.assertTrue((self.root / worker["receipt"]["path"]).is_file())

    def test_fid_queue_uses_uri_read_only_query_only_without_cli(self) -> None:
        original_connect = sqlite3.connect
        before = self.fid_ledger.read_bytes()
        with (
            patch(
                "fidb_poc.bsim_c10_preflight.sqlite3.connect",
                wraps=original_connect,
            ) as connect,
            patch("fidb_poc.bsim_c10_preflight.subprocess.run") as run,
        ):
            result = read_fid_queue_status(self.root, self.fid_ledger)
        self.assertEqual("disarmed", result["status"]["status"])
        self.assertEqual(before, self.fid_ledger.read_bytes())
        run.assert_not_called()
        self.assertIn("mode=ro&immutable=1", connect.call_args.args[0])
        self.assertIs(connect.call_args.kwargs["uri"], True)
        self.assertEqual({"main", "wal", "shm"}, set(result["sqlite_files"]))

        connection = _connect_sqlite_read_only(self.fid_ledger, "test ledger")
        try:
            self.assertEqual(1, connection.execute("PRAGMA query_only").fetchone()[0])
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute(
                    "UPDATE coordinator_state SET paused=0 WHERE singleton=1"
                )
        finally:
            connection.close()

        writer = sqlite3.connect(self.fid_ledger)
        try:
            writer.execute("UPDATE coordinator_state SET paused=0 WHERE singleton=1")
            writer.commit()
        finally:
            writer.close()
        with (self.assertRaisesRegex(C10PreflightError, "disarmed, paused, and idle"),):
            read_fid_queue_status(self.root, self.fid_ledger)

    def test_fid_queue_rejects_bsim_typed_coordinator_in_same_snapshot(self) -> None:
        connection = sqlite3.connect(self.fid_ledger)
        try:
            connection.execute(
                "UPDATE coordinator_workload_identity SET workload='bsim' "
                "WHERE singleton=1"
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(C10PreflightError, "workload is not FID"):
            read_fid_queue_status(self.root, self.fid_ledger)

    def test_sqlite_sidecar_identity_drift_is_blocking(self) -> None:
        sidecar = Path(f"{self.fid_ledger}-wal")

        def create_sidecar(connection: sqlite3.Connection) -> dict[str, object]:
            status = _fid_status_from_connection(connection)
            sidecar.write_bytes(b"unexpected concurrent WAL")
            return status

        with self.assertRaisesRegex(C10PreflightError, "main/WAL/SHM identity"):
            _stable_sqlite_status(
                self.fid_ledger,
                create_sidecar,
                "main FID ledger",
            )

    def test_clean_wal_mode_inspection_creates_no_sidecars(self) -> None:
        ledger = self.root / "wal-mode/ledger.sqlite3"
        self._create_fid_ledger(ledger)
        writer = sqlite3.connect(ledger)
        try:
            mode = writer.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            writer.execute("UPDATE coordinator_state SET paused=1 WHERE singleton=1")
            writer.commit()
        finally:
            writer.close()
        self.assertEqual("wal", mode)
        wal = Path(f"{ledger}-wal")
        shm = Path(f"{ledger}-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

        result = read_fid_queue_status(self.root, ledger)

        self.assertEqual("disarmed", result["status"]["status"])
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

    def test_nonempty_wal_blocks_but_zero_wal_and_stable_shm_are_accepted(self) -> None:
        wal = Path(f"{self.fid_ledger}-wal")
        shm = Path(f"{self.fid_ledger}-shm")
        wal.write_bytes(b"")
        shm.write_bytes(b"\0" * 32768)
        shm_before = shm.read_bytes()

        result = read_fid_queue_status(self.root, self.fid_ledger)

        self.assertEqual(0, result["sqlite_files"]["wal"]["bytes"])
        self.assertEqual(shm_before, shm.read_bytes())
        wal.write_bytes(b"uncheckpointed WAL content")
        with self.assertRaisesRegex(C10PreflightError, "non-empty WAL"):
            read_fid_queue_status(self.root, self.fid_ledger)

    def _direct_run(self, output: Path):
        return run_preflight(
            project_root=self.root,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            c10_ledger=self.c10_ledger,
            c53_ledger=self.c53_ledger,
            fid_ledger=self.fid_ledger,
            output=output,
            now=NOW,
        )

    def _base_patches(self):
        return (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(self.manifest),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_plan_pins",
                return_value={"binding_count": 1, "bindings": []},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_runtime_tree",
                return_value={"manifest_sha256": "c" * 64, "files": 100},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_source_cache",
                return_value={
                    "summary": {
                        "selected_sources": 10,
                        "verified_cached_sources": 10,
                        "missing_or_broken_sources": 0,
                        "ready": True,
                    }
                },
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.read_fid_queue_status",
                return_value=self._fid_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.resolve_from_files",
                return_value=self._worker_receipt(),
            ),
        )

    def _patched_except_c10(self):
        patches = [
            *self._base_patches(),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=self._c53_status(),
            ),
        ]
        return _PatchStack(patches)

    def _patched_except_c53(self):
        patches = [
            *self._base_patches(),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
        ]
        return _PatchStack(patches)


class _PatchStack:
    def __init__(self, patches):
        self.patches = patches

    def __enter__(self):
        for item in self.patches:
            item.start()
        return self

    def __exit__(self, exc_type, exc, traceback):
        for item in reversed(self.patches):
            item.stop()
        return False


if __name__ == "__main__":
    unittest.main()
