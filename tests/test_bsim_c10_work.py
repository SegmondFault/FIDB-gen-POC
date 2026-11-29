from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest

from fidb_poc.bsim_c10_work import (
    admit_vector_index,
    abort_chunk,
    arm_campaign,
    begin_canary_chunk,
    begin_production_chunk,
    chunk_status,
    claim_next_job,
    complete_campaign,
    disarm_campaign,
    finish_chunk,
    finish_canary_and_record_qualification,
    finish_job,
    initialize_ledger,
    ledger_status,
    mark_blocked,
    project_qualification_chunks,
    project_successor_qualification_chunks,
    record_qualification,
    sha256_file,
    status_sha256,
)
from fidb_poc.bsim_evidence import SEMANTIC_SCHEMA, write_vector_index

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LEDGER_SCHEMA = REPOSITORY_ROOT / "bsim/work-ledger-v2.sql"
CAMPAIGN_ID = "c10-ledger-test-v2"
SELECTED_POPULATION_SHA256 = "a" * 64


class C10WorkLedgerTests(unittest.TestCase):
    def test_overlapping_canaries_are_projected_only_for_qualification(self) -> None:
        work_items = {
            source_id: {
                "library_id": library_id,
                "workload_stratum_id": f"c10-{library_id}",
            }
            for source_id, library_id in (
                ("cell-a1", "alpha"),
                ("cell-a2", "alpha"),
                ("cell-b1", "beta"),
                ("cell-b2", "beta"),
            )
        }
        chunks = {
            "canary-alpha": {
                "kind": "canary",
                "library_id": "alpha",
                "workload_stratum_id": "c10-alpha",
                "cell_count": 1,
                "source_cell_ids": ["cell-a1"],
            },
            "canary-beta": {
                "kind": "canary",
                "library_id": "beta",
                "workload_stratum_id": "c10-beta",
                "cell_count": 1,
                "source_cell_ids": ["cell-b1"],
            },
            "production-alpha": {
                "kind": "production",
                "library_id": "alpha",
                "workload_stratum_id": "c10-alpha",
                "cell_count": 2,
                "source_cell_ids": ["cell-a1", "cell-a2"],
            },
            "production-beta": {
                "kind": "production",
                "library_id": "beta",
                "workload_stratum_id": "c10-beta",
                "cell_count": 2,
                "source_cell_ids": ["cell-b1", "cell-b2"],
            },
        }
        order = [
            "canary-alpha",
            "canary-beta",
            "production-alpha",
            "production-beta",
        ]

        projected = project_qualification_chunks(chunks, order, work_items)

        self.assertEqual(["cell-a2"], projected["production-alpha"]["source_cell_ids"])
        self.assertEqual(1, projected["production-alpha"]["cell_count"])
        self.assertEqual(["cell-b2"], projected["production-beta"]["source_cell_ids"])
        self.assertEqual(
            ["cell-a1", "cell-a2"], chunks["production-alpha"]["source_cell_ids"]
        )

    def test_successor_tail_gets_complete_qualification_only_projection(self) -> None:
        work_items = {
            source_id: {
                "library_id": library_id,
                "workload_stratum_id": f"c10-{library_id}",
            }
            for source_id, library_id in (
                ("cell-a1", "alpha"),
                ("cell-a2", "alpha"),
                ("cell-b1", "beta"),
                ("cell-b2", "beta"),
            )
        }
        chunks = {
            "canary-alpha": {
                "chunk_id": "canary-alpha",
                "kind": "canary",
                "library_id": "alpha",
                "workload_stratum_id": "c10-alpha",
                "cell_count": 1,
                "source_cell_ids": ["cell-a1"],
            },
            "canary-beta": {
                "chunk_id": "canary-beta",
                "kind": "canary",
                "library_id": "beta",
                "workload_stratum_id": "c10-beta",
                "cell_count": 1,
                "source_cell_ids": ["cell-b1"],
            },
            "production-alpha-tail": {
                "chunk_id": "production-alpha-tail",
                "kind": "production",
                "library_id": "alpha",
                "workload_stratum_id": "c10-alpha",
                "cell_count": 1,
                "source_cell_ids": ["cell-a2"],
            },
        }
        order = ["canary-alpha", "canary-beta", "production-alpha-tail"]
        continuation = {
            "schema_version": "fidb-bsim-successor-continuation/v1",
            "selected_cells": 1,
            "source_cell_ids": ["cell-a2"],
        }

        projected, projected_order = project_successor_qualification_chunks(
            chunks, order, work_items, continuation
        )

        self.assertEqual(
            [
                "canary-alpha",
                "qualification-production-01-alpha",
            ],
            projected_order,
        )
        self.assertEqual(
            ["cell-a2"],
            projected["qualification-production-01-alpha"]["source_cell_ids"],
        )
        self.assertTrue(
            projected["qualification-production-01-alpha"]["qualification_only"]
        )

    def test_ledger_initialization_projects_an_ordered_production_subset(self) -> None:
        def select_beta(manifest):
            manifest["production_scope"] = {
                "schema_version": "fidb-bsim-production-scope/v1",
                "mode": "ordered-library-subset",
                "selected_libraries": ["beta"],
                "excluded_libraries": ["alpha"],
                "production_cells": 3,
            }
            manifest["chunks"]["canary_chunks"] = [
                manifest["chunks"]["canary_chunks"][1]
            ]
            manifest["chunks"]["production_chunks"] = [
                manifest["chunks"]["production_chunks"][1]
            ]
            manifest["explicit_chunk_order"] = [
                "canary-beta-0001",
                "production-beta-0001",
            ]
            manifest["counts"].update(
                {"canary_chunks": 1, "production_chunks": 1, "chunks": 2}
            )

        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary), manifest_mutator=select_beta)

            status = fixture["status"]
            self.assertEqual(1, status["campaign"]["expected_libraries"])
            self.assertEqual(3, status["campaign"]["expected_jobs"])
            self.assertEqual(1, status["campaign"]["expected_canary_chunks"])
            self.assertEqual(1, status["campaign"]["expected_production_chunks"])
            self.assertEqual("canary-beta-0001", status["next_chunk"]["chunk_id"])

    def _fixture(
        self,
        root: Path,
        *,
        manifest_mutator=None,
        stale_dispatch: bool = False,
        initialize: bool = True,
    ) -> dict[str, object]:
        (root / "bsim").mkdir(parents=True)
        campaign_root = root / "var/fidb-bsim/scheduled-c10-test"
        campaign_root.mkdir(parents=True)
        output_root = campaign_root
        ledger = campaign_root / "ledger.sqlite3"
        manifest_path = campaign_root / "materialized-plan.json"
        schema = root / "bsim/work-ledger-v2.sql"
        shutil.copy2(LEDGER_SCHEMA, schema)
        dispatch = root / "bsim/dispatch.json"
        dispatch.write_text(
            json.dumps(
                {
                    "schema_version": "fixture-dispatch/v1",
                    "strata": ["alpha-small", "beta-large"],
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        dispatch_sha256 = sha256_file(dispatch)
        plan = root / "bsim/c10-plan.toml"
        plan.write_text(
            "\n".join(
                [
                    'schema_version = "fidb-bsim-backfill-plan/v2"',
                    f'id = "{CAMPAIGN_ID}"',
                    'state = "approved-disarmed"',
                    "",
                    "[selection]",
                    "expected_libraries = 2",
                    "expected_exact_cells = 6",
                    "expected_cells_per_library = 3",
                    'ordered_libraries = ["alpha", "beta"]',
                    "",
                    "[dispatch]",
                    'path = "bsim/dispatch.json"',
                    f'sha256 = "{dispatch_sha256}"',
                    "",
                    "[execution]",
                    'work_ledger_schema = "bsim/work-ledger-v2.sql"',
                    f'work_ledger_schema_sha256 = "{sha256_file(schema)}"',
                    "",
                    "[outputs]",
                    'runtime_root = "var/fidb-bsim/scheduled-c10-test"',
                    'work_ledger = "var/fidb-bsim/scheduled-c10-test/ledger.sqlite3"',
                    'materialized_manifest = "var/fidb-bsim/scheduled-c10-test/materialized-plan.json"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": CAMPAIGN_ID,
            "plan": {
                "path": "bsim/c10-plan.toml",
                "sha256": sha256_file(plan),
            },
            "selected_population_sha256": SELECTED_POPULATION_SHA256,
            "selection": {
                "selected_population_sha256": SELECTED_POPULATION_SHA256,
                "ordered_libraries": [
                    {"id": "alpha", "version": "1.0"},
                    {"id": "beta", "version": "2.0"},
                ],
            },
            "dispatch": {
                "path": "bsim/dispatch.json",
                "sha256": dispatch_sha256,
            },
            "execution": {
                "campaign_root": "var/fidb-bsim/scheduled-c10-test",
                "output_root": "var/fidb-bsim/scheduled-c10-test",
                "work_ledger": "var/fidb-bsim/scheduled-c10-test/ledger.sqlite3",
            },
            "counts": {
                "libraries": 2,
                "work_items": 6,
                "canary_chunks": 2,
                "production_chunks": 2,
                "chunks": 4,
            },
            "libraries": [
                {
                    "library_id": "alpha",
                    "library_version": "1.0",
                    "workload_stratum_id": "c10-alpha",
                    "cell_count": 3,
                },
                {
                    "library_id": "beta",
                    "library_version": "2.0",
                    "workload_stratum_id": "c10-beta",
                    "cell_count": 3,
                },
            ],
            "work_items": [
                {
                    "source_cell_id": f"cell-{name}",
                    "exact_identity": f"{library}@{version}:route:{treatment}",
                    "library_id": library,
                    "library_version": version,
                    "workload_stratum_id": stratum,
                    "program_count": programs,
                }
                for name, library, version, stratum, treatment, programs in (
                    ("a1", "alpha", "1.0", "c10-alpha", "o2", 1),
                    ("a2", "alpha", "1.0", "c10-alpha", "o3", 1),
                    ("a3", "alpha", "1.0", "c10-alpha", "os", 1),
                    ("b1", "beta", "2.0", "c10-beta", "o2", 500),
                    ("b2", "beta", "2.0", "c10-beta", "o3", 500),
                    ("b3", "beta", "2.0", "c10-beta", "os", 500),
                )
            ],
            "chunks": {
                "canary_chunks": [
                    {
                        "chunk_id": "canary-alpha-0001",
                        "library_id": "alpha",
                        "workload_stratum_id": "c10-alpha",
                        "cell_count": 2,
                        "source_cell_ids": ["cell-a1", "cell-a2"],
                    },
                    {
                        "chunk_id": "canary-beta-0001",
                        "library_id": "beta",
                        "workload_stratum_id": "c10-beta",
                        "cell_count": 1,
                        "source_cell_ids": ["cell-b1"],
                    },
                ],
                "production_chunks": [
                    {
                        "chunk_id": "production-alpha-0001",
                        "library_id": "alpha",
                        "workload_stratum_id": "c10-alpha",
                        "cell_count": 1,
                        "source_cell_ids": ["cell-a3"],
                    },
                    {
                        "chunk_id": "production-beta-0001",
                        "library_id": "beta",
                        "workload_stratum_id": "c10-beta",
                        "cell_count": 2,
                        "source_cell_ids": ["cell-b2", "cell-b3"],
                    },
                ],
            },
            "explicit_chunk_order": [
                "canary-alpha-0001",
                "canary-beta-0001",
                "production-alpha-0001",
                "production-beta-0001",
            ],
        }
        if manifest_mutator is not None:
            manifest_mutator(manifest)
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if stale_dispatch:
            dispatch.write_text("changed\n", encoding="utf-8")
        fixture = {
            "root": root,
            "campaign_root": campaign_root,
            "output_root": output_root,
            "ledger": ledger,
            "schema": schema,
            "dispatch": dispatch,
            "dispatch_sha256": dispatch_sha256,
            "plan": plan,
            "manifest": manifest_path,
        }
        if initialize:
            fixture["status"] = initialize_ledger(
                ledger, schema, manifest_path, plan, CAMPAIGN_ID
            )
        return fixture

    def _write_vector_index(
        self,
        fixture: dict[str, object],
        source_cell_id: str,
        *,
        vector_hash64: str,
        vector_sha256: str,
    ) -> Path:
        output = Path(fixture["output_root"]) / source_cell_id
        output.mkdir(parents=True, exist_ok=True)
        path = output / "evidence/vector-index.bin"
        write_vector_index(
            path,
            {
                "schema_version": SEMANTIC_SCHEMA,
                "programs": [
                    {
                        "semantic": {
                            "functions": [
                                {
                                    "vector": {
                                        "vector_hash64": vector_hash64,
                                        "vector_sha256": vector_sha256,
                                    }
                                }
                            ]
                        }
                    }
                ],
            },
        )
        return path

    def _finish_success(
        self,
        fixture: dict[str, object],
        job: dict[str, object],
        ordinal: int,
        *,
        vector_hash64: str | None = None,
        vector_sha256: str | None = None,
    ) -> None:
        source_cell_id = str(job["source_cell_id"])
        index = self._write_vector_index(
            fixture,
            source_cell_id,
            vector_hash64=vector_hash64 or f"{ordinal:016x}",
            vector_sha256=vector_sha256 or f"{ordinal:064x}",
        )
        admit_vector_index(
            Path(fixture["ledger"]),
            source_cell_id,
            index,
            expected_sha256=sha256_file(index),
            expected_count=1,
        )
        finish_job(
            Path(fixture["ledger"]),
            source_cell_id,
            output_path=str(index.parent.parent),
            result_sha256="1" * 64,
            semantic_sha256="2" * 64,
            bundle_sha256="3" * 64,
            error=None,
        )

    def _complete_running_chunk(
        self,
        fixture: dict[str, object],
        chunk_id: str,
        start_ordinal: int,
    ) -> int:
        ordinal = start_ordinal
        while True:
            job = claim_next_job(Path(fixture["ledger"]), chunk_id)
            if job is None:
                break
            self._finish_success(fixture, job, ordinal)
            ordinal += 1
        self.assertEqual(
            "complete", finish_chunk(Path(fixture["ledger"]), chunk_id, "c" * 64)
        )
        return ordinal

    def _complete_canaries_and_qualify(self, fixture: dict[str, object]) -> int:
        begin_canary_chunk(Path(fixture["ledger"]), "canary-alpha-0001")
        ordinal = self._complete_running_chunk(fixture, "canary-alpha-0001", 1)
        record_qualification(Path(fixture["ledger"]), "alpha", "c10-alpha", "a" * 64)
        begin_canary_chunk(Path(fixture["ledger"]), "canary-beta-0001")
        ordinal = self._complete_running_chunk(fixture, "canary-beta-0001", ordinal)
        record_qualification(Path(fixture["ledger"]), "beta", "c10-beta", "b" * 64)
        return ordinal

    def _arm(self, fixture: dict[str, object]) -> None:
        status = ledger_status(Path(fixture["ledger"]))
        campaign = status["campaign"]
        arm_campaign(
            Path(fixture["ledger"]),
            expected_plan_sha256=campaign["plan_sha256"],
            expected_manifest_sha256=campaign["manifest_sha256"],
            expected_selected_population_sha256=campaign["selected_population_sha256"],
            expected_dispatch_sha256=campaign["dispatch_sha256"],
            expected_library_count=2,
            expected_job_count=6,
            expected_chunk_count=4,
            expected_status_sha256=status_sha256(status),
            preflight_receipt_sha256="f" * 64,
        )

    def _read_rows(self, ledger: Path, query: str):
        connection = sqlite3.connect(f"file:{ledger.resolve()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in connection.execute(query)]
        finally:
            connection.close()

    def test_full_ordered_lifecycle_uses_supported_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            status = fixture["status"]
            self.assertEqual("disarmed", status["campaign"]["state"])
            self.assertEqual({"planned": 4}, status["chunks"])
            self.assertEqual({"planned": 6}, status["jobs"])

            with self.assertRaisesRegex(ValueError, "predecessor"):
                begin_canary_chunk(Path(fixture["ledger"]), "canary-beta-0001")
            ordinal = self._complete_canaries_and_qualify(fixture)
            with self.assertRaisesRegex(ValueError, "armed"):
                begin_production_chunk(Path(fixture["ledger"]), "production-alpha-0001")
            self._arm(fixture)
            begin_production_chunk(Path(fixture["ledger"]), "production-alpha-0001")
            ordinal = self._complete_running_chunk(
                fixture, "production-alpha-0001", ordinal
            )
            begin_production_chunk(Path(fixture["ledger"]), "production-beta-0001")
            self._complete_running_chunk(fixture, "production-beta-0001", ordinal)
            complete_campaign(Path(fixture["ledger"]))

            status = ledger_status(Path(fixture["ledger"]))
            self.assertEqual("complete", status["campaign"]["state"])
            self.assertEqual({"complete": 4}, status["chunks"])
            self.assertEqual({"complete": 6}, status["jobs"])
            self.assertEqual(6, status["vectors"]["occurrences"])
            self.assertEqual([], status["running_chunks"])
            self.assertIsNone(status["next_chunk"])
            event_types = [
                row["event_type"]
                for row in self._read_rows(
                    Path(fixture["ledger"]),
                    "SELECT event_type FROM event ORDER BY event_id",
                )
            ]
            self.assertEqual("ledger-initialized", event_types[0])
            self.assertEqual("campaign-completed", event_types[-1])

    def test_failure_stops_rolling_claims_and_blocks_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            first = claim_next_job(ledger, "canary-alpha-0001")
            self.assertEqual("cell-a1", first["source_cell_id"])
            self.assertEqual(
                "failed",
                finish_job(
                    ledger,
                    "cell-a1",
                    output_path=None,
                    result_sha256=None,
                    semantic_sha256=None,
                    bundle_sha256=None,
                    error="reconciliation failed",
                ),
            )
            with self.assertRaisesRegex(ValueError, "claims stopped"):
                claim_next_job(ledger, "canary-alpha-0001")
            self.assertEqual(
                "failed", finish_chunk(ledger, "canary-alpha-0001", "d" * 64)
            )
            status = ledger_status(ledger)
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual({"failed": 1, "planned": 5}, status["jobs"])
            self.assertEqual([], status["running_chunks"])
            with self.assertRaisesRegex(ValueError, "terminal"):
                mark_blocked(ledger, "second blocker")

    def test_abort_chunk_fails_only_running_jobs_and_blocks_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            claimed = claim_next_job(ledger, "canary-alpha-0001")
            self.assertEqual("cell-a1", claimed["source_cell_id"])

            result = abort_chunk(
                ledger,
                "canary-alpha-0001",
                "capture process exited before receipt",
                receipt_sha256="9" * 64,
            )
            self.assertEqual("failed", result["state"])
            self.assertEqual(1, result["failed_running_jobs"])
            self.assertEqual("9" * 64, result["receipt_sha256"])
            status = ledger_status(ledger)
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual([], status["running_chunks"])
            self.assertEqual({"failed": 1, "planned": 5}, status["jobs"])
            jobs = self._read_rows(
                ledger,
                "SELECT source_cell_id,state,error FROM job "
                "WHERE chunk_id='canary-alpha-0001' ORDER BY ordinal",
            )
            self.assertEqual("failed", jobs[0]["state"])
            self.assertEqual("capture process exited before receipt", jobs[0]["error"])
            self.assertEqual("planned", jobs[1]["state"])
            events = [
                row["event_type"]
                for row in self._read_rows(
                    ledger,
                    "SELECT event_type FROM event ORDER BY event_id",
                )
            ]
            self.assertEqual(
                ["job-aborted", "chunk-aborted", "campaign-blocked"],
                events[-3:],
            )
            with self.assertRaisesRegex(ValueError, "not running"):
                abort_chunk(ledger, "canary-alpha-0001", "second abort")

    def test_canary_completion_and_qualification_are_atomic_and_reconcilable(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            for ordinal in (1, 2):
                job = claim_next_job(ledger, "canary-alpha-0001")
                self._finish_success(fixture, job, ordinal)

            self.assertEqual(
                "complete",
                finish_canary_and_record_qualification(
                    ledger,
                    "canary-alpha-0001",
                    "alpha",
                    "c10-alpha",
                    "c" * 64,
                    "d" * 64,
                ),
            )
            observed = chunk_status(ledger, "canary-alpha-0001")
            self.assertEqual(
                "fidb-bsim-c10-work-ledger-chunk-status/v1",
                observed["schema_version"],
            )
            self.assertEqual("complete", observed["chunk"]["state"])
            self.assertEqual("c" * 64, observed["chunk"]["receipt_sha256"])
            self.assertEqual({"complete": 2}, observed["jobs"])
            self.assertEqual(
                ["cell-a1", "cell-a2"],
                [row["source_cell_id"] for row in observed["job_records"]],
            )
            self.assertTrue(
                all(row["state"] == "complete" for row in observed["job_records"])
            )
            self.assertEqual("qualified", observed["qualification"]["state"])
            self.assertEqual("d" * 64, observed["qualification"]["receipt_sha256"])

            # An exact retry is the crash-after-commit reconciliation path.
            self.assertEqual(
                "complete",
                finish_canary_and_record_qualification(
                    ledger,
                    "canary-alpha-0001",
                    "alpha",
                    "c10-alpha",
                    "c" * 64,
                    "d" * 64,
                ),
            )
            with self.assertRaisesRegex(ValueError, "different receipt"):
                finish_canary_and_record_qualification(
                    ledger,
                    "canary-alpha-0001",
                    "alpha",
                    "c10-alpha",
                    "c" * 64,
                    "e" * 64,
                )

        # Reconcile the historical split state: durable chunk completion was
        # committed but qualification was not.
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            ordinal = self._complete_running_chunk(fixture, "canary-alpha-0001", 1)
            self.assertEqual(3, ordinal)
            self.assertEqual(
                "complete",
                finish_canary_and_record_qualification(
                    ledger,
                    "canary-alpha-0001",
                    "alpha",
                    "c10-alpha",
                    "c" * 64,
                    "d" * 64,
                ),
            )
            self.assertEqual(
                "qualified",
                chunk_status(ledger, "canary-alpha-0001")["qualification"]["state"],
            )

    def test_vector_index_allows_exact_reuse_and_rolls_back_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            first = claim_next_job(ledger, "canary-alpha-0001")
            self._finish_success(
                fixture,
                first,
                1,
                vector_hash64="0000000000000001",
                vector_sha256="a" * 64,
            )
            second = claim_next_job(ledger, "canary-alpha-0001")
            same = self._write_vector_index(
                fixture,
                "cell-a2",
                vector_hash64="0000000000000001",
                vector_sha256="a" * 64,
            )
            admit_vector_index(
                ledger,
                "cell-a2",
                same,
                expected_sha256=sha256_file(same),
                expected_count=1,
            )
            finish_job(
                ledger,
                "cell-a2",
                output_path=str(same.parent.parent),
                result_sha256="1" * 64,
                semantic_sha256="2" * 64,
                bundle_sha256="3" * 64,
                error=None,
            )
            self.assertEqual(
                "complete", finish_chunk(ledger, "canary-alpha-0001", "e" * 64)
            )
            status = ledger_status(ledger)
            self.assertEqual({"mappings": 1, "occurrences": 2}, status["vectors"])

        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            first = claim_next_job(ledger, "canary-alpha-0001")
            self._finish_success(
                fixture,
                first,
                1,
                vector_hash64="0000000000000001",
                vector_sha256="a" * 64,
            )
            second = claim_next_job(ledger, "canary-alpha-0001")
            self.assertEqual("cell-a2", second["source_cell_id"])
            conflict = self._write_vector_index(
                fixture,
                "cell-a2",
                vector_hash64="0000000000000001",
                vector_sha256="b" * 64,
            )
            with self.assertRaisesRegex(ValueError, "different full-vector"):
                admit_vector_index(
                    ledger,
                    "cell-a2",
                    conflict,
                    expected_sha256=sha256_file(conflict),
                    expected_count=1,
                )
            status = ledger_status(ledger)
            self.assertEqual({"mappings": 1, "occurrences": 1}, status["vectors"])
            job = self._read_rows(
                ledger,
                "SELECT state,vector_index_sha256 FROM job "
                "WHERE source_cell_id='cell-a2'",
            )[0]
            self.assertEqual("running", job["state"])
            self.assertIsNone(job["vector_index_sha256"])

    def test_arming_requires_every_qualification_and_supports_safe_disarm(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            ordinal = self._complete_running_chunk(fixture, "canary-alpha-0001", 1)
            record_qualification(ledger, "alpha", "c10-alpha", "a" * 64)
            with self.assertRaisesRegex(ValueError, "not all workload strata"):
                self._arm(fixture)
            begin_canary_chunk(ledger, "canary-beta-0001")
            self._complete_running_chunk(fixture, "canary-beta-0001", ordinal)
            record_qualification(ledger, "beta", "c10-beta", "b" * 64)
            self._arm(fixture)
            disarm_campaign(ledger, "operator review")
            self.assertEqual("disarmed", ledger_status(ledger)["campaign"]["state"])
            mark_blocked(ledger, "preflight authority changed")
            status = ledger_status(ledger)
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual(
                "preflight authority changed", status["campaign"]["block_reason"]
            )

    def test_arming_rejects_a_stale_status_digest_inside_transition(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            ledger = Path(fixture["ledger"])
            begin_canary_chunk(ledger, "canary-alpha-0001")
            ordinal = self._complete_running_chunk(fixture, "canary-alpha-0001", 1)
            record_qualification(ledger, "alpha", "c10-alpha", "a" * 64)
            stale = ledger_status(ledger)
            begin_canary_chunk(ledger, "canary-beta-0001")
            self._complete_running_chunk(fixture, "canary-beta-0001", ordinal)
            record_qualification(ledger, "beta", "c10-beta", "b" * 64)
            campaign = ledger_status(ledger)["campaign"]
            with self.assertRaisesRegex(ValueError, "changed after the preflight"):
                arm_campaign(
                    ledger,
                    expected_plan_sha256=campaign["plan_sha256"],
                    expected_manifest_sha256=campaign["manifest_sha256"],
                    expected_selected_population_sha256=campaign[
                        "selected_population_sha256"
                    ],
                    expected_dispatch_sha256=campaign["dispatch_sha256"],
                    expected_library_count=2,
                    expected_job_count=6,
                    expected_chunk_count=4,
                    expected_status_sha256=status_sha256(stale),
                    preflight_receipt_sha256="f" * 64,
                )
            self.assertEqual("disarmed", ledger_status(ledger)["campaign"]["state"])

    def test_initialization_rejects_reuse_stale_dispatch_and_mixed_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            with self.assertRaisesRegex(ValueError, "already exists"):
                initialize_ledger(
                    Path(fixture["ledger"]),
                    Path(fixture["schema"]),
                    Path(fixture["manifest"]),
                    Path(fixture["plan"]),
                    CAMPAIGN_ID,
                )

        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), stale_dispatch=True, initialize=False
            )
            with self.assertRaisesRegex(ValueError, "dispatch authority digest"):
                initialize_ledger(
                    Path(fixture["ledger"]),
                    Path(fixture["schema"]),
                    Path(fixture["manifest"]),
                    Path(fixture["plan"]),
                    CAMPAIGN_ID,
                )
            self.assertFalse(Path(fixture["ledger"]).exists())

        def mix_chunk(manifest):
            manifest["chunks"]["canary_chunks"][0]["library_id"] = "beta"
            manifest["chunks"]["canary_chunks"][0]["workload_stratum_id"] = "c10-beta"

        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), manifest_mutator=mix_chunk, initialize=False
            )
            with self.assertRaisesRegex(ValueError, "not homogeneous"):
                initialize_ledger(
                    Path(fixture["ledger"]),
                    Path(fixture["schema"]),
                    Path(fixture["manifest"]),
                    Path(fixture["plan"]),
                    CAMPAIGN_ID,
                )


if __name__ == "__main__":
    unittest.main()
