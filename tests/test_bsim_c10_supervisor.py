from __future__ import annotations

import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Mapping
import unittest
from unittest import mock

from scripts import supervise_bsim_c10 as supervisor_module

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 12, 6, 50, tzinfo=UTC)
CAMPAIGN_ID = "c10-supervisor-test"
SELECTED_SHA = "a" * 64


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _reference(root: Path, path: Path) -> dict[str, object]:
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": supervisor_module.sha256_file(path),
        "bytes": path.stat().st_size,
    }


def _path_sha(root: Path, path: Path) -> dict[str, object]:
    reference = _reference(root, path)
    return {"path": reference["path"], "sha256": reference["sha256"]}


def build_fixture(
    root: Path,
    *,
    qualification_only: bool = False,
    continuation_tail: bool = False,
    production_subset: bool = False,
) -> supervisor_module.Authority:
    (root / "bsim").mkdir(parents=True)
    runtime = root / "var/fidb-bsim/c10-supervisor-test"
    report = root / "var/fidb-bsim/scheduled-c10-20261012"
    runtime.mkdir(parents=True)

    source = root / "sources/c-top10-v1.toml"
    _write(source, 'schema_version = "fixture/v1"\n')
    source_authority = root / "export/c53.toml"
    safeguard = root / "artifacts/c53-receipt.json"
    historical = root / "artifacts/c53-ledger.sqlite3"
    live_c53 = root / "var/fidb-bsim/c53-bsim-backfill-v1.sqlite3"
    main_fid = root / "var/fidb-coordinator/ledger.sqlite3"
    _write(source_authority, "fixture c53 authority\n")
    _write(safeguard, "{}\n")
    _write(historical, "historical-ledger\n")
    _write(live_c53, "live-c53-ledger\n")
    _write(main_fid, "main-fid-ledger\n")
    dispatch = root / "bsim/workload-dispatch-c10.toml"
    _write(dispatch, 'schema_version = "fidb-bsim-workload-dispatch/v1"\n')

    code_paths = {
        "campaign_supervisor": "scripts/supervise_bsim_c10.py",
        "work_runner": "scripts/bsim_c10_work.py",
        "work_module": "src/fidb_poc/bsim_c10_work.py",
        "work_ledger_schema": "bsim/work-ledger-v2.sql",
        "hardware_worker_resolver": "scripts/resolve_bsim_c10_workers.py",
        "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
        "preflight_runner": "scripts/preflight_bsim_c10.py",
        "preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
        "capture_driver": "scripts/capture_bsim_project.py",
    }
    for key, spelling in code_paths.items():
        destination = root / spelling
        destination.parent.mkdir(parents=True, exist_ok=True)
        if key in {
            "campaign_supervisor",
            "work_runner",
            "work_module",
            "hardware_worker_module",
            "preflight_module",
        }:
            shutil.copy2(REPOSITORY_ROOT / spelling, destination)
        elif key == "work_ledger_schema":
            shutil.copy2(REPOSITORY_ROOT / spelling, destination)
        else:
            _write(destination, f"# fixture {key}\n")

    plan = root / "bsim/backfill-c10-v1.toml"
    plan_lines = [
        f'schema_version = "{supervisor_module.PLAN_SCHEMA}"',
        f'id = "{CAMPAIGN_ID}"',
        'state = "approved-disarmed"',
        "portable_signatures_only = true",
        "postgresql_materialization = false",
        "",
        "[selection]",
        'ordered_libraries = ["openssl", "sqlite", "xz", "zstd", "pcre2", "lz4", "gettext", "nghttp2", "readline", "gmp"]',
        "expected_libraries = 10",
        "expected_exact_cells = 2220",
        "expected_cells_per_library = 222",
        'source_authority = "sources/c-top10-v1.toml"',
        f'source_authority_sha256 = "{supervisor_module.sha256_file(source)}"',
        "",
        "[source_population]",
        'authority = "export/c53.toml"',
        f'authority_sha256 = "{supervisor_module.sha256_file(source_authority)}"',
        'safeguard_receipt = "artifacts/c53-receipt.json"',
        f'safeguard_receipt_sha256 = "{supervisor_module.sha256_file(safeguard)}"',
        'ledger_snapshot = "artifacts/c53-ledger.sqlite3"',
        f'ledger_snapshot_sha256 = "{supervisor_module.sha256_file(historical)}"',
        "",
        "[dispatch]",
        'path = "bsim/workload-dispatch-c10.toml"',
        f'sha256 = "{supervisor_module.sha256_file(dispatch)}"',
        "",
        "[execution]",
        "hard_max_workers = 10",
        "production_workers = 10",
        "outer_cell_timeout_seconds = 7200",
        "resolver_timeout_seconds = 60",
        "supervisor_chunk_timeout_seconds = 7500",
        "termination_grace_seconds = 30",
        "max_active_chunks = 1",
        "stop_on_first_failure = true",
        'historical_c53_work_ledger = "var/fidb-bsim/c53-bsim-backfill-v1.sqlite3"',
        f'historical_c53_work_ledger_sha256 = "{supervisor_module.sha256_file(live_c53)}"',
        'historical_c53_campaign_id = "c53-bsim-backfill-v1"',
        f'historical_c53_expected_plan_digest = "{"4" * 64}"',
        f'historical_c53_expected_manifest_digest = "{"5" * 64}"',
        f'historical_c53_expected_source_population_digest = "{"6" * 64}"',
        'main_fid_work_ledger = "var/fidb-coordinator/ledger.sqlite3"',
    ]
    for key, spelling in code_paths.items():
        plan_lines.extend(
            [
                f'{key} = "{spelling}"',
                f'{key}_sha256 = "{supervisor_module.sha256_file(root / spelling)}"',
            ]
        )
    plan_lines.extend(
        [
            "",
            "[outputs]",
            'runtime_root = "var/fidb-bsim/c10-supervisor-test"',
            'work_ledger = "var/fidb-bsim/c10-supervisor-test/work-ledger.sqlite3"',
            'materialized_manifest = "var/fidb-bsim/c10-supervisor-test/materialized-plan.json"',
            'canary_root = "var/fidb-bsim/c10-supervisor-test/canaries"',
            'production_root = "var/fidb-bsim/c10-supervisor-test/production"',
            'qualification_root = "var/fidb-bsim/c10-supervisor-test/qualifications"',
            'worker_resolution_root = "var/fidb-bsim/c10-supervisor-test/worker-resolutions"',
            'receipt_root = "var/fidb-bsim/c10-supervisor-test/receipts"',
            'report_root = "var/fidb-bsim/scheduled-c10-20261012"',
            "",
            "[catalogue]",
            'live_backend = "disabled-portable-signatures-only"',
            'live_materialization_state = "not-authorized"',
        ]
    )
    _write(plan, "\n".join(plan_lines) + "\n")
    if qualification_only:
        rendered = plan.read_text(encoding="utf-8")
        execution = rendered.split("[execution]\n", 1)[1].split("\n[outputs]\n", 1)[0]
        _write(plan, f"{rendered}\n[qualification_execution]\n{execution}\n")

    libraries = []
    work_items = []
    canaries = []
    production = []
    canary_ids = []
    production_ids = []
    for rank, library in enumerate(supervisor_module.EXPECTED_LIBRARY_ORDER, start=1):
        version = f"{rank}.0"
        stratum = f"c10-{library}"
        libraries.append(
            {
                "library_rank": rank,
                "library_id": library,
                "library_version": version,
                "workload_stratum_id": stratum,
                "cell_count": 222,
            }
        )
        source_ids = []
        for ordinal in range(1, 223):
            source_id = f"cell-{rank:02d}-{ordinal:03d}"
            source_ids.append(source_id)
            work_items.append(
                {
                    "source_cell_id": source_id,
                    "exact_identity": f"{library}@{version}:route:{ordinal:03d}",
                    "library_id": library,
                    "library_version": version,
                    "workload_stratum_id": stratum,
                    "program_count": rank,
                    "resolved_cell_sha256": "7" * 64,
                    "pipeline_manifest": {"sha256": "8" * 64},
                    "cell_seal_sha256": "9" * 64,
                    "project_tree_snapshot": {
                        "schema_version": "fidb-bsim-project-tree-sha256/v1",
                        "sha256": "a" * 64,
                        "files": 1,
                        "directories": 1,
                        "bytes": 1,
                    },
                }
            )
        canary_id = f"canary-{rank:02d}-{library}"
        production_id = f"production-{rank:02d}-{library}"
        canary_ids.append(canary_id)
        production_ids.append(production_id)
        canaries.append(
            {
                "chunk_id": canary_id,
                "kind": "canary",
                "library_rank": rank,
                "library_id": library,
                "library_version": version,
                "workload_stratum_id": stratum,
                "cell_count": 1,
                "program_count_min": rank,
                "program_count_max": rank,
                "requires_h2_round_trip": True,
                "source_cell_ids": source_ids[:1],
            }
        )
        production.append(
            {
                "chunk_id": production_id,
                "kind": "production",
                "library_rank": rank,
                "library_id": library,
                "library_version": version,
                "workload_stratum_id": stratum,
                "cell_count": 221,
                "program_count_min": rank,
                "program_count_max": rank,
                "requires_h2_round_trip": False,
                "source_cell_ids": source_ids[1:],
            }
        )
    continuation = None
    if continuation_tail:
        tail = list(production[0]["source_cell_ids"][:100])
        production = [
            {**production[0], "cell_count": len(tail), "source_cell_ids": tail}
        ]
        production_ids = [str(production[0]["chunk_id"])]
        continuation = {
            "schema_version": "fidb-bsim-successor-continuation/v1",
            "selected_cells": len(tail),
            "source_cell_ids": tail,
        }
    if production_subset:
        canaries = canaries[1:]
        production = production[1:]
        canary_ids = canary_ids[1:]
        production_ids = production_ids[1:]
    order = [*canary_ids, *production_ids]
    manifest = {
        "schema_version": supervisor_module.MANIFEST_SCHEMA,
        "state": "materialized-disarmed",
        "campaign_id": CAMPAIGN_ID,
        "plan": {
            "path": plan.relative_to(root).as_posix(),
            "sha256": supervisor_module.sha256_file(plan),
        },
        "dispatch": _reference(root, dispatch),
        "selection": {
            "selected_population_sha256": SELECTED_SHA,
            "ordered_libraries": [
                {"id": row["library_id"], "version": row["library_version"]}
                for row in libraries
            ],
        },
        "selected_population_sha256": SELECTED_SHA,
        "execution": {
            "campaign_root": runtime.relative_to(root).as_posix(),
            "output_root": runtime.relative_to(root).as_posix(),
            "work_ledger": (runtime / "work-ledger.sqlite3")
            .relative_to(root)
            .as_posix(),
        },
        "libraries": libraries,
        "counts": {
            "libraries": 10,
            "work_items": 2220,
            "canary_chunks": len(canaries),
            "production_chunks": len(production),
            "chunks": len(canaries) + len(production),
        },
        "chunks": {
            "canary_chunks": canaries,
            "production_chunks": production,
        },
        "explicit_chunk_order": order,
        "supervisor_order": order,
        "work_items": work_items,
    }
    if production_subset:
        manifest["production_scope"] = {
            "schema_version": "fidb-bsim-production-scope/v1",
            "mode": "ordered-library-subset",
            "selected_libraries": list(supervisor_module.EXPECTED_LIBRARY_ORDER[1:]),
            "excluded_libraries": [supervisor_module.EXPECTED_LIBRARY_ORDER[0]],
            "production_cells": 9 * 222,
        }
    if continuation is not None:
        manifest["continuation"] = continuation
    manifest_path = runtime / "materialized-plan.json"
    _write(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return supervisor_module.load_authority(root, plan, manifest_path)


class FakeWork:
    def __init__(self, authority: supervisor_module.Authority):
        self.authority = authority
        self.state = "disarmed"
        self.index = 0
        self.next_override: str | None = None
        self.complete_override: int | None = None
        self.running: list[str] = []
        self.running_complete: set[str] = set()
        self.qualification_shas: dict[str, str] = {}
        self.chunk_receipts: dict[str, str] = {}
        self.abort_receipts: list[str] = []
        self.job_record_overrides: dict[str, dict[str, object]] = {}
        self.preflight_sha: str | None = None
        authority.ledger.write_bytes(b"fixture-ledger\n")

    def _completed_cells(self) -> int:
        return sum(
            int(self.authority.chunks[chunk_id]["cell_count"])
            for chunk_id in self.authority.order[: self.index]
        )

    def ledger_status(self, ledger: Path) -> dict[str, object]:
        assert ledger == self.authority.ledger
        completed_chunks = (
            self.complete_override if self.complete_override is not None else self.index
        )
        next_id = (
            self.next_override
            if self.next_override is not None
            else (
                self.authority.order[self.index]
                if self.index < len(self.authority.order)
                else None
            )
        )
        chunk_counts: dict[str, int] = {}
        if completed_chunks:
            chunk_counts["complete"] = completed_chunks
        if self.index < len(self.authority.order):
            chunk_counts["planned"] = len(self.authority.order) - self.index
        jobs_complete = self._completed_cells()
        jobs: dict[str, int] = {}
        if jobs_complete:
            jobs["complete"] = jobs_complete
        if jobs_complete < 2220:
            jobs["planned"] = 2220 - jobs_complete
        qualifications = []
        for library in self.authority.manifest["libraries"]:
            stratum = library["workload_stratum_id"]
            digest = self.qualification_shas.get(stratum)
            qualifications.append(
                {
                    "library_id": library["library_id"],
                    "workload_stratum_id": stratum,
                    "library_ordinal": library["library_rank"],
                    "expected_jobs": 222,
                    "state": "qualified" if digest else "pending",
                    "receipt_sha256": digest,
                }
            )
        return {
            "schema_version": supervisor_module.LEDGER_STATUS_SCHEMA,
            "campaign": {
                "campaign_id": self.authority.campaign_id,
                "plan_path": str(self.authority.plan_path),
                "plan_sha256": self.authority.plan_sha256,
                "manifest_path": str(self.authority.manifest_path),
                "manifest_sha256": self.authority.manifest_sha256,
                "selected_population_sha256": self.authority.selected_population_sha256,
                "dispatch_path": str(self.authority.dispatch_path),
                "dispatch_sha256": self.authority.dispatch_sha256,
                "work_ledger_path": str(self.authority.ledger),
                "expected_libraries": 10,
                "expected_jobs": 2220,
                "expected_canary_chunks": 10,
                "expected_production_chunks": 10,
                "expected_chunks": 20,
                "state": self.state,
                "preflight_receipt_sha256": self.preflight_sha,
            },
            "chunks": chunk_counts,
            "jobs": jobs,
            "qualifications": qualifications,
            "running_chunks": list(self.running),
            "next_chunk": (
                {
                    "chunk_id": next_id,
                    "kind": self.authority.chunks[next_id]["kind"],
                    "library_id": self.authority.chunks[next_id]["library_id"],
                    "workload_stratum_id": self.authority.chunks[next_id][
                        "workload_stratum_id"
                    ],
                    "state": "planned",
                }
                if next_id is not None
                else None
            ),
            "vectors": {"mappings": 0, "occurrences": 0},
            "events": self.index + 1,
        }

    def complete_next(self) -> None:
        chunk_id = self.authority.order[self.index]
        receipt = self.authority.receipt_root / "chunks" / f"{chunk_id}.json"
        supervisor_module.write_json_create_only_atomic(
            receipt,
            {
                "schema_version": "fidb-bsim-c10-chunk-receipt/v1",
                "status": "pass",
                "chunk_id": chunk_id,
            },
        )
        self.chunk_receipts[chunk_id] = supervisor_module.sha256_file(receipt)
        self.index += 1

    def chunk_status(self, ledger: Path, chunk_id: str) -> dict[str, object]:
        assert ledger == self.authority.ledger
        ordinal = self.authority.order.index(chunk_id)
        chunk = self.authority.chunks[chunk_id]
        complete = ordinal < self.index
        running = chunk_id in self.running
        qualification = next(
            row
            for row in self.ledger_status(ledger)["qualifications"]
            if row["library_id"] == chunk["library_id"]
            and row["workload_stratum_id"] == chunk["workload_stratum_id"]
        )
        receipt_path = self.authority.receipt_root / "chunks" / f"{chunk_id}.json"
        receipt_results: dict[str, Mapping[str, object]] = {}
        if receipt_path.is_file():
            document = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt_results = {
                row["source_cell_id"]: row
                for row in document.get("results", [])
                if isinstance(row, dict) and "source_cell_id" in row
            }
        manifest_items = {
            row["source_cell_id"]: row for row in self.authority.manifest["work_items"]
        }
        job_records = []
        for ordinal, source_id in enumerate(chunk["source_cell_ids"], start=1):
            result = receipt_results.get(source_id)
            vector = result.get("vector_index", {}) if result else {}
            capture = result.get("capture_result", {}) if result else {}
            completed = complete or chunk_id in self.running_complete
            record = {
                "source_cell_id": source_id,
                "chunk_id": chunk_id,
                "ordinal": ordinal,
                "exact_identity": manifest_items[source_id]["exact_identity"],
                "library_id": chunk["library_id"],
                "workload_stratum_id": chunk["workload_stratum_id"],
                "state": "complete" if completed else "planned",
                "attempt_count": 1 if completed else 0,
                "output_path": result.get("output_path") if result else None,
                "result_sha256": capture.get("sha256"),
                "semantic_sha256": result.get("semantic_sha256") if result else None,
                "bundle_sha256": result.get("bundle_sha256") if result else None,
                "vector_index_path": vector.get("path"),
                "vector_index_sha256": vector.get("sha256"),
                "vector_index_count": vector.get("record_count"),
                "vector_index_admitted_at": NOW.isoformat() if completed else None,
                "error": None,
                "started_at": NOW.isoformat() if completed else None,
                "completed_at": NOW.isoformat() if completed else None,
            }
            record.update(self.job_record_overrides.get(source_id, {}))
            job_records.append(record)
        return {
            "schema_version": supervisor_module.CHUNK_STATUS_SCHEMA,
            "chunk": {
                "chunk_id": chunk_id,
                "kind": chunk["kind"],
                "library_id": chunk["library_id"],
                "workload_stratum_id": chunk["workload_stratum_id"],
                "cell_count": chunk["cell_count"],
                "state": (
                    "complete" if complete else "running" if running else "planned"
                ),
                "receipt_sha256": self.chunk_receipts.get(chunk_id),
            },
            "jobs": (
                {"complete": chunk["cell_count"]}
                if complete or chunk_id in self.running_complete
                else (
                    {"running": 1, "planned": chunk["cell_count"] - 1}
                    if running
                    else {"planned": chunk["cell_count"]}
                )
            ),
            "job_records": job_records,
            "qualification": qualification,
        }

    def qualify(self, chunk: Mapping[str, object], digest: str) -> None:
        self.qualification_shas[str(chunk["workload_stratum_id"])] = digest

    def arm_campaign(self, ledger: Path, **arguments) -> None:
        assert ledger == self.authority.ledger
        assert self.state == "disarmed"
        assert arguments[
            "expected_status_sha256"
        ] == supervisor_module.canonical_document_sha256(self.ledger_status(ledger))
        self.state = "armed"
        self.preflight_sha = arguments["preflight_receipt_sha256"]

    def disarm_campaign(self, ledger: Path, reason: str) -> None:
        assert ledger == self.authority.ledger
        assert reason
        self.state = "disarmed"

    def mark_blocked(self, ledger: Path, reason: str) -> None:
        assert ledger == self.authority.ledger
        assert reason
        self.state = "blocked"

    def finish_chunk(self, ledger: Path, chunk_id: str, receipt_sha256: str) -> str:
        assert ledger == self.authority.ledger
        assert self.running == [chunk_id]
        assert chunk_id in self.running_complete
        assert self.authority.order[self.index] == chunk_id
        self.chunk_receipts[chunk_id] = receipt_sha256
        self.running.clear()
        self.running_complete.discard(chunk_id)
        self.index += 1
        return "complete"

    def finish_canary_and_record_qualification(
        self,
        ledger: Path,
        chunk_id: str,
        library_id: str,
        workload_stratum_id: str,
        chunk_receipt_sha256: str,
        qualification_receipt_sha256: str,
    ) -> str:
        chunk = self.authority.chunks[chunk_id]
        assert chunk["library_id"] == library_id
        assert chunk["workload_stratum_id"] == workload_stratum_id
        result = self.finish_chunk(ledger, chunk_id, chunk_receipt_sha256)
        self.qualification_shas[workload_stratum_id] = qualification_receipt_sha256
        return result

    def abort_chunk(
        self,
        ledger: Path,
        chunk_id: str,
        reason: str,
        *,
        receipt_sha256: str | None = None,
    ) -> dict[str, object]:
        assert ledger == self.authority.ledger
        assert chunk_id in self.running and reason and receipt_sha256
        self.abort_receipts.append(receipt_sha256)
        self.chunk_receipts[chunk_id] = receipt_sha256
        self.running.clear()
        self.state = "blocked"
        return {
            "chunk_id": chunk_id,
            "state": "failed",
            "receipt_sha256": receipt_sha256,
        }

    def complete_campaign(self, ledger: Path) -> None:
        assert ledger == self.authority.ledger
        assert self.state == "armed" and self.index == len(self.authority.order)
        self.state = "complete"


def write_qualification(
    authority: supervisor_module.Authority,
    fake: FakeWork,
    chunk: Mapping[str, object],
) -> Path:
    path = authority.qualification_root / f"{chunk['workload_stratum_id']}.json"
    document = {
        "schema_version": "fidb-bsim-c10-stratum-qualification/v1",
        "status": "pass",
        "library_id": chunk["library_id"],
        "library_version": chunk["library_version"],
        "workload_stratum_id": chunk["workload_stratum_id"],
    }
    supervisor_module.write_json_create_only_atomic(path, document)
    fake.qualify(chunk, supervisor_module.sha256_file(path))
    return path


def qualify_all(authority: supervisor_module.Authority, fake: FakeWork) -> None:
    fake.index = len(authority.canary_order)
    for chunk_id in authority.canary_order:
        write_qualification(authority, fake, authority.chunks[chunk_id])


def resolution_document(
    authority: supervisor_module.Authority,
    chunk: Mapping[str, object],
    qualification: Path | None,
) -> dict[str, object]:
    return {
        "schema_version": supervisor_module.RESOLUTION_SCHEMA,
        "status": "pass",
        "created_at": NOW.isoformat(),
        "valid_until": (NOW + timedelta(seconds=300)).isoformat(),
        "plan": _reference(authority.project_root, authority.plan_path),
        "manifest": _reference(authority.project_root, authority.manifest_path),
        "dispatch": _reference(authority.project_root, authority.dispatch_path),
        "qualification": (
            _reference(authority.project_root, qualification)
            if qualification is not None
            else None
        ),
        "chunk": {
            "chunk_id": chunk["chunk_id"],
            "kind": chunk["kind"],
            "cell_count": chunk["cell_count"],
            "library_id": chunk["library_id"],
            "library_version": chunk["library_version"],
            "workload_stratum_id": chunk["workload_stratum_id"],
            "program_count_minimum": chunk["program_count_min"],
            "program_count_maximum": chunk["program_count_max"],
            "source_cell_ids": chunk["source_cell_ids"],
            "canonical_sha256": supervisor_module.canonical_sha256(chunk),
            "source_cell_list_sha256": supervisor_module.source_cell_list_sha256(
                chunk["source_cell_ids"]
            ),
        },
        "stratum": {
            "id": chunk["workload_stratum_id"],
            "library_id": chunk["library_id"],
            "library_version": chunk["library_version"],
        },
        "resolved_workers": 1 if chunk["kind"] == "canary" else 10,
        "live_snapshot": {"cpu_temperature_c": 55.0},
        "blockers": [],
    }


def write_reconciliation_evidence(
    authority: supervisor_module.Authority,
    chunk: Mapping[str, object],
    *,
    invalid_capture: bool = False,
    invalid_qualification: bool = False,
) -> dict[str, object]:
    chunk_id = str(chunk["chunk_id"])
    qualification_path = (
        authority.qualification_root / f"{chunk['workload_stratum_id']}.json"
        if chunk["kind"] == "production"
        else None
    )
    resolution_path = authority.resolution_root / f"reconcile-{chunk_id}.json"
    resolution = resolution_document(authority, chunk, qualification_path)
    supervisor_module.write_json_create_only_atomic(resolution_path, resolution)
    resolution_reference = _reference(authority.project_root, resolution_path)

    chunk_parent = (
        authority.project_root / authority.plan["outputs"]["canary_root"]
        if chunk["kind"] == "canary"
        else authority.production_root
    )
    work_items = {
        row["source_cell_id"]: row for row in authority.manifest["work_items"]
    }
    results = []
    for ordinal, source_id in enumerate(chunk["source_cell_ids"], start=1):
        item = work_items[source_id]
        suffix = hashlib.sha256(source_id.encode()).hexdigest()[:12]
        output = chunk_parent / chunk_id / "cells" / f"cell-{ordinal:04d}-{suffix}"
        log = chunk_parent / chunk_id / "logs" / f"cell-{ordinal:04d}-{suffix}.log"
        vector = output / "evidence/vector-index.bin"
        bundle = output / "objects/bsim-signatures.tar.zst"
        pre_cleanup = output / "evidence/capture-pass-before-cleanup.json"
        capture_path = output / "capture-result.json"
        _write(vector, f"vector {source_id}\n")
        _write(bundle, f"bundle {source_id}\n")
        _write(pre_cleanup, "{}\n")
        _write(log, f"capture log {source_id}\n")
        semantic = hashlib.sha256(f"semantic:{source_id}".encode()).hexdigest()
        if invalid_capture and ordinal == 1:
            semantic_in_capture = "f" * 64
        else:
            semantic_in_capture = semantic
        h2 = (
            {
                "status": "pass",
                "semantic_sha256": semantic,
                "program_count": item["program_count"],
                "signature_count": item["program_count"],
                "omitted_function_count": 0,
            }
            if chunk["kind"] == "canary"
            else None
        )
        capture = {
            "schema_version": supervisor_module.runner_processes.CAPTURE_SCHEMA,
            "status": "pass",
            "plan": _reference(authority.project_root, authority.plan_path),
            "source_cell": {
                "source_cell_id": source_id,
                "exact_identity": item["exact_identity"],
                "library_id": item["library_id"],
                "library_version": item["library_version"],
                "resolved_cell_sha256": item["resolved_cell_sha256"],
                "pipeline_manifest_sha256": item["pipeline_manifest"]["sha256"],
                "cell_seal": {"sha256": item["cell_seal_sha256"]},
            },
            "source": {
                "project_tree": item["project_tree_snapshot"],
                "project_tree_final": item["project_tree_snapshot"],
            },
            "normalized": {
                "semantic_sha256": semantic_in_capture,
                "program_count": item["program_count"],
                "signature_count": item["program_count"],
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
                    "programs_vectorized": item["program_count"],
                    "programs_zero_signature": 0,
                },
            },
            "vector_index": {
                **_reference(authority.project_root, vector),
                "record_count": 1,
            },
            "bundle": {"bundle": _reference(authority.project_root, bundle)},
            "pre_cleanup_pass_receipt": _reference(authority.project_root, pre_cleanup),
            "h2_round_trip": h2,
        }
        supervisor_module.write_json_create_only_atomic(capture_path, capture)
        results.append(
            {
                "source_cell_id": source_id,
                "status": "pass",
                "output_path": output.relative_to(authority.project_root).as_posix(),
                "capture_result": _path_sha(authority.project_root, capture_path),
                "semantic_sha256": semantic,
                "bundle_sha256": supervisor_module.sha256_file(bundle),
                "vector_index": {
                    **_path_sha(authority.project_root, vector),
                    "record_count": 1,
                },
                "supervisor_log": _path_sha(authority.project_root, log),
                "h2_round_trip": h2,
            }
        )

    receipt_path = authority.receipt_root / "chunks" / f"{chunk_id}.json"
    receipt = {
        "schema_version": supervisor_module.runner_processes.CHUNK_RECEIPT_SCHEMA,
        "status": "pass",
        "plan": _reference(authority.project_root, authority.plan_path),
        "manifest": _reference(authority.project_root, authority.manifest_path),
        "dispatch": _reference(authority.project_root, authority.dispatch_path),
        "worker_resolution": resolution_reference,
        "chunk": {
            "chunk_id": chunk_id,
            "kind": chunk["kind"],
            "library_id": chunk["library_id"],
            "library_version": chunk["library_version"],
            "workload_stratum_id": chunk["workload_stratum_id"],
            "cell_count": chunk["cell_count"],
            "canonical_sha256": supervisor_module.canonical_sha256(chunk),
            "source_cell_list_sha256": supervisor_module.source_cell_list_sha256(
                chunk["source_cell_ids"]
            ),
        },
        "resolved_workers": resolution["resolved_workers"],
        "results": results,
        "unclaimed_source_cell_ids": [],
    }
    supervisor_module.write_json_create_only_atomic(receipt_path, receipt)

    if chunk["kind"] == "canary":
        result = results[0]
        common = {
            "plan": _reference(authority.project_root, authority.plan_path),
            "manifest": _reference(authority.project_root, authority.manifest_path),
            "dispatch": _reference(authority.project_root, authority.dispatch_path),
            "chunk": {
                "chunk_id": chunk_id,
                "canonical_sha256": supervisor_module.canonical_sha256(chunk),
                "source_cell_list_sha256": supervisor_module.source_cell_list_sha256(
                    chunk["source_cell_ids"]
                ),
                "receipt": _reference(authority.project_root, receipt_path),
            },
            "capture": result["capture_result"],
            "worker_resolution": resolution_reference,
            "library_id": chunk["library_id"],
            "library_version": chunk["library_version"],
            "workload_stratum_id": chunk["workload_stratum_id"],
        }
        h2_path = (
            authority.qualification_root
            / f"{chunk['workload_stratum_id']}-h2-canary-result.json"
        )
        h2_document = {
            "schema_version": supervisor_module.runner_processes.H2_RESULT_SCHEMA,
            "status": "pass",
            "completed": True,
            "h2_round_trip": True,
            **common,
            "semantic_sha256": result["semantic_sha256"],
            "h2_evidence": result["h2_round_trip"],
        }
        supervisor_module.write_json_create_only_atomic(h2_path, h2_document)
        qualification = {
            "schema_version": supervisor_module.runner_processes.QUALIFICATION_SCHEMA,
            "status": "pass",
            **common,
            "canary_result": {
                **_reference(authority.project_root, h2_path),
                "status": "pass",
                "completed": True,
                "h2_round_trip": True,
            },
        }
        if invalid_qualification:
            qualification["canary_result"]["sha256"] = "e" * 64
        supervisor_module.write_json_create_only_atomic(
            authority.qualification_root / f"{chunk['workload_stratum_id']}.json",
            qualification,
        )

    registry_path = (
        authority.report_root
        / "active-capture-registries"
        / f"reconcile-{chunk_id}.json"
    )
    supervisor_module.write_json_create_only_atomic(
        registry_path,
        {
            "schema_version": supervisor_module.runner_processes.CAPTURE_REGISTRY_SCHEMA,
            "status": "closed",
            "revision": 1,
            "plan_sha256": authority.plan_sha256,
            "manifest_sha256": authority.manifest_sha256,
            "chunk_id": chunk_id,
            "runner": {
                "pid": 99999999,
                "process_group_id": 99999999,
                "session_id": 99999999,
                "start_ticks": 1,
                "boot_id": supervisor_module.runner_processes._boot_id(),
            },
            "captures": [],
            "closed_by": "supervisor",
            "closure_reason": "fixture-proven-dead",
        },
    )
    runner_log = authority.report_root / f"runner-{chunk_id}.log"
    _write(runner_log, "fixture runner failure\n")
    return {
        "worker_resolution": resolution_reference,
        "runner_log": _reference(authority.project_root, runner_log),
        "active_capture_registry": _reference(authority.project_root, registry_path),
    }


def live_preflight_bindings(
    authority: supervisor_module.Authority, fake: FakeWork
) -> dict[str, object]:
    status = fake.ledger_status(authority.ledger)
    c53 = authority.historical_c53_ledger
    fid = authority.main_fid_ledger
    outputs = authority.plan["outputs"]
    runtime_keys = (
        "runtime_root",
        "work_ledger",
        "materialized_manifest",
        "canary_root",
        "production_root",
        "qualification_root",
        "worker_resolution_root",
        "report_root",
        "receipt_root",
    )
    return {
        "plan": _reference(authority.project_root, authority.plan_path),
        "intent": _reference(
            authority.project_root,
            authority.project_root / "sources/c-top10-v1.toml",
        ),
        "runtime_paths": {key: outputs[key] for key in runtime_keys},
        "manifest": _reference(authority.project_root, authority.manifest_path),
        "selected_population": {
            "sha256": authority.selected_population_sha256,
            "libraries": 10,
            "cells": 2220,
        },
        "dispatch": _reference(authority.project_root, authority.dispatch_path),
        "plan_pins": {
            "binding_count": len(authority.code_references),
            "bindings": [
                {
                    "name": f"execution.{key}_sha256",
                    **_reference(authority.project_root, path),
                }
                for key, (path, _) in authority.code_references.items()
            ],
        },
        "runtime_tree": {
            "root": "/fixture/ghidra",
            "files": 1,
            "manifest_sha256": "1" * 64,
        },
        "source_cache": {
            "summary": {
                "selected_sources": 10,
                "verified_cached_sources": 10,
                "ready": True,
            }
        },
        "c10_ledger": {
            "path": authority.ledger.relative_to(authority.project_root).as_posix(),
            "sha256": supervisor_module.sha256_file(authority.ledger),
            "status_sha256": supervisor_module.canonical_document_sha256(status),
            "campaign": status["campaign"],
            "chunks": status["chunks"],
            "jobs": status["jobs"],
            "qualifications": status["qualifications"],
            "next_chunk": status["next_chunk"],
        },
        "historical_c53_ledger": {
            **_reference(authority.project_root, c53),
            "status_sha256": "2" * 64,
            "campaign": {
                **authority.historical_c53_expected,
                "state": "disarmed",
            },
            "chunks": {},
            "jobs": {},
        },
        "fid_queue": {
            **_reference(authority.project_root, fid),
            "status_sha256": "3" * 64,
            "status": {
                "status": "disarmed",
                "armed": False,
                "paused": True,
                "counts": {},
            },
        },
    }


class FakeProcesses:
    def __init__(
        self,
        authority: supervisor_module.Authority,
        fake: FakeWork,
        *,
        fail_runner_number: int | None = None,
    ):
        self.authority = authority
        self.fake = fake
        self.fail_runner_number = fail_runner_number
        self.runner_calls: list[str] = []
        self.resolver_calls: list[str] = []
        self.invocations: list[tuple[str, int, bool]] = []

    @staticmethod
    def _argument(command: list[str], name: str) -> str:
        return command[command.index(name) + 1]

    def __call__(self, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        chunk_id = self._argument(command, "--chunk-id")
        chunk = self.authority.chunks[chunk_id]
        stage = "resolver" if Path(command[1]) == self.authority.resolver else "runner"
        self.invocations.append(
            (stage, int(kwargs["timeout"]), bool(kwargs["start_new_session"]))
        )
        if Path(command[1]) == self.authority.resolver:
            self.resolver_calls.append(chunk_id)
            output = Path(self._argument(command, "--output"))
            qualification = (
                Path(self._argument(command, "--qualification"))
                if "--qualification" in command
                else None
            )
            document = resolution_document(self.authority, chunk, qualification)
            supervisor_module.write_json_create_only_atomic(output, document)
            return subprocess.CompletedProcess(command, 0, json.dumps(document), "")
        if Path(command[1]) == self.authority.runner:
            self.runner_calls.append(chunk_id)
            registry = Path(self._argument(command, "--active-capture-registry"))
            supervisor_module.write_json_create_only_atomic(
                registry,
                {
                    "schema_version": supervisor_module.runner_processes.CAPTURE_REGISTRY_SCHEMA,
                    "status": "closed",
                    "revision": 1,
                    "plan_sha256": self.authority.plan_sha256,
                    "manifest_sha256": self.authority.manifest_sha256,
                    "chunk_id": chunk_id,
                    "runner": {
                        "pid": 99999999,
                        "process_group_id": 99999999,
                        "session_id": 99999999,
                        "start_ticks": 1,
                        "boot_id": supervisor_module.runner_processes._boot_id(),
                    },
                    "captures": [],
                    "closed_by": "runner",
                    "closure_reason": "fixture",
                },
            )
            if (
                self.fail_runner_number is not None
                and len(self.runner_calls) == self.fail_runner_number
            ):
                return subprocess.CompletedProcess(command, 2, "", "fixture failure")
            self.fake.complete_next()
            if chunk["kind"] == "canary":
                write_qualification(self.authority, self.fake, chunk)
            return subprocess.CompletedProcess(command, 0, '{"status":"pass"}', "")
        raise AssertionError(f"unexpected subprocess: {command}")


class DriftAfterFirstProduction(FakeProcesses):
    def __call__(self, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        result = super().__call__(command, **kwargs)
        if (
            Path(command[1]) == self.authority.runner
            and len(self.runner_calls) == 1
            and result.returncode == 0
        ):
            self.authority.dispatch_path.write_text(
                "authority drift after first production chunk\n", encoding="utf-8"
            )
        return result


class TimeoutOnFirstRunner(FakeProcesses):
    def __call__(self, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        if Path(command[1]) == self.authority.runner:
            self.runner_calls.append(self._argument(command, "--chunk-id"))
            raise subprocess.TimeoutExpired(
                command, kwargs["timeout"], output="partial stdout", stderr="timeout"
            )
        return super().__call__(command, **kwargs)


class ErrorAfterCommittedRunner(FakeProcesses):
    def __call__(self, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        result = super().__call__(command, **kwargs)
        if Path(command[1]) == self.authority.runner and result.returncode == 0:
            return subprocess.CompletedProcess(
                command, 9, result.stdout, "late failure"
            )
        return result


def write_preflight(
    authority: supervisor_module.Authority,
    fake: FakeWork,
    *,
    stale: bool = False,
    mismatched_plan: bool = False,
) -> Path:
    first = authority.chunks[authority.production_order[0]]
    qualification = (
        authority.qualification_root / f"{first['workload_stratum_id']}.json"
    )
    resolution_path = authority.resolution_root / "pre-arm-first-production.json"
    resolution = resolution_document(authority, first, qualification)
    supervisor_module.write_json_create_only_atomic(resolution_path, resolution)
    created = NOW - timedelta(minutes=10) if stale else NOW
    valid_until = created + timedelta(seconds=300)
    plan_reference = _reference(authority.project_root, authority.plan_path)
    if mismatched_plan:
        plan_reference["sha256"] = "f" * 64
    bindings = live_preflight_bindings(authority, fake)
    bindings["plan"] = plan_reference
    bindings["worker_resolution"] = {
        "status": "pass",
        "receipt": _reference(authority.project_root, resolution_path),
        "chunk_id": first["chunk_id"],
        "workload_stratum_id": first["workload_stratum_id"],
        "qualification": resolution["qualification"],
        "resolved_workers": resolution["resolved_workers"],
        "created_at": resolution["created_at"],
        "valid_until": resolution["valid_until"],
        "live_snapshot": resolution["live_snapshot"],
        "limits": {},
    }
    receipt = {
        "schema_version": supervisor_module.PREFLIGHT_SCHEMA,
        "status": "pass",
        "created_at": created.isoformat(),
        "valid_until": valid_until.isoformat(),
        "validity_seconds": 300,
        "portable_signatures_only": True,
        "postgresql_materialization": False,
        "checks": [
            {"gate": gate, "status": "pass"}
            for gate in sorted(supervisor_module.REQUIRED_PREFLIGHT_GATES)
        ],
        "blockers": [],
        "bindings": bindings,
    }
    path = authority.report_root / (
        "preflight-stale.json"
        if stale
        else "preflight-mismatch.json" if mismatched_plan else "preflight-pass.json"
    )
    supervisor_module.write_json_create_only_atomic(path, receipt)
    return path


class C10SupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        verifier = mock.patch.object(
            supervisor_module.runner_processes,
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

    def _supervisor(
        self,
        authority: supervisor_module.Authority,
        fake: FakeWork,
        processes: FakeProcesses | None = None,
    ) -> supervisor_module.CampaignSupervisor:
        return supervisor_module.CampaignSupervisor(
            authority,
            work_api=fake,
            process_runner=processes or FakeProcesses(authority, fake),
            preflight_binding_reader=lambda path: live_preflight_bindings(
                authority, fake
            ),
            resolution_validator=lambda **arguments: {
                "receipt": dict(arguments["receipt"])
            },
            now=lambda: NOW,
            token=lambda: "fixturetoken",
        )

    def test_successor_ledger_qualifies_only_the_production_stratum(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(
                Path(temporary),
                qualification_only=True,
                continuation_tail=True,
            )
            self.assertEqual(("canary-01-openssl",), authority.canary_order)
            self.assertEqual(
                ("qualification-production-01-openssl",),
                authority.production_order,
            )
            supervisor_module.work.initialize_ledger(
                authority.ledger,
                authority.schema,
                authority.manifest_path,
                authority.plan_path,
                authority.campaign_id,
            )

            status = supervisor_module.CampaignSupervisor(authority).status()[
                "ledger_status"
            ]

            self.assertEqual(1, status["campaign"]["expected_libraries"])
            self.assertEqual(222, status["campaign"]["expected_jobs"])
            self.assertEqual(1, status["campaign"]["expected_canary_chunks"])
            self.assertEqual(1, status["campaign"]["expected_production_chunks"])
            self.assertEqual(2, status["campaign"]["expected_chunks"])

    def test_scoped_campaign_qualifies_only_the_nine_production_libraries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(
                Path(temporary),
                qualification_only=True,
                production_subset=True,
            )
            self.assertEqual(9, len(authority.canary_order))
            self.assertEqual("canary-02-sqlite", authority.canary_order[0])
            self.assertEqual(9, len(authority.production_order))
            supervisor_module.work.initialize_ledger(
                authority.ledger,
                authority.schema,
                authority.manifest_path,
                authority.plan_path,
                authority.campaign_id,
            )

            status = supervisor_module.CampaignSupervisor(authority).status()[
                "ledger_status"
            ]

            self.assertEqual(9, status["campaign"]["expected_libraries"])
            self.assertEqual(1_998, status["campaign"]["expected_jobs"])
            self.assertEqual(9, status["campaign"]["expected_canary_chunks"])
            self.assertEqual(9, status["campaign"]["expected_production_chunks"])

    def test_successor_scope_keeps_scratch_canaries_available(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary), qualification_only=True)
            self.assertEqual(
                supervisor_module.QUALIFICATION_ONLY_SCOPE,
                authority.supervisor_scope,
            )
            fake = FakeWork(authority)
            processes = FakeProcesses(authority, fake)
            result = self._supervisor(authority, fake, processes).canaries(execute=True)
            self.assertEqual(list(authority.canary_order), result["completed"])
            self.assertEqual(list(authority.canary_order), processes.runner_calls)
            self.assertEqual("disarmed", result["status"]["campaign"]["state"])

    def test_successor_scope_rejects_every_production_path_before_state_access(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary), qualification_only=True)
            state = mock.Mock()
            campaign = supervisor_module.CampaignSupervisor(
                authority,
                work_api=state,
                process_runner=mock.Mock(),
                preflight_binding_reader=mock.Mock(),
            )
            chunk = authority.chunks[authority.production_order[0]]
            nonexistent = authority.runtime_root / "must-not-be-read.json"
            calls = {
                "arm": lambda: campaign.arm(nonexistent, execute=True),
                "production": lambda: campaign.production(execute=True),
                "preflight-live-bindings": lambda: campaign._read_live_preflight_bindings(
                    nonexistent
                ),
                "preflight-validation": lambda: campaign._validate_preflight(
                    nonexistent
                ),
                "advance-production": lambda: campaign._advance_kind("production"),
                "resolve-production": lambda: campaign._resolve_chunk(chunk, {}, {}),
                "validate-production-resolution": lambda: campaign._validate_resolution(
                    nonexistent, chunk, None
                ),
                "run-production-chunk": lambda: campaign._run_chunk(chunk, {}, {}),
                "validate-production-receipt": lambda: campaign._validate_running_chunk_receipt(
                    chunk, {}
                ),
                "reconcile-production": lambda: campaign._reconcile_running_completion(
                    chunk, {}
                ),
                "publish-production-abort": lambda: campaign._publish_supervisor_abort(
                    "production", "fixture", chunk, {}, {}, {}, "fixture"
                ),
                "transition-production-failure": lambda: campaign._transition_after_failure(
                    "production", "fixture", owned_chunk_id=None
                ),
                "production-commit-evidence": lambda: campaign._committed_chunk_evidence(
                    chunk, {}
                ),
            }
            for name, call in calls.items():
                with (
                    self.subTest(path=name),
                    self.assertRaisesRegex(
                        supervisor_module.SupervisorError,
                        "scratch-canary qualification-only",
                    ),
                ):
                    call()
                self.assertEqual([], state.mock_calls)
                self.assertFalse(authority.ledger.exists())
            self.assertFalse((authority.runtime_root / ".c10-supervisor.lock").exists())

    def test_successor_cli_rejects_production_before_runtime_lock_or_state(
        self,
    ) -> None:
        for command in ("arm", "production"):
            with (
                self.subTest(command=command),
                tempfile.TemporaryDirectory() as temporary,
            ):
                authority = build_fixture(Path(temporary), qualification_only=True)
                arguments = [
                    "--project-root",
                    str(authority.project_root),
                    "--plan",
                    str(authority.plan_path),
                    "--manifest",
                    str(authority.manifest_path),
                    command,
                ]
                if command == "arm":
                    arguments.extend(["--preflight", "does-not-exist.json"])
                arguments.append("--execute")
                with mock.patch.object(supervisor_module.sys, "stderr"):
                    self.assertEqual(2, supervisor_module.main(arguments))
                self.assertFalse(authority.ledger.exists())
                self.assertFalse(
                    (authority.runtime_root / ".c10-supervisor.lock").exists()
                )

    def test_init_is_execute_guarded_and_create_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            campaign = supervisor_module.CampaignSupervisor(
                authority, now=lambda: NOW, token=lambda: "fixturetoken"
            )
            with self.assertRaisesRegex(supervisor_module.SupervisorError, "--execute"):
                campaign.init(execute=False)
            self.assertFalse(authority.ledger.exists())

            result = campaign.init(execute=True)
            self.assertEqual("disarmed", result["status"]["campaign"]["state"])
            self.assertEqual({"planned": 20}, result["status"]["chunks"])
            self.assertEqual({"planned": 2220}, result["status"]["jobs"])
            progress = sorted(
                (authority.report_root / "supervisor-progress").glob("*.json")
            )
            self.assertEqual(1, len(progress))
            with self.assertRaisesRegex(
                supervisor_module.SupervisorError, "already exists"
            ):
                campaign.init(execute=True)
            self.assertEqual(progress, sorted(progress[0].parent.glob("*.json")))

    def test_canaries_follow_exact_order_and_publish_durable_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            processes = FakeProcesses(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            result = campaign.canaries(execute=True)
            self.assertEqual(list(authority.canary_order), result["completed"])
            self.assertEqual(list(authority.canary_order), processes.runner_calls)
            self.assertEqual(list(authority.canary_order), processes.resolver_calls)
            self.assertEqual(
                [("resolver", 60, True), ("runner", 7500, True)] * 10,
                processes.invocations,
            )
            progress = sorted(
                (authority.report_root / "supervisor-progress").glob("*.json")
            )
            self.assertEqual(11, len(progress))
            self.assertFalse(list(progress[0].parent.glob("*.part")))
            documents = [
                json.loads(path.read_text(encoding="utf-8")) for path in progress
            ]
            self.assertEqual(list(range(1, 12)), [row["sequence"] for row in documents])
            self.assertTrue(
                all(row["plan"]["sha256"] == authority.plan_sha256 for row in documents)
            )
            chunk_progress = documents[0]
            self.assertEqual(
                supervisor_module.canonical_document_sha256(
                    chunk_progress["ledger_status"]["snapshot"]
                ),
                chunk_progress["ledger_status"]["canonical_sha256"],
            )
            for key in ("resolver_log", "runner_log"):
                reference = chunk_progress["detail"][key]
                self.assertEqual(
                    reference["sha256"],
                    supervisor_module.sha256_file(
                        authority.project_root / reference["path"]
                    ),
                )
            original = progress[0].read_bytes()
            with self.assertRaisesRegex(supervisor_module.SupervisorError, "replace"):
                supervisor_module.write_json_create_only_atomic(
                    progress[0], {"bad": True}
                )
            self.assertEqual(original, progress[0].read_bytes())

    def test_reduced_workers_expand_timeout_for_every_chunk_wave(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            campaign = self._supervisor(authority, fake)
            timeout, evidence = campaign._runner_timeout_seconds(
                {"cell_count": 10}, {"resolved_workers": 3}
            )
            self.assertEqual(4, evidence["waves"])
            self.assertEqual(4 * 7200 + 300, timeout)
            self.assertEqual(timeout, evidence["timeout_seconds"])
            self.assertLessEqual(timeout, evidence["hard_cap_seconds"])

    def test_no_skip_is_rejected_before_any_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            fake.next_override = authority.canary_order[1]
            fake.complete_override = 0
            processes = FakeProcesses(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaisesRegex(supervisor_module.SupervisorError, "skip"):
                campaign.canaries(execute=True)
            self.assertEqual([], processes.runner_calls)
            self.assertEqual([], processes.resolver_calls)

    def test_preexisting_running_chunk_is_never_auto_aborted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            running = authority.production_order[0]
            fake.running = [running]
            processes = FakeProcesses(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaisesRegex(supervisor_module.SupervisorError, "not owned"):
                campaign.production(execute=True)
            self.assertEqual("armed", fake.state)
            self.assertEqual([running], fake.running)
            self.assertEqual([], processes.runner_calls)
            progress = list(
                (authority.report_root / "supervisor-progress").glob("*.json")
            )
            self.assertEqual(1, len(progress))
            self.assertEqual(
                "production-unowned-running-blocker",
                json.loads(progress[0].read_text(encoding="utf-8"))["event"],
            )

    def test_arm_rejects_stale_and_mismatched_preflight_without_arming(self) -> None:
        for mode in ("stale", "mismatch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                authority = build_fixture(Path(temporary))
                fake = FakeWork(authority)
                qualify_all(authority, fake)
                path = write_preflight(
                    authority,
                    fake,
                    stale=mode == "stale",
                    mismatched_plan=mode == "mismatch",
                )
                campaign = self._supervisor(authority, fake)
                with self.assertRaises(supervisor_module.SupervisorError):
                    campaign.arm(path, execute=True)
                self.assertEqual("disarmed", fake.state)
                progress = sorted(
                    (authority.report_root / "supervisor-progress").glob("*.json")
                )
                self.assertEqual(1, len(progress))
                self.assertEqual(
                    "arm-rejected",
                    json.loads(progress[0].read_text(encoding="utf-8"))["event"],
                )

    def test_arm_accepts_exact_fresh_preflight_and_worker_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            path = write_preflight(authority, fake)
            campaign = self._supervisor(authority, fake)
            result = campaign.arm(path, execute=True)
            self.assertEqual("armed", fake.state)
            self.assertEqual("armed", result["status"]["campaign"]["state"])
            self.assertEqual(supervisor_module.sha256_file(path), fake.preflight_sha)

    def test_production_stops_on_first_failure_and_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            processes = FakeProcesses(authority, fake, fail_runner_number=2)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaises(supervisor_module.ChildProcessError):
                campaign.production(execute=True)
            self.assertEqual(
                list(authority.production_order[:2]), processes.runner_calls
            )
            self.assertEqual("blocked", fake.state)
            progress = [
                json.loads(path.read_text(encoding="utf-8"))["event"]
                for path in sorted(
                    (authority.report_root / "supervisor-progress").glob("*.json")
                )
            ]
            self.assertEqual(
                ["production-chunk-complete", "production-stopped"], progress
            )

    def test_production_completes_only_after_fixed_list_is_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            processes = FakeProcesses(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            result = campaign.production(execute=True)
            self.assertEqual(list(authority.production_order), result["completed"])
            self.assertEqual(list(authority.production_order), processes.runner_calls)
            self.assertEqual("complete", fake.state)
            self.assertIsNone(result["status"]["next_chunk"])

    def test_production_authority_drift_blocks_before_next_chunk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            processes = DriftAfterFirstProduction(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaisesRegex(
                supervisor_module.SupervisorError, "dispatch.*digest"
            ):
                campaign.production(execute=True)
            self.assertEqual(
                list(authority.production_order[:1]), processes.runner_calls
            )
            self.assertEqual("blocked", fake.state)

    def test_runtime_lock_is_nonblocking_and_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            with supervisor_module.CampaignRuntimeLock(authority):
                with self.assertRaisesRegex(
                    supervisor_module.SupervisorError, "already holds"
                ):
                    with supervisor_module.CampaignRuntimeLock(authority):
                        self.fail("a second supervisor acquired the campaign lock")
            with supervisor_module.CampaignRuntimeLock(authority):
                pass

    def test_default_subprocess_path_times_out_without_leaving_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            campaign = self._supervisor(authority, fake)
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                campaign._run_process_group(
                    [sys.executable, "-c", "import time; time.sleep(30)"], 1
                )
            self.assertLess(time.monotonic() - started, 4)

    def test_hard_timeout_reaps_an_escaped_capture_session(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = replace(
                build_fixture(Path(temporary)), termination_grace_seconds=1
            )
            helper_source = f"""
import argparse, json, os, signal, subprocess, sys, time
sys.path.insert(0, {str(REPOSITORY_ROOT)!r})
from scripts import bsim_c10_work as registry
parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--plan')
parser.add_argument('--manifest')
parser.add_argument('--chunk-id')
parser.add_argument('--active-capture-registry')
args, _ = parser.parse_known_args()
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen(
    [sys.executable, '-c',
     'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'],
    start_new_session=True,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
runner_identity = registry.process_identity(os.getpid())
capture_identity = registry.process_identity(child.pid)
path = __import__('pathlib').Path(args.active_capture_registry)
registry.write_json_exclusive_durable(path, {{
    'schema_version': registry.CAPTURE_REGISTRY_SCHEMA,
    'status': 'active',
    'revision': 1,
    'plan_sha256': registry.sha256_file(__import__('pathlib').Path(args.plan)),
    'manifest_sha256': registry.sha256_file(__import__('pathlib').Path(args.manifest)),
    'chunk_id': args.chunk_id,
    'runner': {{key: runner_identity[key] for key in
        ('pid','process_group_id','session_id','start_ticks','boot_id')}},
    'captures': [{{
        'source_cell_id': 'fixture-cell',
        'pid': capture_identity['pid'],
        'process_group_id': capture_identity['process_group_id'],
        'session_id': capture_identity['session_id'],
        'start_ticks': capture_identity['start_ticks'],
        'boot_id': capture_identity['boot_id'],
        'state': 'active',
    }}],
    'closed_by': None,
    'closure_reason': None,
}})
path.with_suffix('.pid').write_text(str(child.pid))
while True:
    time.sleep(1)
"""
            authority.runner.write_text(helper_source, encoding="utf-8")
            registry_path = (
                authority.report_root / "active-capture-registries/hard-timeout.json"
            )
            registry_path.parent.mkdir(parents=True, exist_ok=True)
            chunk_id = authority.production_order[0]
            command = [
                sys.executable,
                str(authority.runner),
                "--plan",
                str(authority.plan_path),
                "--manifest",
                str(authority.manifest_path),
                "--chunk-id",
                chunk_id,
                "--active-capture-registry",
                str(registry_path),
            ]
            campaign = supervisor_module.CampaignSupervisor(authority)
            capture_pid: int | None = None
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    campaign._run_process_group(command, 1)
                capture_pid = int(
                    registry_path.with_suffix(".pid").read_text(encoding="utf-8")
                )
                document = supervisor_module.runner_processes.load_capture_registry(
                    registry_path,
                    expected_plan_sha256=authority.plan_sha256,
                    expected_manifest_sha256=authority.manifest_sha256,
                    expected_chunk_id=chunk_id,
                )
                self.assertEqual("closed", document["status"])
                self.assertEqual(
                    ["stopped"], [row["state"] for row in document["captures"]]
                )
                self.assertEqual(
                    [],
                    supervisor_module.runner_processes._capture_group_members(
                        document["captures"][0]
                    ),
                )
            finally:
                if capture_pid is not None:
                    identity = supervisor_module.runner_processes.process_identity(
                        capture_pid
                    )
                    if (
                        identity is not None
                        and identity["process_group_id"] == capture_pid
                        and identity["session_id"] == capture_pid
                    ):
                        os.killpg(capture_pid, signal.SIGKILL)

    def test_local_interrupt_terminates_the_child_process_group(self) -> None:
        class InterruptingProcess:
            pid = 43210
            returncode = 0

            def __init__(self) -> None:
                self.communicate_calls = 0

            def communicate(self, timeout: int | None = None) -> tuple[str, str]:
                self.communicate_calls += 1
                if self.communicate_calls == 1:
                    raise KeyboardInterrupt
                return "", ""

            def poll(self) -> None:
                return None

            def wait(self, timeout: int) -> int:
                return 0

        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            campaign = self._supervisor(authority, fake)
            process = InterruptingProcess()
            with (
                mock.patch.object(
                    supervisor_module.subprocess, "Popen", return_value=process
                ),
                mock.patch.object(
                    supervisor_module.runner_processes,
                    "process_identity",
                    return_value={
                        "pid": process.pid,
                        "parent_pid": 1,
                        "process_group_id": process.pid,
                        "session_id": process.pid,
                        "start_ticks": 1,
                        "state": "S",
                        "boot_id": "fixture",
                    },
                ),
                mock.patch.object(supervisor_module.os, "killpg") as killpg,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    campaign._run_process_group(["fixture-command"], 60)
            killpg.assert_called_once_with(
                process.pid, supervisor_module.signal.SIGTERM
            )
            self.assertEqual(2, process.communicate_calls)

    def test_runner_timeout_is_logged_and_blocks_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            processes = TimeoutOnFirstRunner(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaises(supervisor_module.ChildProcessTimeoutError):
                campaign.production(execute=True)
            self.assertEqual("blocked", fake.state)
            logs = list((authority.report_root / "supervisor-logs").glob("*run-*.log"))
            self.assertEqual(1, len(logs))
            expected = 23 * 7200 + 300
            self.assertIn(
                f"timeout_seconds={expected}", logs[0].read_text(encoding="utf-8")
            )

    def test_committed_chunk_is_not_blocked_after_late_runner_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            processes = ErrorAfterCommittedRunner(authority, fake)
            campaign = self._supervisor(authority, fake, processes)
            with self.assertRaises(supervisor_module.ChildProcessError):
                campaign.production(execute=True)
            self.assertEqual("armed", fake.state)
            self.assertEqual(len(authority.canary_order) + 1, fake.index)
            progress = sorted(
                (authority.report_root / "supervisor-progress").glob("*.json")
            )
            self.assertEqual(1, len(progress))
            document = json.loads(progress[0].read_text(encoding="utf-8"))
            self.assertEqual(
                "production-committed-supervisor-stopped", document["event"]
            )
            self.assertEqual(
                fake.chunk_receipts[authority.production_order[0]],
                document["detail"]["committed"]["receipt"]["sha256"],
            )

    def test_owned_running_failure_uses_a_durable_abort_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            chunk = authority.chunks[authority.production_order[0]]
            fake.running = [chunk["chunk_id"]]
            artifacts = write_reconciliation_evidence(authority, chunk)
            # No complete-job frontier: exact pass reconciliation must refuse,
            # then the proven-dead failure path must publish before aborting.
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "production",
                "fixture timeout",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual(1, len(fake.abort_receipts))
            receipts = list(
                (authority.report_root / "supervisor-aborts").glob("*.json")
            )
            self.assertEqual(1, len(receipts))
            self.assertEqual(
                fake.abort_receipts[0], supervisor_module.sha256_file(receipts[0])
            )
            document = json.loads(receipts[0].read_text(encoding="utf-8"))
            self.assertEqual(
                supervisor_module.SUPERVISOR_ABORT_SCHEMA, document["schema_version"]
            )
            self.assertEqual("closed", document["descendant_cleanup"]["status"])

    def test_cleanup_uncertainty_leaves_owned_running_chunk_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            chunk = authority.chunks[authority.production_order[0]]
            fake.running = [chunk["chunk_id"]]
            campaign = self._supervisor(authority, fake)
            with self.assertRaisesRegex(
                supervisor_module.SupervisorError, "active-capture registry"
            ):
                campaign._transition_after_failure(
                    "production",
                    "fixture uncertainty",
                    owned_chunk_id=chunk["chunk_id"],
                    chunk=chunk,
                    artifacts={},
                )
            self.assertEqual([chunk["chunk_id"]], fake.running)
            self.assertEqual([], fake.abort_receipts)
            self.assertEqual("armed", fake.state)

    def test_production_crash_window_reconciles_exact_durable_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            qualify_all(authority, fake)
            fake.state = "armed"
            chunk = authority.chunks[authority.production_order[0]]
            fake.running = [chunk["chunk_id"]]
            fake.running_complete.add(chunk["chunk_id"])
            artifacts = write_reconciliation_evidence(authority, chunk)
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "production",
                "runner exited after publishing receipt",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("armed", status["campaign"]["state"])
            self.assertEqual([], fake.running)
            self.assertEqual([], fake.abort_receipts)
            self.assertEqual(len(authority.canary_order) + 1, fake.index)

    def test_canary_crash_window_reconciles_atomic_qualification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            chunk = authority.chunks[authority.canary_order[0]]
            fake.running = [chunk["chunk_id"]]
            fake.running_complete.add(chunk["chunk_id"])
            artifacts = write_reconciliation_evidence(authority, chunk)
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "canary",
                "runner exited after H2 publication",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("disarmed", status["campaign"]["state"])
            self.assertEqual(1, fake.index)
            self.assertIn(chunk["workload_stratum_id"], fake.qualification_shas)
            self.assertEqual([], fake.abort_receipts)

    def test_conflicting_canary_receipt_is_aborted_not_reconciled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            chunk = authority.chunks[authority.canary_order[0]]
            fake.running = [chunk["chunk_id"]]
            fake.running_complete.add(chunk["chunk_id"])
            artifacts = write_reconciliation_evidence(
                authority, chunk, invalid_qualification=True
            )
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "canary",
                "runner exited with conflicting qualification",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual(0, fake.index)
            self.assertNotIn(chunk["workload_stratum_id"], fake.qualification_shas)
            self.assertEqual(1, len(fake.abort_receipts))

    def test_tampered_capture_archive_cannot_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            chunk = authority.chunks[authority.canary_order[0]]
            fake.running = [chunk["chunk_id"]]
            fake.running_complete.add(chunk["chunk_id"])
            artifacts = write_reconciliation_evidence(
                authority, chunk, invalid_capture=True
            )
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "canary",
                "runner exited with tampered archive",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual(0, fake.index)
            self.assertEqual(1, len(fake.abort_receipts))

    def test_ledger_job_receipt_mismatch_cannot_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            authority = build_fixture(Path(temporary))
            fake = FakeWork(authority)
            chunk = authority.chunks[authority.canary_order[0]]
            source_id = chunk["source_cell_ids"][0]
            fake.running = [chunk["chunk_id"]]
            fake.running_complete.add(chunk["chunk_id"])
            fake.job_record_overrides[source_id] = {"result_sha256": "d" * 64}
            artifacts = write_reconciliation_evidence(authority, chunk)
            campaign = self._supervisor(authority, fake)
            status = campaign._transition_after_failure(
                "canary",
                "ledger/archive mismatch",
                owned_chunk_id=chunk["chunk_id"],
                chunk=chunk,
                artifacts=artifacts,
            )
            self.assertEqual("blocked", status["campaign"]["state"])
            self.assertEqual(0, fake.index)
            self.assertEqual(1, len(fake.abort_receipts))

    def test_arm_rejects_every_missing_preflight_binding(self) -> None:
        for missing in sorted(supervisor_module.REQUIRED_PREFLIGHT_BINDINGS):
            with (
                self.subTest(missing=missing),
                tempfile.TemporaryDirectory() as temporary,
            ):
                authority = build_fixture(Path(temporary))
                fake = FakeWork(authority)
                qualify_all(authority, fake)
                original = write_preflight(authority, fake)
                document = json.loads(original.read_text(encoding="utf-8"))
                del document["bindings"][missing]
                changed = authority.report_root / f"missing-{missing}.json"
                supervisor_module.write_json_create_only_atomic(changed, document)
                campaign = self._supervisor(authority, fake)
                with self.assertRaises(supervisor_module.SupervisorError):
                    campaign.arm(changed, execute=True)
                self.assertEqual("disarmed", fake.state)

    def test_arm_rechecks_live_c53_fid_and_runtime_state(self) -> None:
        for changed_key in (
            "historical_c53_ledger",
            "fid_queue",
            "runtime_paths",
        ):
            with (
                self.subTest(changed_key=changed_key),
                tempfile.TemporaryDirectory() as temporary,
            ):
                authority = build_fixture(Path(temporary))
                fake = FakeWork(authority)
                qualify_all(authority, fake)
                preflight = write_preflight(authority, fake)
                calls = 0

                def changing_reader(path: Path) -> Mapping[str, object]:
                    nonlocal calls
                    calls += 1
                    bindings = copy.deepcopy(live_preflight_bindings(authority, fake))
                    if calls == 2:
                        bindings[changed_key]["live_drift"] = True
                    return bindings

                campaign = supervisor_module.CampaignSupervisor(
                    authority,
                    work_api=fake,
                    process_runner=FakeProcesses(authority, fake),
                    preflight_binding_reader=changing_reader,
                    resolution_validator=lambda **arguments: {
                        "receipt": dict(arguments["receipt"])
                    },
                    now=lambda: NOW,
                    token=lambda: "fixturetoken",
                )
                with self.assertRaisesRegex(
                    supervisor_module.SupervisorError, changed_key
                ):
                    campaign.arm(preflight, execute=True)
                self.assertEqual("disarmed", fake.state)


if __name__ == "__main__":
    unittest.main()
