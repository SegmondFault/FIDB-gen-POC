from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from fidb_poc.bsim_queue import (
    BSimQueueError,
    LIBRARY_ORDER,
    preflight_bsim_cell,
    prepare_bsim_preflight_authority,
    resolve_bsim_plan,
    resolve_bsim_typed_canary_plan,
)
from fidb_poc.coordinator import Coordinator
from fidb_poc.coordinator_config import QueueConfig


class BSimCoordinatorAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "plans").mkdir()
        (self.root / "artifacts").mkdir()
        self.plan = self.root / "plans/generated-bsim.toml"
        self.plan.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-bsim-backfill-plan/v2"',
                    'id = "c10-fresh"',
                    'state = "approved-disarmed"',
                    "portable_signatures_only = true",
                    "postgresql_materialization = false",
                    "",
                    "[sealed_inputs]",
                    'mode = "fresh-sealed-object-import"',
                    "",
                    "[outputs]",
                    'runtime_root = "var/fidb-bsim/c10-fresh"',
                )
            )
            + "\n",
            encoding="utf-8",
        )
        plan_sha = hashlib.sha256(self.plan.read_bytes()).hexdigest()
        items = []
        production = []
        canaries = []
        ordinal = 0
        for rank, library in enumerate(LIBRARY_ORDER, start=1):
            source_ids = []
            for position in range(1, 223):
                ordinal += 1
                source_id = f"job-{library}-{position:03d}/attempt-1"
                source_ids.append(source_id)
                seal = self.root / f"artifacts/{library}-{position:03d}.json"
                seal.write_text("{}", encoding="utf-8")
                items.append(
                    {
                        "ordinal": ordinal,
                        "library_rank": rank,
                        "library_id": library,
                        "library_version": "1",
                        "workload_stratum_id": f"c10-{library}",
                        "source_cell_id": source_id,
                        "exact_identity": f"{library}@1:r{position}:t",
                        "resolved_cell_sha256": f"{ordinal:064x}"[-64:],
                        "cell_seal": seal.relative_to(self.root).as_posix(),
                        "cell_seal_sha256": hashlib.sha256(
                            seal.read_bytes()
                        ).hexdigest(),
                        "pipeline_manifest": {
                            "path": "artifacts/pipeline.csv",
                            "sha256": "1" * 64,
                            "bytes": 1,
                        },
                        "sealed_object_inventory": {
                            "schema_version": "fidb-bsim-sealed-object-inventory/v1",
                            "authority": "cell-seal.evidence.analysis_artifact_path+analysis_artifact_sha256",
                            "order": "cell-seal-semicolon-order",
                            "cell_seal_sha256": hashlib.sha256(
                                seal.read_bytes()
                            ).hexdigest(),
                            "inventory_sha256": hashlib.sha256(
                                source_id.encode()
                            ).hexdigest(),
                            "object_count": 1,
                            "object_bytes": 1,
                            "objects": [
                                {
                                    "position": 1,
                                    "attempt_relative_path": "work/object.o",
                                    "project_relative_path": "artifacts/object.o",
                                    "import_name": "0001-object.o",
                                    "bytes": 1,
                                    "sha256": "3" * 64,
                                    "executable_md5": "4" * 32,
                                }
                            ],
                        },
                        "language_id": "x86:LE:64:default",
                        "compiler_spec_id": "gcc",
                        "analysis_policy_ids": ["ghidra-fid-safe-analysis-v1"],
                        "analysis_policy_source": "sealed-timing",
                    }
                )
            production.append(
                {
                    "chunk_id": f"production-{rank:02d}-{library}",
                    "kind": "production",
                    "library_id": library,
                    "cell_count": 222,
                    "source_cell_ids": source_ids,
                }
            )
            canaries.append(
                {
                    "chunk_id": f"canary-{rank:02d}-{library}",
                    "kind": "canary",
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                    "cell_count": 1,
                    "program_count_min": 1 if library == "sqlite" else rank + 1,
                    "program_count_max": 1 if library == "sqlite" else rank + 1,
                    "requires_h2_round_trip": True,
                    "source_cell_ids": [source_ids[0]],
                }
            )
        (self.root / "artifacts/pipeline.csv").write_text("x", encoding="utf-8")
        self.manifest = self.root / "plans/materialized.json"
        document = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": "c10-fresh",
            "plan": {
                "path": self.plan.relative_to(self.root).as_posix(),
                "sha256": plan_sha,
            },
            "selected_population_sha256": "2" * 64,
            "input_capture": {"mode": "fresh-sealed-object-import"},
            "execution": {
                "campaign_root": "var/fidb-bsim/c10-fresh",
                "output_root": "var/fidb-bsim/c10-fresh",
            },
            "libraries": [
                {
                    "library_rank": rank,
                    "library_id": library,
                    "library_version": "1",
                    "workload_stratum_id": f"c10-{library}",
                    "cell_count": 222,
                }
                for rank, library in enumerate(LIBRARY_ORDER, start=1)
            ],
            "chunks": {
                "canary_chunks": canaries,
                "production_chunks": production,
            },
            "work_items": items,
        }
        typed_chunk = canaries[1]
        encoded = json.dumps(
            typed_chunk,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        chunk_digest = hashlib.sha256()
        chunk_digest.update(b"fidb-bsim-c10-typed-canary-chunk\x00v1\x00")
        chunk_digest.update(len(encoded).to_bytes(8, "big"))
        chunk_digest.update(encoded)
        document["typed_canary"] = {
            "schema_version": "fidb-bsim-c10-typed-canary/v1",
            "mode": "isolated-one-cell-prearm",
            "selection": "minimum-program-count-among-exact-p95-canary-chunks",
            "chunk_id": "canary-02-sqlite",
            "library_id": "sqlite",
            "workload_stratum_id": "c10-sqlite",
            "expected_cells": 1,
            "expected_programs": 1,
            "max_workers": 1,
            "require_h2_round_trip": True,
            "required_before_production_arm": True,
            "counts_toward_stratum_qualification": False,
            "require_terminal_evidence": True,
            "systemd_unit": "fidb-bsim-typed-canary-v44.service",
            "source_cell_id": canaries[1]["source_cell_ids"][0],
            "exact_identity": items[222]["exact_identity"],
            "sealed_object_inventory_sha256": items[222]["sealed_object_inventory"][
                "inventory_sha256"
            ],
            "chunk_sha256": chunk_digest.hexdigest(),
            "production_admission_effect": "none",
        }
        self.manifest.write_text(json.dumps(document), encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_resolver_closes_exact_library_granular_population(self) -> None:
        resolved = resolve_bsim_plan(self.manifest, self.root)
        self.assertEqual("c10-fresh", resolved["name"])
        self.assertEqual(resolved["summary"]["planned_cells"], 2_220)
        self.assertEqual(len(resolved["matrices"]), 10)
        self.assertEqual(resolved["cells"][0]["kind"], "bsim-sealed")
        expected_inventory = dict(
            json.loads(self.manifest.read_text(encoding="utf-8"))["work_items"][0][
                "sealed_object_inventory"
            ]
        )
        expected_inventory.pop("authority")
        expected_inventory.pop("order")
        with mock.patch(
            "fidb_poc.bsim_queue.load_sealed_object_inventory",
            return_value=expected_inventory,
        ):
            checked = preflight_bsim_cell(resolved["cells"][0], self.root)
        self.assertEqual(checked["library_id"], "openssl")

    def test_resolver_projects_exact_successor_openssl_tail(self) -> None:
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        openssl = document["chunks"]["production_chunks"][0]
        selected = openssl["source_cell_ids"][132:]
        document["chunks"]["production_chunks"] = [
            {**openssl, "cell_count": len(selected), "source_cell_ids": selected}
        ]
        document["continuation"] = {
            "schema_version": "fidb-bsim-successor-continuation/v1",
            "population_sha256": "5" * 64,
            "selected_cells": len(selected),
            "source_cell_ids": selected,
        }
        self.manifest.write_text(json.dumps(document), encoding="utf-8")

        resolved = resolve_bsim_plan(self.manifest, self.root)

        self.assertEqual(90, resolved["summary"]["planned_cells"])
        self.assertEqual(["c10-openssl"], [row["id"] for row in resolved["matrices"]])
        self.assertEqual(selected, [row["id"] for row in resolved["cells"]])
        self.assertEqual(
            "5" * 64,
            resolved["authority"]["continuation_population_sha256"],
        )

    def test_typed_canary_resolver_projects_one_manifest_bound_sqlite_cell(
        self,
    ) -> None:
        full = resolve_bsim_plan(self.manifest, self.root)
        typed = resolve_bsim_typed_canary_plan(self.manifest, self.root)
        self.assertEqual(2_220, len(full["cells"]))
        self.assertEqual(1, typed["summary"]["planned_cells"])
        self.assertEqual("c10-sqlite", typed["cells"][0]["matrix"])
        self.assertEqual(
            json.loads(self.manifest.read_text(encoding="utf-8"))["typed_canary"][
                "source_cell_id"
            ],
            typed["cells"][0]["id"],
        )
        self.assertNotEqual(full["plan_digest"], typed["plan_digest"])

    def test_typed_canary_resolves_full_population_for_successor_tail(self) -> None:
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        openssl = document["chunks"]["production_chunks"][0]
        selected = openssl["source_cell_ids"][132:]
        document["chunks"]["production_chunks"] = [
            {**openssl, "cell_count": len(selected), "source_cell_ids": selected}
        ]
        document["continuation"] = {
            "schema_version": "fidb-bsim-successor-continuation/v1",
            "population_sha256": "5" * 64,
            "selected_cells": len(selected),
            "source_cell_ids": selected,
        }
        self.manifest.write_text(json.dumps(document), encoding="utf-8")

        typed = resolve_bsim_typed_canary_plan(self.manifest, self.root)
        authority = prepare_bsim_preflight_authority(tuple(typed["cells"]), self.root)

        self.assertEqual(1, typed["summary"]["planned_cells"])
        self.assertEqual("c10-sqlite", typed["cells"][0]["matrix"])
        self.assertEqual(
            document["typed_canary"]["source_cell_id"], typed["cells"][0]["id"]
        )
        self.assertEqual(
            {document["typed_canary"]["source_cell_id"]},
            set(authority.resolved_cells),
        )

    def test_preflight_rejects_current_object_inventory_drift(self) -> None:
        resolved = resolve_bsim_plan(self.manifest, self.root)
        expected_inventory = dict(
            json.loads(self.manifest.read_text(encoding="utf-8"))["work_items"][0][
                "sealed_object_inventory"
            ]
        )
        expected_inventory.pop("authority")
        expected_inventory.pop("order")
        expected_inventory["inventory_sha256"] = "f" * 64
        with mock.patch(
            "fidb_poc.bsim_queue.load_sealed_object_inventory",
            return_value=expected_inventory,
        ):
            with self.assertRaisesRegex(
                BSimQueueError, "inventory differs|ordered sealed objects differ"
            ):
                preflight_bsim_cell(resolved["cells"][0], self.root)

    def test_shared_preflight_authority_resolves_manifest_once(self) -> None:
        resolved = resolve_bsim_plan(self.manifest, self.root)
        cell = resolved["cells"][0]
        expected_inventory = dict(
            json.loads(self.manifest.read_text(encoding="utf-8"))["work_items"][0][
                "sealed_object_inventory"
            ]
        )
        expected_inventory.pop("authority")
        expected_inventory.pop("order")
        with (
            mock.patch(
                "fidb_poc.bsim_queue.resolve_bsim_plan",
                wraps=resolve_bsim_plan,
            ) as resolver,
            mock.patch(
                "fidb_poc.bsim_queue.load_sealed_object_inventory",
                return_value=expected_inventory,
            ) as inventory,
        ):
            authority = prepare_bsim_preflight_authority((cell, cell), self.root)
            preflight_bsim_cell(cell, self.root, authority=authority)
            preflight_bsim_cell(cell, self.root, authority=authority)
        resolver.assert_called_once()
        self.assertEqual(inventory.call_count, 2)

    def test_resolver_rejects_non_library_granular_chunk(self) -> None:
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document["chunks"]["production_chunks"][0]["cell_count"] = 221
        self.manifest.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(BSimQueueError, "ten ordered 222-cell"):
            resolve_bsim_plan(self.manifest, self.root)

    def test_resolver_accepts_ordered_complete_library_subset(self) -> None:
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        selected = list(LIBRARY_ORDER[1:])
        document["chunks"]["production_chunks"] = document["chunks"][
            "production_chunks"
        ][1:]
        document["production_scope"] = {
            "schema_version": "fidb-bsim-production-scope/v1",
            "mode": "ordered-library-subset",
            "selected_libraries": selected,
            "excluded_libraries": ["openssl"],
            "production_cells": 1_998,
        }
        self.manifest.write_text(json.dumps(document), encoding="utf-8")

        resolved = resolve_bsim_plan(self.manifest, self.root)

        self.assertEqual(resolved["summary"]["base_cells"], 1_998)
        self.assertEqual([row["library_id"] for row in resolved["matrices"]], selected)
        self.assertNotIn("openssl", {row["library"]["id"] for row in resolved["cells"]})

    def test_resolver_rejects_plan_manifest_campaign_mismatch(self) -> None:
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document["campaign_id"] = "another-campaign"
        self.manifest.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(BSimQueueError, "campaign IDs differ"):
            resolve_bsim_plan(self.manifest, self.root)

    def test_resolver_rejects_runtime_root_campaign_drift(self) -> None:
        changed_plan = self.plan.read_text(encoding="utf-8").replace(
            'runtime_root = "var/fidb-bsim/c10-fresh"',
            'runtime_root = "var/fidb-bsim/another-campaign"',
        )
        self.plan.write_text(changed_plan, encoding="utf-8")
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document["plan"]["sha256"] = hashlib.sha256(self.plan.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(BSimQueueError, "runtime root basename"):
            resolve_bsim_plan(self.manifest, self.root)

    def test_standard_coordinator_sync_accepts_explicit_bsim_resolver(self) -> None:
        queue = self.root / "plans/queue.toml"
        queue.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-queue/v1"',
                    'name = "c10-fresh"',
                    "",
                    "[queue]",
                    "armed = false",
                    "max_workers = 10",
                    'batch_order = ["c10-openssl"]',
                    "poll_seconds = 1",
                    "lease_seconds = 60",
                    "max_attempts = 2",
                    "",
                    "[[batch]]",
                    'id = "c10-openssl"',
                    'name = "C10 OpenSSL BSim"',
                    'plan = "plans/materialized.json"',
                    'matrices = ["c10-openssl"]',
                    "executions = 222",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        config = QueueConfig.load(queue, self.root)
        database = self.root / "coordinator.sqlite3"
        with Coordinator(database, self.root) as coordinator:
            coordinator.sync_queue(config, plan_resolver=resolve_bsim_plan)
            status = coordinator.status()
        self.assertFalse(status["armed"])
        self.assertEqual(status["counts"]["queued"], 222)
        self.assertEqual(status["counts"]["leased"], 0)


if __name__ == "__main__":
    unittest.main()
