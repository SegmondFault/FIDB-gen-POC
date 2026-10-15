import json
import sqlite3
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from fidb_poc.machine_validation import (
    LINK_HARNESS_POLICY,
    TRUTH_COPY_POLICY,
    _ledger_applicability,
    _ledger_evidence,
    _width_run_evidence,
    compile_machine_validation,
    compile_validation_batch,
    load_machine_validation,
    reconcile_all_machine_validations,
)


class MachineValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]

    def test_frozen_split_is_reproducible_and_width_is_live(self):
        authority = load_machine_validation(self.root)
        status = compile_machine_validation(self.root, evidence_override={})

        self.assertEqual(status["state"], "waiting-for-cohort")
        self.assertEqual(status["summary"]["complete_libraries"], 0)
        self.assertEqual(status["summary"]["exact_identities"], 222)
        self.assertEqual(status["summary"]["width_delta_from_baseline"], 0)
        self.assertEqual(status["summary"]["required_exact_inputs"], 2_220)
        self.assertEqual(status["summary"]["composite_programs"], 444)
        self.assertEqual(status["summary"]["query_projections"], 1_332)
        self.assertEqual(
            set(authority["randomization"]["fold_a"]).intersection(
                authority["randomization"]["fold_b"]
            ),
            set(),
        )
        self.assertFalse(status["readiness"]["eligible"])
        self.assertIn(
            status["results"]["state"],
            {"not-run", "invalid-report", "measured-complete"},
        )
        self.assertEqual(
            status["results"]["confusion_matrix"]["unit"],
            "complete-fid-signature-owner-assertion",
        )
        if status["results"]["state"] == "measured-complete":
            self.assertGreater(
                status["results"]["confusion_matrix"]["true_positives"], 0
            )
        else:
            self.assertIsNone(status["results"]["confusion_matrix"]["true_positives"])

    def test_incomplete_cohort_cannot_materialize(self):
        with self.assertRaisesRegex(ValueError, "not eligible"):
            compile_validation_batch(self.root, evidence_override={})

    def test_unmaterialized_libraries_fail_closed_against_the_full_width(self):
        authority = load_machine_validation(self.root)
        empty = {
            identity: set() for identity in authority["randomization"]["canonical_ids"]
        }
        with patch(
            "fidb_poc.machine_validation._cohort_evidence",
            return_value=(empty, {"test": {"state": "available"}}, empty),
        ):
            status = compile_machine_validation(self.root)

        self.assertEqual(status["summary"]["required_exact_inputs"], 2_220)
        self.assertEqual(status["summary"]["completed_exact_inputs"], 0)
        self.assertTrue(
            all(row["required_exact_identities"] == 222 for row in status["libraries"])
        )

    def test_complete_cohort_materializes_a_separate_scheduled_batch(self):
        empty = compile_machine_validation(self.root, evidence_override={})
        pairs = {
            (row["route_id"], row["treatment_id"]) for row in empty["width_identities"]
        }
        evidence = {row["id"]: set(pairs) for row in empty["libraries"]}
        status = compile_machine_validation(self.root, evidence_override=evidence)
        document = compile_validation_batch(self.root, evidence_override=evidence)

        self.assertTrue(status["readiness"]["eligible"])
        self.assertEqual(status["state"], "eligible-disarmed")
        self.assertEqual(document["kind"], "validation-run")
        manifest = tomllib.loads(document["rendered_manifest"])
        self.assertEqual(manifest["state"], "materialized-disarmed")
        self.assertEqual(len(manifest["work_unit"]), 222)
        self.assertTrue(
            all(
                len(unit["fold_a_owners"]) == 5 and len(unit["fold_b_owners"]) == 5
                for unit in manifest["work_unit"]
            )
        )
        self.assertEqual(
            manifest["hash_discrimination_job"]["state"], "planned-disarmed"
        )
        self.assertTrue(
            manifest["hash_discrimination_job"]["required_for_run_completion"]
        )
        self.assertIn(
            "query-corpus-index", manifest["hash_discrimination_job"]["stages"]
        )
        self.assertEqual(manifest["summary"]["composite_programs"], 444)
        self.assertEqual(len(manifest["materialization_digest"]), 64)
        self.assertEqual(manifest["execution"]["harness_mode"], LINK_HARNESS_POLICY)
        self.assertEqual(manifest["execution"]["truth_copy"], TRUTH_COPY_POLICY)
        self.assertEqual(
            manifest["execution"]["query_copy"],
            "debug-stripped-symbol-indexed",
        )
        schedule = tomllib.loads(document["rendered_schedule"])
        self.assertEqual(schedule["state"], "scheduled-claim-blocked")
        self.assertTrue(schedule["trigger"][0]["automatic_scheduling"])
        self.assertEqual(
            schedule["trigger"][0]["claim_gate"],
            "first-run-canary-after-cohort-complete",
        )

    def test_live_schedule_state_does_not_invalidate_materialized_manifest(self):
        empty = compile_machine_validation(self.root, evidence_override={})
        pairs = {
            (row["route_id"], row["treatment_id"]) for row in empty["width_identities"]
        }
        evidence = {row["id"]: set(pairs) for row in empty["libraries"]}
        with patch(
            "fidb_poc.machine_validation._validation_schedule_state",
            return_value="waiting-for-cohort",
        ):
            waiting = compile_validation_batch(self.root, evidence_override=evidence)
        with patch(
            "fidb_poc.machine_validation._validation_schedule_state",
            return_value="scheduled-claim-blocked",
        ):
            scheduled = compile_validation_batch(self.root, evidence_override=evidence)

        self.assertEqual(waiting["rendered_manifest"], scheduled["rendered_manifest"])

    def test_reused_evidence_must_match_the_frozen_source_sha256(self):
        identity = "example@1.0"
        expected_sha256 = "a" * 64
        wrong_sha256 = "b" * 64
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledger = root / "ledger.sqlite3"
            connection = sqlite3.connect(ledger)
            connection.executescript("""
                CREATE TABLE resolved_cells (
                    plan_digest TEXT NOT NULL,
                    cell_id TEXT NOT NULL,
                    cell_json TEXT NOT NULL
                );
                CREATE TABLE jobs (
                    plan_digest TEXT NOT NULL,
                    base_cell_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    active INTEGER NOT NULL,
                    blockers_json TEXT NOT NULL
                );
                """)
            rows = (
                (wrong_sha256, "complete", []),
                (expected_sha256, "complete", []),
                (
                    expected_sha256,
                    "blocked",
                    ["library recipe does not support route"],
                ),
                (expected_sha256, "blocked", ["source is not cached"]),
            )
            for index, (digest, state, blockers) in enumerate(rows):
                cell = {
                    "recipe": {
                        "name": "example",
                        "version": "1.0",
                        "sha256": digest,
                    },
                    "toolchain": {"route": f"route-{index}"},
                    "build": {"treatment": "baseline_o2"},
                }
                connection.execute(
                    "INSERT INTO resolved_cells VALUES (?, ?, ?)",
                    ("plan", f"cell-{index}", json.dumps(cell)),
                )
                connection.execute(
                    "INSERT INTO jobs VALUES (?, ?, ?, 1, ?)",
                    ("plan", f"cell-{index}", state, json.dumps(blockers)),
                )
            connection.commit()
            connection.close()

            evidence = {identity: set()}
            evidence_status = _ledger_evidence(
                root,
                ledger.name,
                evidence,
                {identity: expected_sha256},
            )
            applicability, applicability_status = _ledger_applicability(
                root,
                ledger.name,
                (identity,),
                {identity: expected_sha256},
            )

        self.assertEqual(evidence[identity], {("route-1", "baseline_o2")})
        self.assertEqual(
            applicability[identity],
            {
                ("route-1", "baseline_o2"),
                ("route-3", "baseline_o2"),
            },
        )
        self.assertEqual(evidence_status["rejected_source_pin_records"], 1)
        self.assertEqual(applicability_status["rejected_source_pin_records"], 1)

    def test_legacy_width_result_without_a_source_pin_is_not_reused(self):
        identity = "example@1.0"
        expected_sha256 = "a" * 64
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = root / "width-run.json"
            result.write_text(
                json.dumps(
                    {
                        "fixed_recipe": identity,
                        "replay_results": [
                            {
                                "cells": [
                                    {
                                        "status": "complete",
                                        "route_id": "route",
                                        "treatment_id": "baseline_o2",
                                    }
                                ]
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            evidence = {identity: set()}
            status = _width_run_evidence(
                root,
                "*.json",
                evidence,
                {identity: expected_sha256},
            )

        self.assertEqual(evidence[identity], set())
        self.assertEqual(status["accepted_pairs"], 0)
        self.assertEqual(status["rejected_source_pin_records"], 1)

    def test_applicability_shapes_measurable_units_without_inventing_inputs(self):
        empty = compile_machine_validation(self.root, evidence_override={})
        pairs = [
            (row["route_id"], row["treatment_id"])
            for row in empty["width_identities"][:2]
        ]
        shared, one_fold_only = pairs
        authority = load_machine_validation(self.root)
        applicability = {
            owner: {shared} for owner in authority["randomization"]["canonical_ids"]
        }
        applicability[authority["randomization"]["fold_a"][0]].add(one_fold_only)
        status = compile_machine_validation(
            self.root,
            evidence_override=applicability,
            _applicability_override=applicability,
        )
        document = compile_validation_batch(
            self.root,
            evidence_override=applicability,
            _applicability_override=applicability,
        )

        self.assertTrue(status["readiness"]["eligible"])
        self.assertEqual(status["summary"]["required_exact_inputs"], 11)
        self.assertEqual(status["summary"]["work_units"], 1)
        self.assertEqual(status["summary"]["unmeasurable_width_identities"], 1)
        self.assertEqual(len(status["validation_work_units"]), 1)
        self.assertEqual(len(status["unmeasurable_width_identities"]), 1)
        manifest = tomllib.loads(document["rendered_manifest"])
        self.assertEqual(document["summary"]["work_units"], 1)
        self.assertEqual(manifest["summary"]["unmeasurable_width_identities"], 1)
        self.assertEqual(len(manifest["unmeasurable_width_identity"]), 1)
        self.assertEqual(
            manifest["unmeasurable_width_identity"][0]["reason"],
            "no-applicable-owner-in-one-frozen-fold",
        )
        self.assertEqual(
            manifest["work_unit"][0]["fold_a_owners"],
            authority["randomization"]["fold_a"],
        )
        self.assertEqual(
            manifest["work_unit"][0]["fold_b_owners"],
            authority["randomization"]["fold_b"],
        )

    def test_reconcile_all_ignores_non_cohort_validation_toml(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            validation = root / "validation"
            validation.mkdir()
            (validation / "method.toml").write_text(
                'schema_version = "fidb-validation-method/v1"\n', encoding="utf-8"
            )
            (validation / "cohort.toml").write_text(
                'schema_version = "fidb-machine-validation/v1"\n', encoding="utf-8"
            )
            with patch(
                "fidb_poc.machine_validation.reconcile_machine_validation",
                return_value={"state": "waiting-for-cohort"},
            ) as reconcile:
                result = reconcile_all_machine_validations(root)

        self.assertEqual(result, [{"state": "waiting-for-cohort"}])
        reconcile.assert_called_once_with(root, Path("validation/cohort.toml"))


if __name__ == "__main__":
    unittest.main()
