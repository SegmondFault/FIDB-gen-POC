import tempfile
import unittest
from pathlib import Path

from fidb_poc.authority_catalog import authority_catalog
from fidb_poc.cohort_validation import (
    _load_bound_cohorts,
    load_cohort_validation_lifecycle,
)


class CohortValidationLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]

    def test_authority_freezes_scientific_and_scheduler_boundaries(self):
        authority = load_cohort_validation_lifecycle(self.root)

        self.assertEqual(authority["scientific_cohort_size"], 10)
        self.assertEqual(
            authority["execution"]["scientific_boundary"],
            "completed-library-cohort",
        )
        self.assertEqual(
            authority["execution"]["scheduler_boundary"],
            "time-bounded-resumable-block",
        )
        self.assertTrue(authority["fusion"]["enabled_for_new_runs"])
        self.assertEqual(authority["fusion"]["routine_backfill"], "forbidden")
        self.assertEqual(
            authority["incremental"]["primary_confusion_scope"],
            "present-fold-vs-withheld-fold",
        )
        self.assertEqual(
            authority["incremental"]["corpus_noise_scope"],
            "new-cohort-hashes-against-cumulative-admitted-corpus",
        )
        self.assertFalse(authority["admission"]["automatic_corpus_admission"])
        self.assertEqual(
            authority["reference_population"]["routine"], "archive-plus-linked"
        )
        self.assertFalse(authority["reference_population"]["compile_source"])
        self.assertEqual(
            authority["reference_population"]["population_engine"],
            "alpha_engine_2",
        )

    def test_projection_adds_validation_and_admission_to_every_cohort(self):
        status = authority_catalog(self.root)["cohort_validation"]
        cohorts = status["programmes"][0]["cohorts"]

        self.assertEqual(len(cohorts), 28)
        self.assertEqual(cohorts[0]["work"]["validation_composites"], 444)
        self.assertEqual(cohorts[-1]["capacity"], 6)
        self.assertEqual(cohorts[-1]["work"]["validation_composites"], 444)
        self.assertEqual(
            [stage["id"] for stage in cohorts[0]["stages"]],
            [
                "source-recipe-preparation",
                "recipe-qualification",
                "width-build",
                "validation-composites",
                "linked-reference-generation",
                "query-evidence-export",
                "incremental-corpus-query",
                "hash-discrimination",
                "retention",
                "corpus-admission",
            ],
        )
        self.assertEqual(cohorts[0]["work"]["linked_reference_images"], 2220)
        bound = status["bound_cohorts"]
        self.assertEqual([row["order"] for row in bound], [2, 3, 4, 5, 6])
        self.assertEqual(len(bound[0]["fold_a"]), 5)
        self.assertEqual(len(bound[0]["fold_b"]), 5)
        self.assertTrue(bound[0]["automatic_materialization"])
        self.assertEqual(status["summary"]["bound_future_cohorts"], 5)
        four_source = next(
            row for row in bound if row["id"] == "c80-011-020-fidb-cohort"
        )
        self.assertEqual(len(four_source["width_bindings"]), 10)
        self.assertEqual(
            {row["width_batch"] for row in four_source["width_bindings"]},
            {
                "batches/c-next-nine-mega-width.toml",
                "batches/c-malware-priority-native-v1.toml",
                "batches/c80-011-020-new-fidb-width.toml",
            },
        )
        next_four_source = next(
            row for row in bound if row["id"] == "c80-021-030-fidb-cohort"
        )
        self.assertEqual(len(next_four_source["width_bindings"]), 10)
        self.assertEqual(
            {row["width_batch"] for row in next_four_source["width_bindings"]},
            {
                "batches/c-next-nine-mega-width.toml",
                "batches/c-malware-priority-native-v1.toml",
                "batches/c80-021-030-new-fidb-width.toml",
            },
        )
        replenished_four_source = next(
            row for row in bound if row["id"] == "c80-031-040-fidb-cohort"
        )
        self.assertEqual(len(replenished_four_source["width_bindings"]), 10)
        self.assertEqual(
            {row["width_batch"] for row in replenished_four_source["width_bindings"]},
            {"batches/c80-031-040-new-fidb-width.toml"},
        )

    def test_v2_registry_can_bind_one_cohort_to_several_exact_width_batches(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "validation").mkdir()
            (root / "sources").mkdir()
            (root / "sources/cohort.toml").write_text(
                """
                [[source]]
                id = "one"
                version = "1.0"
                sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

                [[source]]
                id = "two"
                version = "2.0"
                sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                """,
                encoding="utf-8",
            )
            (root / "validation/cohorts.toml").write_text(
                """
                schema_version = "fidb-validation-cohort-registry/v2"
                state = "planned-disarmed"
                language_id = "c"

                [[cohort]]
                id = "mixed"
                order = 1
                label = "Mixed provenance"
                state = "planned-disarmed"
                source_pack = "sources/cohort.toml"
                seed = "0000000000000000000000000000000000000000000000000000000000000000"
                source_ids = ["one@1.0", "two@2.0"]
                width_bindings = [
                  { source_id = "one@1.0", width_batch = "batches/one.toml" },
                  { source_id = "two@2.0", width_batch = "batches/two.toml" },
                ]
                """,
                encoding="utf-8",
            )
            lifecycle = {
                "cohort_registry": "validation/cohorts.toml",
                "language_id": "c",
                "scientific_cohort_size": 2,
                "execution": {
                    "automatic_materialization": True,
                    "automatic_scheduling": True,
                },
            }
            batches = [
                {
                    "authority_path": "batches/one.toml",
                    "libraries": [
                        {
                            "id": "one",
                            "version": "1.0",
                            "sha256": "a" * 64,
                            "applicable_executions": 12,
                        }
                    ],
                    "summary": {"executions_per_library": 12},
                    "readiness": {
                        "queue_state": "not-materialized-disarmed",
                        "queue_eligible_executions": 12,
                    },
                },
                {
                    "authority_path": "batches/two.toml",
                    "libraries": [
                        {
                            "id": "two",
                            "version": "2.0",
                            "sha256": "b" * 64,
                            "applicable_executions": 8,
                        }
                    ],
                    "summary": {"executions_per_library": 12},
                    "readiness": {
                        "queue_state": "not-materialized-disarmed",
                        "queue_eligible_executions": 8,
                    },
                },
            ]

            rows = _load_bound_cohorts(root, lifecycle, batches)

        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]["width_bindings"]), 2)
        self.assertEqual(rows[0]["width_queue_eligible_executions"], 20)

    def test_v2_registry_rejects_cross_batch_source_pin_drift(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "validation").mkdir()
            (root / "sources").mkdir()
            (root / "sources/cohort.toml").write_text(
                "[[source]]\nid='one'\nversion='1.0'\nsha256='" + "a" * 64 + "'\n",
                encoding="utf-8",
            )
            (root / "validation/cohorts.toml").write_text(
                """
                schema_version = "fidb-validation-cohort-registry/v2"
                state = "planned-disarmed"
                language_id = "c"
                [[cohort]]
                id = "drift"
                order = 1
                label = "Drift"
                state = "planned-disarmed"
                source_pack = "sources/cohort.toml"
                seed = "0000000000000000000000000000000000000000000000000000000000000000"
                source_ids = ["one@1.0"]
                width_bindings = [{ source_id = "one@1.0", width_batch = "batches/one.toml" }]
                """,
                encoding="utf-8",
            )
            lifecycle = {
                "cohort_registry": "validation/cohorts.toml",
                "language_id": "c",
                "scientific_cohort_size": 1,
                "execution": {
                    "automatic_materialization": True,
                    "automatic_scheduling": True,
                },
            }
            batch = {
                "authority_path": "batches/one.toml",
                "libraries": [{"id": "one", "version": "1.0", "sha256": "b" * 64}],
                "summary": {"executions_per_library": 1},
                "readiness": {
                    "queue_state": "blocked",
                    "queue_eligible_executions": 0,
                },
            }

            with self.assertRaisesRegex(ValueError, "source pin differs"):
                _load_bound_cohorts(root, lifecycle, [batch])


if __name__ == "__main__":
    unittest.main()
