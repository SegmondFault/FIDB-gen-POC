import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fidb_poc.corpus_hash_index import (
    DEFAULT_AUTHORITY,
    DELTA_ROLLUP_SELECT_SQL,
    SCHEMA_SQL,
    inspect_corpus_hash_index,
    load_corpus_hash_authority,
    resolve_corpus_hash_authority,
    update_corpus_hash_index,
)
from fidb_poc.machine_validation_hashes import _create_evidence


class CorpusHashIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(__file__).resolve().parents[1]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "validation").mkdir()
        for name in (
            "corpus-hash-index.toml",
            "corpus-hash-index-v2.toml",
            "corpus-hash-index-c80-011-020-v1.toml",
            "corpus-hash-index-c80-021-030-v1.toml",
            "corpus-hash-index-c80-031-040-v1.toml",
            "postprocess-authority-transitions.toml",
        ):
            shutil.copy2(
                self.source / "validation" / name,
                self.root / "validation" / name,
            )

    def tearDown(self):
        self.temporary.cleanup()

    def evidence(
        self,
        name: str,
        *,
        owner: str,
        source_digest: str,
        shared: bool,
        internal_fp: int,
        internal_tn: int,
    ) -> Path:
        path = self.root / f"{name}.sqlite3"
        connection = _create_evidence(path, name, source_digest)
        signature_rows = [
            ("scope", "lang", "0000000000000001", "0000000000000002", 3, 4),
            (
                "scope",
                "lang",
                "0000000000000003" if shared else "0000000000000005",
                "0000000000000004" if shared else "0000000000000006",
                7,
                8,
            ),
        ]
        for index, signature in enumerate(signature_rows):
            connection.execute(
                "INSERT INTO hash_observation VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    *signature,
                    "tp",
                    owner,
                    "route",
                    "treatment",
                    "A",
                    str(index),
                    f"query-{index}",
                    f"reference-{index}",
                    f"{owner}.jsonl",
                ),
            )
            connection.execute(
                "INSERT INTO hash_summary VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    *signature,
                    1,
                    internal_fp if index == 0 else 0,
                    0,
                    0,
                    1,
                    internal_fp if index == 0 else 0,
                    1,
                    1,
                    1,
                ),
            )
            connection.execute(
                "INSERT INTO hash_signature_owner VALUES (?,?,?,?,?,?,?,?,?,?)",
                (*signature, owner, 1, 1, 0),
            )
        connection.execute(
            "INSERT INTO unit_result VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                1,
                "route",
                "treatment",
                "A",
                "query.jsonl",
                "0" * 64,
                2,
                2,
                internal_fp,
                internal_tn,
                0,
                0,
            ),
        )
        connection.execute("UPDATE metadata SET value='complete' WHERE key='state'")
        connection.commit()
        connection.close()
        return path

    def test_authority_is_incremental_rebuildable_and_non_mutating(self):
        authority = load_corpus_hash_authority(self.root)

        self.assertEqual(authority["incremental"]["update"], "delta-only")
        self.assertEqual(
            authority["incremental"]["true_negatives"],
            "derive-arithmetically",
        )
        self.assertFalse(authority["safety"]["mutate_lane_databases"])
        self.assertFalse(authority["safety"]["permit_in_place_schema_migration"])
        self.assertEqual(authority["acceleration"]["mode"], "compare")
        self.assertEqual(authority["acceleration"]["publish_from"], "canonical-only")

    def test_exact_transition_selects_new_corpus_generation(self):
        original = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index.toml"
        )
        resolved = resolve_corpus_hash_authority(
            self.root,
            validation_id="c-top10-cohort-001",
            run_id="c10-shared-image-symbolic-v2-full",
            job_contract={
                "id": "hash-discrimination",
                "corpus_authority": original["authority_path"],
                "corpus_authority_sha256": original["authority_sha256"],
            },
        )

        self.assertEqual(resolved["id"], "c-corpus-hash-index-v2")
        self.assertEqual(
            resolved["authority_path"], "validation/corpus-hash-index-v2.toml"
        )
        self.assertEqual(
            resolved["transition"]["id"],
            "c10-shared-image-symbolic-v2-corpus-v2",
        )

    def test_unlisted_run_keeps_materialized_corpus_generation(self):
        original = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index.toml"
        )
        resolved = resolve_corpus_hash_authority(
            self.root,
            validation_id="c-top10-cohort-001",
            run_id="another-run",
            job_contract={
                "id": "hash-discrimination",
                "corpus_authority": original["authority_path"],
                "corpus_authority_sha256": original["authority_sha256"],
            },
        )

        self.assertEqual(resolved["id"], "c-corpus-hash-index-v1")
        self.assertIsNone(resolved["transition"])

    def test_overlap_control_run_uses_cohort_local_sidecar(self):
        source = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index-v2.toml"
        )
        resolved = resolve_corpus_hash_authority(
            self.root,
            validation_id="c80-011-020-fidb-cohort",
            run_id="20260924T010000Z-gray-area-6w-igpu-full",
            job_contract={
                "id": "hash-discrimination",
                "corpus_authority": source["authority_path"],
                "corpus_authority_sha256": source["authority_sha256"],
            },
        )

        self.assertEqual(resolved["id"], "c-corpus-hash-index-c80-011-020-v1")
        self.assertEqual(
            resolved["authority_path"],
            "validation/corpus-hash-index-c80-011-020-v1.toml",
        )
        self.assertEqual(
            resolved["transition"]["id"],
            "c80-011-020-overlap-control-local-index-v1",
        )

    def test_second_overlap_control_run_uses_its_cohort_local_sidecar(self):
        source = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index-v2.toml"
        )
        resolved = resolve_corpus_hash_authority(
            self.root,
            validation_id="c80-021-030-fidb-cohort",
            run_id="20260925T083000Z-gray-area-6w-igpu-full",
            job_contract={
                "id": "hash-discrimination",
                "corpus_authority": source["authority_path"],
                "corpus_authority_sha256": source["authority_sha256"],
            },
        )

        self.assertEqual(resolved["id"], "c-corpus-hash-index-c80-021-030-v1")
        self.assertEqual(
            resolved["authority_path"],
            "validation/corpus-hash-index-c80-021-030-v1.toml",
        )
        self.assertEqual(
            resolved["transition"]["id"],
            "c80-021-030-overlap-control-local-index-v1",
        )

    def test_third_c80_run_uses_its_cohort_local_sidecar(self):
        source = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index-v2.toml"
        )
        resolved = resolve_corpus_hash_authority(
            self.root,
            validation_id="c80-031-040-fidb-cohort",
            run_id="c80-031-040-fidb-cohort-20261001-full",
            job_contract={
                "id": "hash-discrimination",
                "corpus_authority": source["authority_path"],
                "corpus_authority_sha256": source["authority_sha256"],
            },
        )

        self.assertEqual(resolved["id"], "c-corpus-hash-index-c80-031-040-v1")
        self.assertEqual(
            resolved["authority_path"],
            "validation/corpus-hash-index-c80-031-040-v1.toml",
        )
        self.assertEqual(
            resolved["transition"]["id"],
            "c80-031-040-cohort-local-index-v1",
        )

    def test_transition_target_digest_drift_fails_closed(self):
        original = load_corpus_hash_authority(
            self.root, "validation/corpus-hash-index.toml"
        )
        target = self.root / DEFAULT_AUTHORITY
        target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "transition target"):
            resolve_corpus_hash_authority(
                self.root,
                validation_id="c-top10-cohort-001",
                run_id="c10-shared-image-symbolic-v2-full",
                job_contract={
                    "id": "hash-discrimination",
                    "corpus_authority": original["authority_path"],
                    "corpus_authority_sha256": original["authority_sha256"],
                },
            )

    def test_delta_rollup_uses_signature_id_primary_key_lookup(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.executescript(SCHEMA_SQL)
            connection.execute("""
                CREATE TEMP TABLE delta_owner_by_signature(
                    signature_id INTEGER NOT NULL,
                    owner TEXT NOT NULL,
                    reference_observations INTEGER NOT NULL,
                    recovered_observations INTEGER NOT NULL,
                    missed_observations INTEGER NOT NULL,
                    PRIMARY KEY(signature_id, owner)
                ) WITHOUT ROWID
                """)
            plan = [
                str(row[3])
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN " + DELTA_ROLLUP_SELECT_SQL,
                    (1,),
                )
            ]
        finally:
            connection.close()

        self.assertTrue(
            any(
                "SEARCH owner USING PRIMARY KEY (signature_id=?)" in row for row in plan
            )
        )
        self.assertFalse(any("SCAN owner" in row for row in plan))

    def test_two_deltas_update_only_touched_signatures_and_are_idempotent(self):
        first = self.evidence(
            "first",
            owner="one@1",
            source_digest="a" * 64,
            shared=True,
            internal_fp=1,
            internal_tn=5,
        )
        second = self.evidence(
            "second",
            owner="two@1",
            source_digest="b" * 64,
            shared=False,
            internal_fp=0,
            internal_tn=2,
        )

        generation_one = update_corpus_hash_index(
            self.root, first, validation_id="c10", run_id="first"
        )
        generation_two = update_corpus_hash_index(
            self.root, second, validation_id="c20", run_id="second"
        )
        repeated = update_corpus_hash_index(
            self.root, second, validation_id="c20", run_id="second"
        )

        self.assertEqual(generation_one["ordinal"], 1)
        self.assertEqual(generation_two["ordinal"], 2)
        self.assertEqual(repeated["state"], "already-ingested")
        self.assertEqual(generation_two["owners"], 2)
        self.assertEqual(generation_two["signatures"], 3)
        self.assertEqual(generation_two["query_observations"], 4)
        self.assertEqual(generation_two["true_positives"], 4)
        self.assertEqual(generation_two["false_positives"], 3)
        self.assertEqual(generation_two["true_negatives"], 9)
        self.assertEqual(generation_two["false_negatives"], 0)
        status = inspect_corpus_hash_index(self.root)
        self.assertEqual(status["state"], "ready")
        self.assertEqual(
            status["generation"]["generation_digest"],
            generation_two["generation_digest"],
        )

        connection = sqlite3.connect(
            load_corpus_hash_authority(self.root)["database_path"]
        )
        try:
            rows = connection.execute("""
                SELECT signature.full_hash, state.distinct_owners,
                       state.cumulative_false_positives
                FROM signature_state AS state
                JOIN signature ON signature.id=state.signature_id
                ORDER BY signature.full_hash
                """).fetchall()
        finally:
            connection.close()
        self.assertEqual(
            rows,
            [
                ("0000000000000001", 2, 3),
                ("0000000000000003", 1, 0),
                ("0000000000000005", 1, 0),
            ],
        )

    def test_repeated_owner_in_a_new_batch_fails_closed(self):
        first = self.evidence(
            "first",
            owner="one@1",
            source_digest="a" * 64,
            shared=True,
            internal_fp=0,
            internal_tn=1,
        )
        second = self.evidence(
            "second",
            owner="one@1",
            source_digest="b" * 64,
            shared=False,
            internal_fp=0,
            internal_tn=1,
        )
        generation = update_corpus_hash_index(
            self.root, first, validation_id="c10", run_id="first"
        )

        with self.assertRaisesRegex(ValueError, "repeats existing owner"):
            update_corpus_hash_index(
                self.root, second, validation_id="c20", run_id="second"
            )
        status = inspect_corpus_hash_index(self.root)
        self.assertEqual(status["generation"]["ordinal"], 1)
        self.assertEqual(
            status["generation"]["generation_digest"],
            generation["generation_digest"],
        )

    def test_method_authority_drift_requires_a_new_sidecar(self):
        first = self.evidence(
            "first",
            owner="one@1",
            source_digest="a" * 64,
            shared=True,
            internal_fp=0,
            internal_tn=1,
        )
        second = self.evidence(
            "second",
            owner="two@1",
            source_digest="b" * 64,
            shared=False,
            internal_fp=0,
            internal_tn=1,
        )
        connection = sqlite3.connect(second)
        try:
            connection.execute(
                "UPDATE metadata SET value=? WHERE key='method_sha256'",
                ("f" * 64,),
            )
            connection.commit()
        finally:
            connection.close()
        generation = update_corpus_hash_index(
            self.root, first, validation_id="c10", run_id="first"
        )

        with self.assertRaisesRegex(ValueError, "publish a new index sidecar"):
            update_corpus_hash_index(
                self.root, second, validation_id="c20", run_id="second"
            )

        status = inspect_corpus_hash_index(self.root)
        self.assertEqual(status["generation"]["ordinal"], 1)
        self.assertEqual(
            status["generation"]["generation_digest"],
            generation["generation_digest"],
        )

    def test_ingestion_never_mutates_source_evidence(self):
        source = self.evidence(
            "source",
            owner="one@1",
            source_digest="a" * 64,
            shared=True,
            internal_fp=0,
            internal_tn=1,
        )
        before = hashlib.sha256(source.read_bytes()).hexdigest()

        update_corpus_hash_index(
            self.root, source, validation_id="c10", run_id="source"
        )

        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)

    def test_failed_first_ingestion_publishes_no_empty_index(self):
        source = self.root / "unsealed.sqlite3"
        connection = _create_evidence(source, "unsealed", "a" * 64)
        connection.close()

        with self.assertRaisesRegex(ValueError, "not sealed"):
            update_corpus_hash_index(
                self.root, source, validation_id="c10", run_id="unsealed"
            )

        index_root = self.root / "artifacts/hash-discrimination"
        self.assertFalse(
            load_corpus_hash_authority(self.root)["database_path"].exists()
        )
        self.assertEqual(list(index_root.glob("*.partial")), [])


if __name__ == "__main__":
    unittest.main()
