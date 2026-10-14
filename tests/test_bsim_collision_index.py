from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import tempfile
import unittest

from fidb_poc.bsim_collision_index import (
    BSimCollisionIndex,
    BSimCollisionIndexError,
)
from fidb_poc.bsim_evidence import VECTOR_INDEX_MAGIC, sha256_file


def _write_index(path: Path, pairs: list[tuple[str, str]]) -> None:
    body = bytearray(VECTOR_INDEX_MAGIC)
    body.extend(len(pairs).to_bytes(8, "big"))
    for hash64, vector_sha256 in pairs:
        body.extend(bytes.fromhex(hash64))
        body.extend(bytes.fromhex(vector_sha256))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(body))


class BSimCollisionIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.database = self.root / "var/corpus-vectors.sqlite3"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_conflicting_second_cell_rolls_back_atomically(self) -> None:
        first = self.root / "evidence/first.bin"
        second = self.root / "evidence/second.bin"
        _write_index(
            first,
            [
                ("0000000000000001", "1" * 64),
                ("0000000000000002", "2" * 64),
            ],
        )
        _write_index(
            second,
            [
                ("0000000000000002", "f" * 64),
                ("0000000000000003", "3" * 64),
            ],
        )
        with BSimCollisionIndex(
            self.database,
            self.root,
            plan_sha256="a" * 64,
            manifest_sha256="b" * 64,
        ) as index:
            receipt = index.admit(
                source_cell_id="cell-one",
                vector_index=first,
                expected_sha256=sha256_file(first),
                expected_count=2,
            )
            self.assertEqual(index.verify_admission(receipt), receipt)
            before = index.status()

            with self.assertRaisesRegex(
                BSimCollisionIndexError,
                "different full-vector SHA-256",
            ):
                index.admit(
                    source_cell_id="cell-two",
                    vector_index=second,
                    expected_sha256=sha256_file(second),
                    expected_count=2,
                )

            self.assertEqual(index.status(), before)
            self.assertEqual(before["mappings"], 2)
            self.assertEqual(before["admissions"], 1)

    def test_same_mapping_across_cells_is_admitted_and_receipted(self) -> None:
        first = self.root / "evidence/first.bin"
        second = self.root / "evidence/second.bin"
        pairs = [("0123456789abcdef", hashlib.sha256(b"vector").hexdigest())]
        _write_index(first, pairs)
        _write_index(second, pairs)
        with BSimCollisionIndex(
            self.database,
            self.root,
            plan_sha256="a" * 64,
            manifest_sha256="b" * 64,
        ) as index:
            for cell, path in (("cell-one", first), ("cell-two", second)):
                receipt = index.admit(
                    source_cell_id=cell,
                    vector_index=path,
                    expected_sha256=sha256_file(path),
                    expected_count=1,
                )
                self.assertEqual(index.verify_admission(receipt), receipt)
            self.assertEqual(
                index.status() | {"index_id": "ignored"},
                {
                    "schema_version": "fidb-bsim-corpus-vector-index/v1",
                    "index_id": "ignored",
                    "plan_sha256": "a" * 64,
                    "manifest_sha256": "b" * 64,
                    "mappings": 1,
                    "occurrences": 2,
                    "admissions": 2,
                },
            )

    def test_same_cell_vector_admission_is_replay_safe_after_publication_failure(
        self,
    ) -> None:
        first_attempt = self.root / "attempt-1/vector-index.bin"
        retry_attempt = self.root / "attempt-2/vector-index.bin"
        pairs = [
            ("0123456789abcdef", hashlib.sha256(b"vector-one").hexdigest()),
            ("1111111111111111", hashlib.sha256(b"vector-two").hexdigest()),
        ]
        _write_index(first_attempt, pairs)
        _write_index(retry_attempt, pairs)
        with BSimCollisionIndex(
            self.database,
            self.root,
            plan_sha256="a" * 64,
            manifest_sha256="b" * 64,
        ) as index:
            first = index.admit(
                source_cell_id="cell-one",
                vector_index=first_attempt,
                expected_sha256=sha256_file(first_attempt),
                expected_count=2,
            )
            before = index.status()
            replay = index.admit(
                source_cell_id="cell-one",
                vector_index=retry_attempt,
                expected_sha256=sha256_file(retry_attempt),
                expected_count=2,
            )

            self.assertEqual(replay, first)
            self.assertEqual(index.verify_admission(replay), first)
            self.assertEqual(index.status(), before)

    def test_authority_mismatch_cannot_reopen_index(self) -> None:
        with BSimCollisionIndex(
            self.database,
            self.root,
            plan_sha256="a" * 64,
            manifest_sha256="b" * 64,
        ):
            pass
        with self.assertRaisesRegex(
            BSimCollisionIndexError, "different plan/manifest"
        ):
            BSimCollisionIndex(
                self.database,
                self.root,
                plan_sha256="c" * 64,
                manifest_sha256="b" * 64,
            )

    def test_concurrent_initialization_converges_on_one_authority(self) -> None:
        def initialize(_index: int) -> str:
            with BSimCollisionIndex(
                self.database,
                self.root,
                plan_sha256="a" * 64,
                manifest_sha256="b" * 64,
            ) as index:
                return index.status()["index_id"]

        with ThreadPoolExecutor(max_workers=4) as executor:
            identities = list(executor.map(initialize, range(8)))
        self.assertEqual(len(set(identities)), 1)


if __name__ == "__main__":
    unittest.main()
