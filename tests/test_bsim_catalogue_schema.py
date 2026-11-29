from __future__ import annotations

import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "bsim" / "catalogue-v1.sql"


class BSimCatalogueSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript(SCHEMA.read_text(encoding="utf-8"))
        self.connection.execute(
            "INSERT INTO catalogue VALUES (1,?,?,?,?,?,?,?)",
            (
                "fidb-bsim-catalogue/v1",
                "generation-1",
                "authority-1",
                "a" * 64,
                "b" * 64,
                1,
                "2026-10-08T00:00:00Z",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_profile VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "profile-1",
                "12.1.2 DEV",
                "2026-Jun-29 1514 GMT",
                "fidb-ghidra-regular-file-sha256sum-manifest/v1",
                "0" * 64,
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "medium_nosize",
                "d" * 64,
                "e" * 64,
                "0x4d",
                6,
                1,
                5,
                1,
                30,
                "ghidra-default",
                "ghidra-bsim-generatesigs-v1",
                "f" * 64,
                "fidb-bsim-semantic-core/v1",
                "1" * 64,
                "fidb-bsim-program-function-reconciler/v1",
                "2" * 64,
            ),
        )
        self.connection.execute(
            "INSERT INTO source_cell VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "source-1",
                "lib@1:route:treatment",
                "job-1",
                1,
                "1" * 64,
                "2" * 64,
                "3" * 64,
                "lib",
                "1",
                "route",
                "treatment",
                "archive-object-programs",
                "x86:LE:64:default",
                "gcc",
                "analysis-v1",
                "4" * 64,
                "5" * 64,
            ),
        )
        for digest, media_type, key in (
            ("0" * 64, "text/plain", "objects/00/ghidra-runtime-manifest"),
            (
                "6" * 64,
                "application/vnd.ghidra.bsim-signatures+tar",
                "objects/66/payload",
            ),
            ("7" * 64, "application/json", "objects/77/manifest"),
            ("8" * 64, "application/json", "objects/88/receipt"),
            ("b" * 64, "application/x-object", "objects/bb/input-1"),
            ("c" * 64, "application/x-object", "objects/cc/input-2"),
        ):
            self.connection.execute(
                "INSERT INTO artifact_object VALUES (?,?,?,?,?,?,?)",
                (digest, media_type, "identity", key, 100, None, None),
            )

    def tearDown(self) -> None:
        self.connection.close()

    def _insert_asset(self, *, callgraph_edges: int = 4) -> None:
        self.connection.execute(
            "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "asset-1",
                "profile-1",
                "6" * 64,
                "7" * 64,
                "a" * 64,
                1,
                1,
                0,
                10,
                8,
                8,
                callgraph_edges,
                0,
                0,
                "2026-10-08T00:00:00Z",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_asset_provenance VALUES (?,?,?,?)",
            ("asset-1", "profile-1", "source-1", "8" * 64),
        )
        self.connection.execute(
            "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "asset-1",
                "profile-1",
                "program-1",
                "/0001-example.o",
                "b" * 64,
                "c" * 32,
                "x86:LE:64:default",
                "gcc",
                "d" * 64,
                "e" * 64,
                "vectorized",
                10,
                8,
                8,
                4,
                0,
                0,
            ),
        )

    def _seal(self) -> None:
        self.connection.execute(
            "INSERT INTO catalogue_seal VALUES (?,?,?,?,?)",
            (
                1,
                "2026-10-08T00:00:01Z",
                "test-builder",
                "a" * 64,
                "b" * 64,
            ),
        )

    def test_schema_accepts_a_complete_immutable_catalogue(self) -> None:
        self._insert_asset()
        self._seal()
        self.connection.commit()

        self.assertEqual(
            self.connection.execute("PRAGMA application_id").fetchone()[0],
            1112754509,
        )
        self.assertEqual(
            self.connection.execute("PRAGMA user_version").fetchone()[0], 1
        )
        self.assertEqual(
            self.connection.execute("PRAGMA quick_check").fetchone()[0], "ok"
        )
        self.assertEqual(
            self.connection.execute("PRAGMA foreign_key_check").fetchall(), []
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "UPDATE bsim_asset SET signatures_emitted = 7 WHERE asset_id = 'asset-1'"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO artifact_object VALUES (?,?,?,?,?,?,?)",
                (
                    "f" * 64,
                    "application/json",
                    "identity",
                    "objects/ff/late",
                    1,
                    None,
                    None,
                ),
            )

    def test_schema_accepts_an_explicit_zero_signature_program(self) -> None:
        self.connection.execute(
            "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "zero-asset",
                "profile-1",
                "6" * 64,
                "7" * 64,
                "b" * 64,
                1,
                0,
                1,
                2,
                0,
                0,
                0,
                0,
                0,
                "2026-10-08T00:00:00Z",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "zero-asset",
                "profile-1",
                "program-zero",
                "/0002-empty.o",
                "c" * 64,
                "d" * 32,
                "x86:LE:64:default",
                "gcc",
                None,
                "e" * 64,
                "zero-signature",
                2,
                0,
                0,
                0,
                0,
                0,
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_asset_provenance VALUES (?,?,?,?)",
            ("zero-asset", "profile-1", "source-1", "8" * 64),
        )
        self._seal()

    def test_schema_accepts_accounted_partial_and_rejects_count_drift(self) -> None:
        self.connection.execute(
            "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "partial-asset",
                "profile-1",
                "6" * 64,
                "7" * 64,
                "a" * 64,
                1,
                1,
                0,
                10,
                8,
                7,
                4,
                0,
                1,
                "2026-10-08T00:00:00Z",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "partial-asset",
                "profile-1",
                "program-partial",
                "/0001-partial.o",
                "b" * 64,
                "c" * 32,
                "x86:LE:64:default",
                "gcc",
                "d" * 64,
                "e" * 64,
                "partial-vectorized",
                10,
                8,
                7,
                4,
                0,
                1,
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_asset_provenance VALUES (?,?,?,?)",
            ("partial-asset", "profile-1", "source-1", "8" * 64),
        )
        self.connection.execute(
            "INSERT INTO bsim_function_omission VALUES (?,?,?,?,?)",
            (
                "partial-asset",
                "program-partial",
                "function_without_vector",
                "0000000000001000",
                "ghidra-vectorless-primary-descriptor",
            ),
        )
        self._seal()

    def test_partial_requires_exact_omission_rows(self) -> None:
        self.connection.execute(
            "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "partial-asset",
                "profile-1",
                "6" * 64,
                "7" * 64,
                "a" * 64,
                1,
                1,
                0,
                10,
                8,
                7,
                4,
                0,
                1,
                "2026-10-08T00:00:00Z",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "partial-asset",
                "profile-1",
                "program-partial",
                "/0001-partial.o",
                "b" * 64,
                "c" * 32,
                "x86:LE:64:default",
                "gcc",
                "d" * 64,
                "e" * 64,
                "partial-vectorized",
                10,
                8,
                7,
                4,
                0,
                1,
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_asset_provenance VALUES (?,?,?,?)",
            ("partial-asset", "profile-1", "source-1", "8" * 64),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self._seal()

    def test_schema_rejects_unreconciled_count_drift(self) -> None:
        self._insert_asset(callgraph_edges=3)
        with self.assertRaises(sqlite3.IntegrityError):
            self._seal()

    def test_zero_signature_requires_no_eligible_functions(self) -> None:
        self.connection.execute(
            "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "bad-zero-asset",
                "profile-1",
                "6" * 64,
                "7" * 64,
                "d" * 64,
                1,
                0,
                1,
                2,
                1,
                0,
                0,
                0,
                1,
                "2026-10-08T00:00:00Z",
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "bad-zero-asset",
                    "profile-1",
                    "program-bad-zero",
                    "/0003-bad-empty.o",
                    "c" * 64,
                    "d" * 32,
                    "x86:LE:64:default",
                    "gcc",
                    None,
                    "f" * 64,
                    "zero-signature",
                    2,
                    1,
                    0,
                    0,
                    0,
                    0,
                ),
            )


if __name__ == "__main__":
    unittest.main()
