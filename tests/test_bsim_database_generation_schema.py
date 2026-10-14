from __future__ import annotations

import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "bsim" / "database-generation-v1.sql"


class BSimDatabaseGenerationSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript(SCHEMA.read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self.connection.close()

    def _insert_generation(
        self,
        *,
        source_assets: int = 2,
        source_programs: int = 2,
        imported_programs: int = 1,
        aliases: int = 1,
        imported_signatures: int = 8,
        backend: str = "h2-canary",
        index_state: str = "not-applicable",
    ) -> None:
        self.connection.execute(
            "INSERT INTO bsim_database_generation VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                1,
                "fidb-bsim-database-generation/v1",
                "database-1",
                "evidence-1",
                "a" * 64,
                "profile-1",
                "b" * 64,
                "linux-x86",
                backend,
                "12.1.2 DEV",
                "canary-1",
                index_state,
                "medium_nosize",
                "2" * 64,
                17,
                146,
                source_assets,
                source_programs,
                imported_programs,
                aliases,
                imported_signatures,
                0,
                0,
                "c" * 64,
                "objects/cc/import-receipt",
                "2026-10-08T00:00:00Z",
            ),
        )

    def _insert_canonical_and_alias(self) -> None:
        self.connection.execute(
            "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
            (
                "asset-1",
                "program-1",
                "d" * 32,
                "e" * 64,
                8,
                "imported",
                "asset-1",
                "program-1",
            ),
        )
        self.connection.execute(
            "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
            (
                "asset-2",
                "program-2",
                "d" * 32,
                "e" * 64,
                8,
                "provenance-alias",
                "asset-1",
                "program-1",
            ),
        )

    def _seal(self) -> None:
        self.connection.execute(
            "INSERT INTO database_generation_seal VALUES (?,?,?,?,?)",
            (
                1,
                "2026-10-08T00:00:01Z",
                "test-builder",
                "f" * 64,
                "1" * 64,
            ),
        )

    def test_accepts_exact_aliases_and_seals_a_final_generation(self) -> None:
        self._insert_generation()
        self._insert_canonical_and_alias()
        self._seal()

        self.assertEqual(
            self.connection.execute("PRAGMA application_id").fetchone()[0],
            1112754503,
        )
        self.assertEqual(
            self.connection.execute("PRAGMA quick_check").fetchone()[0], "ok"
        )
        self.assertEqual(
            self.connection.execute("PRAGMA foreign_key_check").fetchall(), []
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
                (
                    "asset-3",
                    "program-3",
                    "2" * 32,
                    "3" * 64,
                    2,
                    "imported",
                    "asset-3",
                    "program-3",
                ),
            )

    def test_rejects_duplicate_canonical_or_inexact_alias(self) -> None:
        self._insert_generation()
        self.connection.execute(
            "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
            (
                "asset-1",
                "program-1",
                "d" * 32,
                "e" * 64,
                8,
                "imported",
                "asset-1",
                "program-1",
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
                (
                    "asset-2",
                    "program-2",
                    "d" * 32,
                    "e" * 64,
                    8,
                    "imported",
                    "asset-2",
                    "program-2",
                ),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
                (
                    "asset-3",
                    "program-3",
                    "d" * 32,
                    "f" * 64,
                    8,
                    "provenance-alias",
                    "asset-1",
                    "program-1",
                ),
            )

    def test_rejects_intermediate_postgres_and_count_drift(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self._insert_generation(backend="postgresql", index_state="not-applicable")

        self._insert_generation(
            source_assets=1,
            source_programs=1,
            imported_programs=1,
            aliases=0,
            imported_signatures=7,
        )
        self.connection.execute(
            "INSERT INTO bsim_database_program_member VALUES (?,?,?,?,?,?,?,?)",
            (
                "asset-1",
                "program-1",
                "d" * 32,
                "e" * 64,
                8,
                "imported",
                "asset-1",
                "program-1",
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self._seal()


if __name__ == "__main__":
    unittest.main()
