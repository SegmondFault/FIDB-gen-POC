import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

from fidb_poc.relic_migration import RelicMigrationError, build_relic_manifest


class RelicMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.binary = self.root / "sample.o"
        self.binary.write_bytes(b"ELF test binary")
        self.fidbf = self.root / "sample.fidbf"
        self.fidbf.write_bytes(b"opaque fidbf")
        self.binary_sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.functions = self.root / "functions.jsonl"
        rows = [
            {
                "language": "x86:LE:64:default",
                "domain_path": "/sample.o",
                "name": "second",
                "code_unit_size": 11,
                "full_hash": "0123456789abcdef",
                "specific_hash": "fedcba9876543210",
            },
            {
                "language": "x86:LE:64:default",
                "domain_path": "/sample.o",
                "name": "first",
                "code_unit_size": 7,
                "full_hash": "aaaaaaaaaaaaaaaa",
                "specific_hash": "bbbbbbbbbbbbbbbb",
            },
        ]
        self.functions.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        self.seal = self.root / "cell-seal.json"
        self.seal.write_text(
            json.dumps(
                {
                    "schema_version": "fidb-cell-seal/v1",
                    "cell": {"id": "batch-0:library:route:treatment"},
                    "pins": {
                        "recipe": {
                            "name": "library",
                            "version": "1.0",
                            "url": "https://example.invalid/library.tar.gz",
                        },
                        "target": {
                            "architecture": "x86_64",
                            "binary_format": "ELF",
                            "os": "linux",
                        },
                        "toolchain": {"compiler_id": "gcc-12.3.0"},
                        "analysis": {"ghidra_language": "x86:LE:64:default"},
                    },
                    "timing": {
                        "summary": {"measurement_started_at": "2026-09-30T10:00:00Z"}
                    },
                }
            ),
            encoding="utf-8",
        )
        self.analyst = uuid.UUID("744ab74c-f1d6-421a-a417-6030ef9e8606")

    def tearDown(self):
        self.temporary.cleanup()

    def build(self):
        return build_relic_manifest(
            cell_seal=self.seal,
            binary_path=self.binary,
            function_jsonl=self.functions,
            fidbf_path=self.fidbf,
            analyst_user_id=self.analyst,
            storage_path="objects/sample.fidbf",
        )

    def test_translation_is_deterministic_and_hashes_exact_bytes(self):
        first = self.build()
        second = self.build()
        self.assertEqual(first, second)
        self.assertEqual(first["binary"]["content_sha256"], self.binary_sha)
        self.assertEqual(
            first["fidbf"]["sha256"],
            hashlib.sha256(self.fidbf.read_bytes()).hexdigest(),
        )
        self.assertEqual(first["analyst_user_id"], str(self.analyst))
        self.assertEqual(first["source"]["is_ecological"], False)
        self.assertEqual(len(first["functions"]), 2)
        self.assertEqual({row["virtual_address"] for row in first["functions"]}, {None})
        self.assertNotIn("analyst_key", json.dumps(first))

    def test_function_rows_must_bind_to_selected_binary(self):
        row = {
            "source_sha256": "0" * 64,
            "entry_point": "ram:00001000",
            "function_name": "first",
            "code_unit_size": 7,
            "full_hash": "aaaaaaaaaaaaaaaa",
            "specific_hash": "bbbbbbbbbbbbbbbb",
        }
        self.functions.write_text(json.dumps(row) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(RelicMigrationError, "selected binary SHA-256"):
            self.build()

    def test_ambiguous_program_basename_requires_domain_path(self):
        rows = [
            {
                "language": "x86:LE:64:default",
                "domain_path": domain,
                "name": "function",
                "code_unit_size": 7,
                "full_hash": "aaaaaaaaaaaaaaaa",
                "specific_hash": "bbbbbbbbbbbbbbbb",
            }
            for domain in ("/first/sample.o", "/second/sample.o")
        ]
        self.functions.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        with self.assertRaisesRegex(RelicMigrationError, "supply --domain-path"):
            self.build()

    def test_empty_function_export_is_rejected(self):
        self.functions.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(RelicMigrationError, "no records"):
            self.build()

    def test_module_entrypoint_exposes_cli(self):
        result = subprocess.run(
            [sys.executable, "-m", "fidb_poc.relic_migration", "--help"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--cell-seal", result.stdout)
