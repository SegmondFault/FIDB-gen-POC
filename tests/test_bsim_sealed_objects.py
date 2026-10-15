from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from fidb_poc.bsim_sealed_objects import (
    SealedObjectError,
    load_sealed_object_inventory,
    reconcile_fresh_programs,
    stage_sealed_objects,
)


def _sha(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class SealedObjectInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.attempt = self.root / "artifacts/runs/job-a/attempt-1"
        objects = self.attempt / "work/build/objects"
        objects.mkdir(parents=True)
        self.payloads = (b"first-object", b"second-object")
        self.paths = []
        for name, payload in zip(("same.o", "same.o"), self.payloads, strict=True):
            parent = objects / str(len(self.paths) + 1)
            parent.mkdir()
            path = parent / name
            path.write_bytes(payload)
            self.paths.append(path)
        evidence = {
            "analysis_artifact_kind": "archive_members",
            "analysis_artifact_path": ";".join(
                path.relative_to(self.attempt).as_posix() for path in self.paths
            ),
            "analysis_artifact_sha256": ";".join(
                _sha(payload) for payload in self.payloads
            ),
            "object_count": 2,
        }
        self.seal = self.attempt / "artifacts/cell-seal.json"
        self.seal.parent.mkdir()
        self.document = {
            "schema_version": "fidb-cell-seal/v1",
            "counts": {"programs": 2},
            "evidence": evidence,
        }
        self._write_seal()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_seal(self) -> None:
        self.seal.write_text(json.dumps(self.document), encoding="utf-8")

    def test_inventory_rehashes_orders_and_stages_exact_bytes(self) -> None:
        inventory = load_sealed_object_inventory(self.seal, self.root)
        self.assertEqual(inventory["object_count"], 2)
        self.assertEqual(
            [row["import_name"] for row in inventory["objects"]],
            ["0001-same.o", "0002-same.o"],
        )
        staged = stage_sealed_objects(inventory, self.root, self.root / "stage")
        self.assertEqual(staged["object_count"], 2)
        self.assertEqual(
            [
                (self.root / "stage" / row["name"]).read_bytes()
                for row in staged["objects"]
            ],
            list(self.payloads),
        )

    def test_inventory_rejects_digest_count_path_and_symlink_drift(self) -> None:
        cases = []
        changed = json.loads(json.dumps(self.document))
        changed["evidence"]["analysis_artifact_sha256"] = (
            "0" * 64 + ";" + _sha(self.payloads[1])
        )
        cases.append((changed, "digest mismatch"))
        changed = json.loads(json.dumps(self.document))
        changed["evidence"]["object_count"] = 3
        cases.append((changed, "counts differ"))
        changed = json.loads(json.dumps(self.document))
        changed["evidence"]["analysis_artifact_path"] = (
            "../escape.o;" + self.paths[1].relative_to(self.attempt).as_posix()
        )
        cases.append((changed, "safe relative"))
        for document, message in cases:
            with self.subTest(message=message):
                self.document = document
                self._write_seal()
                with self.assertRaisesRegex(SealedObjectError, message):
                    load_sealed_object_inventory(self.seal, self.root)

        self.document["counts"]["programs"] = 2
        self.document["evidence"]["object_count"] = 2
        linked = self.attempt / "work/build/link"
        linked.symlink_to(self.paths[0].parent, target_is_directory=True)
        self.document["evidence"]["analysis_artifact_path"] = ";".join(
            (
                "work/build/link/same.o",
                self.paths[1].relative_to(self.attempt).as_posix(),
            )
        )
        self.document["evidence"]["analysis_artifact_sha256"] = ";".join(
            _sha(payload) for payload in self.payloads
        )
        self._write_seal()
        with self.assertRaisesRegex(SealedObjectError, "symlink"):
            load_sealed_object_inventory(self.seal, self.root)

    def test_program_mapping_is_name_and_digest_exact_with_explicit_aliases(
        self,
    ) -> None:
        inventory = load_sealed_object_inventory(self.seal, self.root)
        programs = []
        for row in inventory["objects"]:
            programs.append(
                {
                    "name": row["import_name"],
                    "domain_path": "/" + row["import_name"],
                    "input_sha256": row["sha256"],
                    "executable_md5": row["executable_md5"],
                    "language_id": "x86:LE:64:default",
                    "compiler_spec_id": "gcc",
                }
            )
        mapping = reconcile_fresh_programs(
            inventory,
            {"programs": programs},
            language_id="x86:LE:64:default",
            compiler_spec_id="gcc",
        )
        self.assertEqual(mapping["program_count"], 2)

        programs[0]["input_sha256"] = "f" * 64
        with self.assertRaisesRegex(SealedObjectError, "input_sha256"):
            reconcile_fresh_programs(
                inventory,
                {"programs": programs},
                language_id="x86:LE:64:default",
                compiler_spec_id="gcc",
            )

    def test_program_mapping_rejects_missing_extra_or_ambiguous_names(self) -> None:
        inventory = load_sealed_object_inventory(self.seal, self.root)
        row = inventory["objects"][0]
        program = {
            "name": row["import_name"],
            "domain_path": "/" + row["import_name"],
            "input_sha256": row["sha256"],
            "executable_md5": row["executable_md5"],
            "language_id": "lang",
            "compiler_spec_id": "compiler",
        }
        for programs in ([program], [program, dict(program)]):
            with self.subTest(count=len(programs)):
                with self.assertRaisesRegex(SealedObjectError, "count|ambiguous"):
                    reconcile_fresh_programs(
                        inventory,
                        {"programs": programs},
                        language_id="lang",
                        compiler_spec_id="compiler",
                    )


if __name__ == "__main__":
    unittest.main()
