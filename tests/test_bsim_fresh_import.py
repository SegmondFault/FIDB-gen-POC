from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from fidb_poc import ghidra_fid
from fidb_poc.bsim_sealed_objects import STAGED_INVENTORY_SCHEMA
from fidb_poc.validation_analysis import FID_BUILD_ANALYSIS_POLICY
from scripts import import_bsim_sealed_objects as importer


def _digest(path: Path, algorithm: str) -> str:
    if algorithm == "md5":
        value = hashlib.md5(usedforsecurity=False)
    else:
        value = hashlib.new(algorithm)
    value.update(path.read_bytes())
    return value.hexdigest()


class _CompilerSpec:
    def __init__(self, value: str) -> None:
        self.value = value

    def getCompilerSpecID(self) -> str:
        return self.value


class _Program:
    def __init__(self, path: Path, language: str, compiler_spec: str) -> None:
        self.path = path
        self.language = language
        self.compiler_spec = compiler_spec

    def getName(self) -> str:
        return self.path.name

    def getExecutableSHA256(self) -> str:
        return _digest(self.path, "sha256")

    def getExecutableMD5(self) -> str:
        return _digest(self.path, "md5")

    def getLanguageID(self) -> str:
        return self.language

    def getCompilerSpec(self) -> _CompilerSpec:
        return _CompilerSpec(self.compiler_spec)


class _LoadedItem:
    def __init__(self, program: _Program) -> None:
        self.program = program

    def apply(self, callback) -> None:
        callback(self.program)


class _Loaded:
    def __init__(self, items: list[_LoadedItem]) -> None:
        self.items = items
        self.saved = False

    def __enter__(self):
        return self

    def __exit__(self, *_arguments) -> None:
        return None

    def __iter__(self):
        return iter(self.items)

    def save(self, _monitor) -> None:
        self.saved = True


class _Loader:
    def __init__(self, calls: list[str], *, extra_result: bool = False) -> None:
        self.calls = calls
        self.path: Path | None = None
        self.language_id = ""
        self.compiler_spec_id = ""
        self.extra_result = extra_result

    def project(self, _project):
        return self

    def source(self, value: str):
        self.path = Path(value)
        self.calls.append(value)
        return self

    def language(self, value: str):
        self.language_id = value
        return self

    def compiler(self, value: str):
        self.compiler_spec_id = value
        return self

    def load(self) -> _Loaded:
        assert self.path is not None
        program = _Program(self.path, self.language_id, self.compiler_spec_id)
        items = [_LoadedItem(program)]
        if self.extra_result:
            items.append(_LoadedItem(program))
        return _Loaded(items)


class _DomainFile:
    def __init__(self, name: str) -> None:
        self.name = name

    def getName(self) -> str:
        return self.name

    def getPathname(self) -> str:
        return "/" + self.name


class FreshAnalyzedProjectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.objects = []
        for position, payload in enumerate((b"first", b"second"), start=1):
            path = self.root / f"{position:04d}-member.o"
            path.write_bytes(payload)
            self.objects.append(path)
        self.sha256 = [_digest(path, "sha256") for path in self.objects]
        self.md5 = [_digest(path, "md5") for path in self.objects]
        self.sizes = [path.stat().st_size for path in self.objects]
        self.project_parent = self.root / "project"
        self.project_name = "bsim_fresh"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_arm_jump24_branch_mnemonics_include_conditions_only(self) -> None:
        for mnemonic in ("b", "blo", "bcc", "bne", "bhs", "bge", "ble", "bal"):
            with self.subTest(mnemonic=mnemonic):
                self.assertTrue(ghidra_fid._is_arm_direct_branch_mnemonic(mnemonic))

        for mnemonic in ("bl", "blx", "bx", "br", "b.w", "bunknown"):
            with self.subTest(mnemonic=mnemonic):
                self.assertFalse(ghidra_fid._is_arm_direct_branch_mnemonic(mnemonic))

    @contextmanager
    def _project(self):
        self.project_parent.mkdir(parents=True, exist_ok=True)
        (self.project_parent / f"{self.project_name}.gpr").write_bytes(b"gpr")
        (self.project_parent / f"{self.project_name}.rep").mkdir()
        yield object()

    def _run(
        self, *, extra_result: bool = False
    ) -> tuple[dict[str, object], list[str]]:
        calls: list[str] = []
        with (
            mock.patch.object(
                ghidra_fid.pyghidra,
                "program_loader",
                side_effect=lambda: _Loader(calls, extra_result=extra_result),
            ),
            mock.patch.object(
                ghidra_fid.pyghidra, "open_project", return_value=self._project()
            ),
            mock.patch.object(
                ghidra_fid.pyghidra, "task_monitor", return_value=object()
            ),
            mock.patch.object(ghidra_fid.pyghidra, "analyze") as analyze,
            mock.patch.object(ghidra_fid, "configure_ghidra_diagnostics"),
            mock.patch.object(ghidra_fid, "_configure_fid_build_analysis") as configure,
            mock.patch.object(
                ghidra_fid,
                "_program_domain_files",
                return_value=[_DomainFile(path.name) for path in self.objects],
            ),
        ):
            result = ghidra_fid.import_analyzed_objects(
                objects=self.objects,
                expected_sha256=self.sha256,
                expected_md5=self.md5,
                expected_bytes=self.sizes,
                project_dir=self.project_parent,
                project_name=self.project_name,
                language="x86:LE:64:default",
                compiler_spec="gcc",
                analysis_policy=FID_BUILD_ANALYSIS_POLICY,
            )
        self.assertEqual(configure.call_count, len(self.objects))
        self.assertEqual(analyze.call_count, len(self.objects))
        return result, calls

    def test_import_is_ordered_exact_and_returns_per_input_identity(self) -> None:
        result, calls = self._run()

        self.assertEqual(calls, [str(path.resolve()) for path in self.objects])
        self.assertEqual(result["program_count"], 2)
        self.assertEqual([row["sha256"] for row in result["inputs"]], self.sha256)
        self.assertEqual(
            [row["program"]["domain_path"] for row in result["inputs"]],
            ["/0001-member.o", "/0002-member.o"],
        )
        for row in result["inputs"]:
            normalization = row["program"]["arm_relocatable_tail_call_normalization"]
            self.assertEqual(normalization["status"], "not-applicable")
            self.assertEqual(normalization["language_id"], "x86:LE:64:default")
            self.assertEqual(normalization["overrides"], [])

    def test_digest_drift_fails_before_project_creation(self) -> None:
        with mock.patch.object(ghidra_fid.pyghidra, "open_project") as open_project:
            with self.assertRaisesRegex(ValueError, "identity differs"):
                ghidra_fid.import_analyzed_objects(
                    objects=self.objects,
                    expected_sha256=["0" * 64, self.sha256[1]],
                    expected_md5=self.md5,
                    expected_bytes=self.sizes,
                    project_dir=self.project_parent,
                    project_name=self.project_name,
                    language="x86:LE:64:default",
                    compiler_spec="gcc",
                    analysis_policy=FID_BUILD_ANALYSIS_POLICY,
                )
        open_project.assert_not_called()

    def test_multiple_loader_results_fail_closed(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "2 load results"):
            self._run(extra_result=True)

    def test_existing_project_is_never_opened(self) -> None:
        self.project_parent.mkdir()
        (self.project_parent / f"{self.project_name}.gpr").write_bytes(b"old")
        with mock.patch.object(ghidra_fid.pyghidra, "open_project") as open_project:
            with self.assertRaisesRegex(ValueError, "already exists"):
                ghidra_fid.import_analyzed_objects(
                    objects=self.objects,
                    expected_sha256=self.sha256,
                    expected_md5=self.md5,
                    expected_bytes=self.sizes,
                    project_dir=self.project_parent,
                    project_name=self.project_name,
                    language="x86:LE:64:default",
                    compiler_spec="gcc",
                    analysis_policy=FID_BUILD_ANALYSIS_POLICY,
                )
        open_project.assert_not_called()

    def test_symlink_project_parent_is_never_opened(self) -> None:
        real_parent = self.root / "real_project"
        real_parent.mkdir()
        linked_parent = self.root / "linked_project"
        linked_parent.symlink_to(real_parent, target_is_directory=True)
        with mock.patch.object(ghidra_fid.pyghidra, "open_project") as open_project:
            with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                ghidra_fid.import_analyzed_objects(
                    objects=self.objects,
                    expected_sha256=self.sha256,
                    expected_md5=self.md5,
                    expected_bytes=self.sizes,
                    project_dir=linked_parent,
                    project_name=self.project_name,
                    language="x86:LE:64:default",
                    compiler_spec="gcc",
                    analysis_policy=FID_BUILD_ANALYSIS_POLICY,
                )
        open_project.assert_not_called()


class FreshImportScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.objects = []
        for position, payload in enumerate((b"alpha", b"beta"), start=1):
            path = self.stage / f"{position:04d}-same.o"
            path.write_bytes(payload)
            self.objects.append(path)
        rows = [
            {
                "position": position,
                "name": path.name,
                "path": str(path),
                "bytes": path.stat().st_size,
                "sha256": _digest(path, "sha256"),
                "executable_md5": _digest(path, "md5"),
            }
            for position, path in enumerate(self.objects, start=1)
        ]
        self.document = {
            "schema_version": STAGED_INVENTORY_SCHEMA,
            "source_inventory_sha256": "a" * 64,
            "object_count": len(rows),
            "object_bytes": sum(row["bytes"] for row in rows),
            "objects": rows,
        }
        self.document["inventory_sha256"] = importer._canonical_inventory_sha256(
            self.document
        )
        self.inventory = self.root / "staged.json"
        self._write_inventory()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_inventory(self) -> None:
        self.inventory.write_text(json.dumps(self.document), encoding="utf-8")

    def test_staged_inventory_is_rehashed_and_ordered(self) -> None:
        document, paths = importer.load_staged_inventory(self.inventory)
        self.assertEqual(document["object_count"], 2)
        self.assertEqual(paths, self.objects)

        self.document["objects"].reverse()
        self.document["inventory_sha256"] = importer._canonical_inventory_sha256(
            self.document
        )
        self._write_inventory()
        with self.assertRaisesRegex(ValueError, "contiguous and ordered"):
            importer.load_staged_inventory(self.inventory)

    def test_staged_inventory_rejects_byte_drift(self) -> None:
        self.objects[0].write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "byte count differs|digest differs"):
            importer.load_staged_inventory(self.inventory)

    def test_staged_inventory_symlink_is_rejected(self) -> None:
        linked = self.root / "linked-inventory.json"
        linked.symlink_to(self.inventory)
        with self.assertRaisesRegex(ValueError, "unavailable or unsafe"):
            importer.load_staged_inventory(linked)

    def test_cli_writes_bound_pass_receipt(self) -> None:
        receipt = self.root / "receipt.json"
        project = self.root / "project"
        imported_inputs = [
            {
                **row,
                "program": {
                    "name": row["name"],
                    "input_sha256": row["sha256"],
                    "executable_md5": row["executable_md5"],
                    "language_id": "lang",
                    "compiler_spec_id": "compiler",
                    "domain_path": "/" + row["name"],
                },
            }
            for row in self.document["objects"]
        ]
        imported = {
            "schema_version": "fidb-ghidra-fresh-analyzed-project/v1",
            "status": "pass",
            "project": {"parent": str(project), "name": "fresh_project"},
            "language_id": "lang",
            "compiler_spec_id": "compiler",
            "analysis_policy_id": FID_BUILD_ANALYSIS_POLICY,
            "object_count": 2,
            "object_bytes": self.document["object_bytes"],
            "program_count": 2,
            "inputs": imported_inputs,
        }
        with (
            mock.patch.object(
                importer, "find_ghidra", return_value=(Path("headless"), Path("ghidra"))
            ),
            mock.patch.object(
                importer,
                "ghidra_environment",
                return_value={"JAVA_TOOL_OPTIONS": "-Duser.home=x"},
            ),
            mock.patch.object(
                importer, "_start_fresh_ghidra", return_value={"launcher": "fake"}
            ),
            mock.patch.object(
                importer, "_runtime_evidence", return_value={"available_processors": 4}
            ),
            mock.patch.object(
                importer,
                "ghidra_identity",
                return_value=SimpleNamespace(version="12.1.2"),
            ),
            mock.patch.object(
                importer.ghidra_fid, "import_analyzed_objects", return_value=imported
            ) as invoke,
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = importer.main(
                    [
                        str(self.inventory),
                        str(project),
                        "fresh_project",
                        str(receipt),
                        "--language",
                        "lang",
                        "--compiler-spec",
                        "compiler",
                        "--analysis-policy",
                        FID_BUILD_ANALYSIS_POLICY,
                        "--vm-arg=-Xmx4g",
                    ]
                )

        self.assertEqual(status, 0)
        result = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "pass")
        self.assertEqual(
            result["inventory"]["inventory_sha256"], self.document["inventory_sha256"]
        )
        self.assertEqual(result["program_count"], 2)
        self.assertEqual(invoke.call_args.kwargs["objects"], self.objects)

    def test_cli_preserves_structured_failure_receipt(self) -> None:
        receipt = self.root / "failed.json"
        with (
            mock.patch.object(
                importer, "find_ghidra", return_value=(Path("headless"), Path("ghidra"))
            ),
            mock.patch.object(importer, "ghidra_environment", return_value={}),
            mock.patch.object(importer, "_start_fresh_ghidra", return_value={}),
            mock.patch.object(importer, "_runtime_evidence", return_value={}),
            mock.patch.object(
                importer.ghidra_fid,
                "import_analyzed_objects",
                side_effect=RuntimeError("analysis timed out"),
            ),
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = importer.main(
                    [
                        str(self.inventory),
                        str(self.root / "project"),
                        "fresh_project",
                        str(receipt),
                        "--language",
                        "lang",
                        "--compiler-spec",
                        "compiler",
                        "--analysis-policy",
                        FID_BUILD_ANALYSIS_POLICY,
                    ]
                )

        self.assertEqual(status, 2)
        result = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"]["message"], "analysis timed out")


if __name__ == "__main__":
    unittest.main()
