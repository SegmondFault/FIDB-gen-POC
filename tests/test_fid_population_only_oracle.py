from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).parents[1] / "scripts/fid_population_only_oracle.py"
SPEC = importlib.util.spec_from_file_location("fid_population_only_oracle", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FidPopulationOnlyOracleTests(unittest.TestCase):
    def _project(self, root: Path, name: str = "frozen") -> Path:
        parent = root / "source"
        parent.mkdir()
        (parent / f"{name}.gpr").write_bytes(b"project")
        repository = parent / f"{name}.rep"
        (repository / "idata/00").mkdir(parents=True)
        (repository / "idata/00/00000001.prp").write_bytes(b"metadata")
        (repository / "idata/00/00000001.db").write_bytes(b"program")
        (repository / "empty").mkdir()
        return parent

    def _manifest(self, root: Path, names: tuple[str, ...]) -> Path:
        path = root / "objects.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": "fidb-pre-ghidra-object-set/v1",
                    "objects": [
                        {"position": position, "name": name}
                        for position, name in enumerate(names, start=1)
                    ],
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_copy_preserves_content_tree_and_empty_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._project(root)

            source_snapshot, copied_snapshot = MODULE._copy_frozen_project(
                source, "frozen", root / "copy"
            )

            self.assertEqual(source_snapshot, copied_snapshot)
            self.assertEqual(source_snapshot["files"], 3)
            self.assertEqual(source_snapshot["directories"], 4)
            self.assertEqual(source_snapshot["algorithm"], MODULE.TREE_HASH_ALGORITHM)
            self.assertTrue((root / "copy/frozen.rep/empty").is_dir())

    def test_project_snapshot_changes_with_file_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._project(root)
            before = MODULE._project_snapshot(source, "frozen")

            (source / "frozen.rep/idata/00/00000001.db").write_bytes(b"changed-more")
            after = MODULE._project_snapshot(source, "frozen")

            self.assertNotEqual(before["sha256"], after["sha256"])
            self.assertNotEqual(before["bytes"], after["bytes"])

    def test_project_snapshot_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._project(root)
            link = source / "frozen.rep/link"
            try:
                link.symlink_to("idata")
            except OSError as error:
                self.skipTest(f"symlinks unavailable: {error}")

            with self.assertRaisesRegex(ValueError, "symbolic link"):
                MODULE._project_snapshot(source, "frozen")

    def test_manifest_fixes_sorted_unique_expected_basenames(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = self._manifest(Path(temporary), ("second.o", "first.o"))

            names, manifest = MODULE._load_expected_basenames(path)

            self.assertEqual(names, ["first.o", "second.o"])
            self.assertEqual(
                manifest["schema_version"], "fidb-pre-ghidra-object-set/v1"
            )
            MODULE._validate_program_paths(["/first.o", "/second.o"], names)

    def test_program_paths_must_match_manifest(self):
        with self.assertRaisesRegex(RuntimeError, "missing=.*second.o"):
            MODULE._validate_program_paths(
                ["/first.o", "/unexpected.o"], ["first.o", "second.o"]
            )

    def test_start_ghidra_appends_vm_args_after_launcher_properties(self):
        launcher = mock.Mock()
        launcher.vm_args = ["-Dcpu.core.override="]

        def add_vmargs(*values):
            launcher.vm_args.extend(values)

        launcher.add_vmargs.side_effect = add_vmargs
        started_values = iter((False, True))
        with (
            mock.patch.object(MODULE.pyghidra, "started", side_effect=started_values),
            mock.patch.object(MODULE.jpype, "isJVMStarted", return_value=False),
            mock.patch.object(
                MODULE.pyghidra,
                "HeadlessPyGhidraLauncher",
                return_value=launcher,
            ),
            mock.patch.dict(MODULE.os.environ, {}, clear=False),
        ):
            evidence = MODULE._start_ghidra(
                Path("/opt/ghidra"),
                {"JAVA_HOME": "/example/java"},
                ["-Dcpu.core.override=1"],
            )

        self.assertEqual(
            evidence["final_launcher_vm_args"],
            ["-Dcpu.core.override=", "-Dcpu.core.override=1"],
        )
        self.assertEqual(evidence["appended_vm_args"], ["-Dcpu.core.override=1"])
        launcher.start.assert_called_once_with()

    def test_atomic_result_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "result.json"

            MODULE._write_json_atomic(path, {"complete": True})

            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8")), {"complete": True}
            )
            self.assertFalse((path.parent / ".result.json.part").exists())


if __name__ == "__main__":
    unittest.main()
