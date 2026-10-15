from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).parents[1] / "scripts/fid_build_object_set_oracle.py"
SPEC = importlib.util.spec_from_file_location("fid_build_object_set_oracle", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FidBuildObjectSetOracleTests(unittest.TestCase):
    def _fixture(self, root: Path) -> Path:
        objects = root / "objects"
        objects.mkdir()
        first = objects / "first.o"
        second = objects / "second.o"
        first.write_bytes(b"first")
        second.write_bytes(b"second")
        manifest = {
            "schema_version": "fidb-pre-ghidra-object-set/v1",
            "library": "example-1.0",
            "route": "example-route",
            "treatment": "optimization_o0",
            "objects": [
                {
                    "position": position,
                    "path": str(path.relative_to(root)),
                    "name": path.name,
                    "bytes": path.stat().st_size,
                    "sha256": MODULE._sha256(path),
                }
                for position, path in enumerate((first, second), start=1)
            ],
        }
        path = root / "objects.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    def test_load_objects_verifies_ordered_content_addressed_set(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest_path = self._fixture(Path(temporary))

            manifest, objects = MODULE._load_objects(manifest_path)

            self.assertEqual(manifest["route"], "example-route")
            self.assertEqual([path.name for path in objects], ["first.o", "second.o"])

    def test_load_objects_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest_path = self._fixture(root)
            (root / "objects/second.o").write_bytes(b"changed")

            with self.assertRaisesRegex(ValueError, "identity changed|digest changed"):
                MODULE._load_objects(manifest_path)

    def test_start_ghidra_appends_override_after_launcher_defaults(self):
        launcher = mock.Mock()
        launcher.vm_args = ["-Dcpu.core.override="]

        def add_vmargs(*values):
            launcher.vm_args.extend(values)

        launcher.add_vmargs.side_effect = add_vmargs
        with (
            mock.patch.object(MODULE.pyghidra, "started", return_value=False),
            mock.patch.object(
                MODULE.pyghidra,
                "HeadlessPyGhidraLauncher",
                return_value=launcher,
            ),
            mock.patch.dict(MODULE.os.environ, {}, clear=False),
        ):
            started, vm_args = MODULE._start_ghidra(
                Path("/opt/ghidra"),
                {"JAVA_HOME": "/example/java"},
                ["-Dcpu.core.override=1"],
            )

        self.assertTrue(started)
        self.assertEqual(
            vm_args,
            ["-Dcpu.core.override=", "-Dcpu.core.override=1"],
        )
        launcher.start.assert_called_once_with()

    def test_start_ghidra_rejects_vm_args_after_jvm_start(self):
        with mock.patch.object(MODULE.pyghidra, "started", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "require a fresh JVM"):
                MODULE._start_ghidra(
                    Path("/opt/ghidra"),
                    {},
                    ["-Dcpu.core.override=1"],
                )


if __name__ == "__main__":
    unittest.main()
