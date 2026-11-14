from __future__ import annotations

import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
import zipfile

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
BUILDER = runpy.run_path(
    str(REPOSITORY_ROOT / "scripts/build_ghidra_bsim_patched_runtime.py")
)


class GhidraPatchedRuntimeBuilderTests(unittest.TestCase):
    def test_reviewed_patch_and_builder_constants_are_exact(self) -> None:
        patch = REPOSITORY_ROOT / "patches/ghidra-12.2-bsim-cache-race.patch"
        self.assertEqual(
            BUILDER["PATCH_SHA256"], hashlib.sha256(patch.read_bytes()).hexdigest()
        )
        self.assertEqual(
            "b1cda80627f471da993492212e576c6e6d717fc83a9b3642b1f3cc57c2318a85",
            BUILDER["PATCHED_EXECUTION_MANIFEST_SHA256"],
        )

    def test_source_patch_requires_and_replaces_each_exact_anchor_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_zip = root / "SoftwareModeling-src.zip"
            with zipfile.ZipFile(source_zip, "w") as archive:
                for entry, (old, _new) in BUILDER["SOURCE_ENTRIES"].items():
                    archive.writestr(entry, f"class Reviewed {{\n{old}\n}}\n")
            output = root / "sources"
            paths = BUILDER["_prepare_sources"](source_zip, output)
            self.assertEqual(2, len(paths))
            for entry, (old, new) in BUILDER["SOURCE_ENTRIES"].items():
                text = (output / entry).read_text(encoding="utf-8")
                self.assertNotIn(old, text)
                self.assertEqual(1, text.count(new))

    def test_regular_tree_manifest_is_sorted_by_relative_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "z").write_bytes(b"last")
            (root / "a").write_bytes(b"first")
            lines = []
            for name in ("a", "z"):
                digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
                lines.append(f"{digest}  ./{name}\n".encode("utf-8"))
            expected = hashlib.sha256(b"".join(lines)).hexdigest()
            observed, count = BUILDER["_regular_tree_manifest_sha256"](root)
            self.assertEqual(2, count)
            self.assertEqual(expected, observed)


if __name__ == "__main__":
    unittest.main()
