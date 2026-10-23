from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.bsim_bulk_dumpsigs import (
    load_expected_md5s,
    prepare_output_directory,
    validate_dump_set,
)


class BulkDumpAttributionTests(unittest.TestCase):
    def test_reused_design_sources_are_pinned_and_packaged(self) -> None:
        project_root = Path(__file__).resolve().parents[1]
        notice = (project_root / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("43fcb47ff559c088de1cf683789da53f28e6b02d", notice)
        self.assertIn("8ca9077040cc43cd790babcfccf19475622a3e9a", notice)
        metadata = (project_root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('license-files = ["LICENSE", "NOTICE"]', metadata)


class BulkDumpInputTests(unittest.TestCase):
    def _summary(
        self, root: Path, values: list[str], *, count: int | None = None
    ) -> Path:
        path = root / "semantic-summary.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": "fidb-bsim-semantic-summary/v2",
                    "program_count": len(values) if count is None else count,
                    "programs": [{"executable_md5": value} for value in values],
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_loads_a_sorted_exact_md5_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = ["b" * 32, "0" * 32, "a" * 32]
            self.assertEqual(
                load_expected_md5s(self._summary(root, values)), sorted(values)
            )

    def test_rejects_duplicate_or_malformed_md5s(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            duplicate = self._summary(root, ["a" * 32, "a" * 32])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_expected_md5s(duplicate)
            malformed = self._summary(root, ["A" * 32])
            with self.assertRaisesRegex(ValueError, "invalid MD5"):
                load_expected_md5s(malformed)

    def test_rejects_an_inconsistent_program_count(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "count is inconsistent"):
                load_expected_md5s(self._summary(root, ["a" * 32], count=2))


class BulkDumpOutputTests(unittest.TestCase):
    def test_requires_an_empty_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "dump"
            self.assertEqual(prepare_output_directory(output), output.resolve())
            (output / "existing").write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not empty"):
                prepare_output_directory(output)

    def test_validates_the_exact_dump_member_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            values = ["0" * 32, "a" * 32]
            for value in values:
                (output / f"sigs_{value}").write_text(
                    "<description/>", encoding="utf-8"
                )
            validate_dump_set(output, values)
            (output / "unexpected").write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "differs"):
                validate_dump_set(output, values)


if __name__ == "__main__":
    unittest.main()
