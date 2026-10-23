from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from scripts import record_bsim_typed_terminal_v21 as terminal


class TypedTerminalRecorderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.typed_root = self.root / "var/typed-canary"
        self.typed_root.mkdir(parents=True, mode=0o700)
        self.typed_root.chmod(0o700)
        self.result = self.typed_root / "typed-canary-result.json"
        self.result.write_text('{"status":"pass"}\n', encoding="utf-8")
        self.output = self.typed_root / "terminal-evidence.json"
        self.recorder = self.root / "scripts/record_bsim_typed_terminal_v21.py"
        self.recorder.parent.mkdir()
        self.recorder.write_text("# reviewed recorder\n", encoding="utf-8")
        self.unit = "fidb-bsim-typed-canary-v21.service"
        self.fragment = self.root / "user-units" / self.unit
        self.fragment.parent.mkdir()
        self.fragment.write_text("[Service]\nType=exec\n", encoding="utf-8")
        self.argv = [
            "--project-root",
            str(self.root),
            "--typed-root",
            str(self.typed_root),
            "--result",
            str(self.result),
            "--output",
            str(self.output),
            "--unit",
            self.unit,
            "--unit-fragment",
            str(self.fragment),
        ]

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _record(self, *, exit_status: str = "0") -> dict[str, object]:
        flags = SimpleNamespace(
            isolated=1,
            no_site=1,
            ignore_environment=1,
            dont_write_bytecode=1,
        )
        python = SimpleNamespace(
            flags=flags,
            pycache_prefix=terminal.PYCACHE_PREFIX,
        )
        environment = {
            "SERVICE_RESULT": "success",
            "EXIT_CODE": "exited",
            "EXIT_STATUS": exit_status,
            "INVOCATION_ID": "a" * 32,
        }
        with (
            patch.object(terminal, "PROJECT_ROOT", self.root),
            patch.object(terminal, "TYPED_ROOT", self.typed_root),
            patch.object(terminal, "RESULT_PATH", self.result),
            patch.object(terminal, "OUTPUT_PATH", self.output),
            patch.object(terminal, "UNIT", self.unit),
            patch.object(terminal, "UNIT_FRAGMENT", self.fragment),
            patch.object(terminal, "__file__", str(self.recorder)),
            patch.object(terminal, "sys", python),
            patch.dict(terminal.os.environ, environment, clear=True),
        ):
            return terminal.record(self.argv)

    def test_records_exact_success_and_refuses_replacement(self) -> None:
        document = self._record()
        self.assertEqual("pass", document["status"])
        self.assertEqual("success", document["service_result"])
        self.assertEqual("exited", document["exit_code"])
        self.assertEqual("0", document["exit_status"])
        self.assertEqual("a" * 32, document["invocation_id"])
        self.assertEqual(document, json.loads(self.output.read_text(encoding="utf-8")))
        self.assertEqual(0o600, self.output.stat().st_mode & 0o777)
        original = self.output.read_bytes()
        with self.assertRaisesRegex(terminal.TerminalEvidenceError, "replace"):
            self._record()
        self.assertEqual(original, self.output.read_bytes())

    def test_records_nonpass_as_retained_blocking_evidence(self) -> None:
        document = self._record(exit_status="9")
        self.assertEqual("fail", document["status"])
        self.assertEqual(["exit-status"], document["failures"])
        self.assertTrue(self.output.is_file())


if __name__ == "__main__":
    unittest.main()
