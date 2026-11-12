from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from scripts import record_bsim_qualification_terminal_v32 as terminal


class QualificationTerminalRecorderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.runtime_root = self.root / "var/fidb-bsim/campaign-v32"
        self.report_root = self.root / "var/fidb-bsim/report-v32"
        self.progress_root = self.report_root / "supervisor-progress"
        self.runtime_root.mkdir(parents=True)
        self.progress_root.mkdir(parents=True)
        self.plan = self.root / "bsim/plan-v32.toml"
        self.manifest = self.runtime_root / "materialized-plan.json"
        self.runtime = (
            self.runtime_root / "qualification-worker-runtime/runtime-evidence.json"
        )
        self.runtime.parent.mkdir()
        self.output = self.runtime_root / "qualification-terminal-evidence.json"
        self.recorder = self.root / "scripts/record_bsim_qualification_terminal_v32.py"
        self.reviewed = self.root / "operations/fidb-bsim-qualification-v32.service"
        self.installed = self.root / "units/fidb-bsim-qualification-v32.service"
        for path in (self.plan, self.recorder, self.reviewed, self.installed):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.recorder.write_text("# reviewed recorder\n", encoding="utf-8")
        self.reviewed.write_text("[Service]\nType=exec\n", encoding="utf-8")
        self.installed.write_bytes(self.reviewed.read_bytes())
        recorder_sha = terminal._stable_reference(self.recorder, relative_to=self.root)[
            "sha256"
        ]
        service_sha = terminal._stable_reference(self.reviewed, relative_to=self.root)[
            "sha256"
        ]
        self.plan.write_text(
            "\n".join(
                (
                    f'id = "{terminal.CAMPAIGN_ID}"',
                    "",
                    "[qualification_execution]",
                    'qualification_terminal_recorder = "scripts/record_bsim_qualification_terminal_v32.py"',
                    f'qualification_terminal_recorder_sha256 = "{recorder_sha}"',
                    'qualification_service_template = "operations/fidb-bsim-qualification-v32.service"',
                    f'qualification_service_template_sha256 = "{service_sha}"',
                    f'qualification_systemd_unit = "{terminal.UNIT}"',
                    "",
                )
            ),
            encoding="utf-8",
        )
        self.plan_reference = terminal._stable_reference(
            self.plan, relative_to=self.root
        )
        assert self.plan_reference is not None
        self.plan_binding = terminal._authority_binding(self.plan_reference)
        self.manifest.write_text(
            json.dumps(
                {
                    "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
                    "campaign_id": terminal.CAMPAIGN_ID,
                    "state": "materialized-disarmed",
                    "plan": self.plan_binding,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        self.manifest_reference = terminal._stable_reference(
            self.manifest, relative_to=self.root
        )
        assert self.manifest_reference is not None
        self.manifest_binding = terminal._authority_binding(self.manifest_reference)
        reviewed_reference = terminal._stable_reference(
            self.reviewed, relative_to=self.root
        )
        installed_reference = terminal._stable_reference(
            self.installed, relative_to=None
        )
        assert reviewed_reference is not None
        assert installed_reference is not None
        self.invocation = "a" * 32
        self.runtime.write_text(
            json.dumps(
                {
                    "schema_version": terminal.RUNTIME_SCHEMA,
                    "status": "pass",
                    "unit": terminal.UNIT,
                    "invocation_id": self.invocation,
                    "sandbox": {
                        "schema_version": terminal.SANDBOX_SCHEMA,
                        "status": "pass",
                        "unit": terminal.UNIT,
                        "invocation_id": self.invocation,
                        "plan": self.plan_reference,
                        "manifest": self.manifest_reference,
                        "reviewed_fragment": reviewed_reference,
                        "fragment": installed_reference,
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        self.progress = self.progress_root / "000012-canaries-complete.json"
        self.progress.write_text(
            json.dumps(
                {
                    "schema_version": terminal.PROGRESS_SCHEMA,
                    "event": "canaries-complete",
                    "campaign_id": terminal.CAMPAIGN_ID,
                    "campaign_state": "disarmed",
                    "plan": self.plan_binding,
                    "manifest": self.manifest_binding,
                    "ledger_status": {
                        "snapshot": {
                            "campaign": {
                                "campaign_id": terminal.CAMPAIGN_ID,
                                "state": "disarmed",
                                "plan_sha256": self.plan_binding["sha256"],
                                "manifest_sha256": self.manifest_binding["sha256"],
                            },
                            "chunks": {
                                "complete": terminal.QUALIFICATION_CANARIES,
                                "planned": terminal.QUALIFICATION_PRODUCTION_CHUNKS,
                            },
                            "jobs": {
                                "complete": terminal.QUALIFICATION_CANARIES,
                                "planned": terminal.QUALIFICATION_JOBS
                                - terminal.QUALIFICATION_CANARIES,
                            },
                            "next_chunk": {
                                "chunk_id": "qualification-production-01-openssl",
                                "kind": "production",
                                "library_id": "openssl",
                                "state": "planned",
                            },
                            "qualifications": [
                                {
                                    "state": "qualified",
                                    "receipt_sha256": f"{ordinal:064x}",
                                }
                                for ordinal in range(
                                    1, terminal.QUALIFICATION_CANARIES + 1
                                )
                            ],
                            "running_chunks": [],
                        }
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        self.argv = [
            "--project-root",
            str(self.root),
            "--plan",
            str(self.plan),
            "--manifest",
            str(self.manifest),
            "--progress-root",
            str(self.progress_root),
            "--runtime-evidence",
            str(self.runtime),
            "--output",
            str(self.output),
            "--unit",
            terminal.UNIT,
            "--unit-fragment",
            str(self.installed),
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
        python = SimpleNamespace(flags=flags, pycache_prefix=terminal.PYCACHE_PREFIX)
        environment = {
            "SERVICE_RESULT": "success",
            "EXIT_CODE": "exited",
            "EXIT_STATUS": exit_status,
            "INVOCATION_ID": self.invocation,
        }
        with (
            patch.object(terminal, "PROJECT_ROOT", self.root),
            patch.object(terminal, "PLAN_PATH", self.plan),
            patch.object(terminal, "MANIFEST_PATH", self.manifest),
            patch.object(terminal, "PROGRESS_ROOT", self.progress_root),
            patch.object(terminal, "RUNTIME_EVIDENCE_PATH", self.runtime),
            patch.object(terminal, "OUTPUT_PATH", self.output),
            patch.object(terminal, "REVIEWED_UNIT_FRAGMENT", self.reviewed),
            patch.object(terminal, "UNIT_FRAGMENT", self.installed),
            patch.object(terminal, "__file__", str(self.recorder)),
            patch.object(terminal, "sys", python),
            patch.dict(terminal.os.environ, environment, clear=True),
        ):
            return terminal.record(self.argv)

    def test_records_complete_terminal_tuple_and_refuses_replacement(self) -> None:
        document = self._record()

        self.assertEqual("pass", document["status"])
        self.assertEqual("success", document["service_result"])
        self.assertEqual("exited", document["exit_code"])
        self.assertEqual("0", document["exit_status"])
        self.assertEqual(self.invocation, document["invocation_id"])
        self.assertIsNotNone(document["canaries_complete_progress"])
        self.assertEqual(document, json.loads(self.output.read_text(encoding="utf-8")))
        self.assertEqual(0o600, self.output.stat().st_mode & 0o777)
        original = self.output.read_bytes()
        with self.assertRaisesRegex(
            terminal.QualificationTerminalEvidenceError, "replace"
        ):
            self._record()
        self.assertEqual(original, self.output.read_bytes())

    def test_records_nonzero_exit_as_blocking_evidence(self) -> None:
        document = self._record(exit_status="9")

        self.assertEqual("fail", document["status"])
        self.assertIn("exit-status", document["failures"])
        self.assertTrue(self.output.is_file())

    def test_rejects_symlinked_runtime_evidence_ancestor(self) -> None:
        payload = self.runtime.read_bytes()
        evidence_root = self.runtime.parent
        alternate = self.runtime_root / "alternate-worker-runtime"
        self.runtime.unlink()
        evidence_root.rmdir()
        alternate.mkdir()
        (alternate / self.runtime.name).write_bytes(payload)
        evidence_root.symlink_to(alternate, target_is_directory=True)

        with self.assertRaisesRegex(
            terminal.QualificationTerminalEvidenceError, "traverses a symlink"
        ):
            self._record()

    def test_create_only_output_rejects_symlinked_ancestor(self) -> None:
        alternate = self.runtime_root / "alternate-terminal-root"
        alternate.mkdir()
        symlinked = self.runtime_root / "terminal-root"
        symlinked.symlink_to(alternate, target_is_directory=True)

        with self.assertRaisesRegex(
            terminal.QualificationTerminalEvidenceError, "traverses a symlink"
        ):
            terminal._write_create_only_atomic(
                symlinked / "qualification-terminal-evidence.json",
                {"status": "pass"},
            )


if __name__ == "__main__":
    unittest.main()
