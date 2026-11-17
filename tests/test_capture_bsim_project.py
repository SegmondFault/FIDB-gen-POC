from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts.capture_bsim_project import _h2_round_trip, _run_logged


class H2RoundTripTests(unittest.TestCase):
    def test_uses_one_bulk_dump_process_for_the_exact_semantic_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work_root = root / "capture" / "work" / "h2-round-trip"
            signature_directory = root / "signatures"
            signature_directory.mkdir()
            semantic_summary_path = root / "semantic-summary.json"
            semantic_summary_path.write_text("{}", encoding="utf-8")
            program_md5 = "a" * 32
            semantic_sha256 = "b" * 64
            normalized = {
                "programs": [
                    {
                        "semantic": {
                            "executable": {"executable_md5": program_md5},
                            "signature_version": {
                                "layout": 5,
                                "major": 1,
                                "minor": 0,
                                "settings": "medium_nosize",
                            },
                        },
                        "semantic_sha256": semantic_sha256,
                    }
                ],
                "semantic_sha256": "c" * 64,
            }
            dumped = {
                **normalized,
                "program_count": 1,
                "signature_count": 42,
                "omitted_function_count": 0,
            }
            observed_commands: list[list[str]] = []

            def completed_run(command: list[str], **_: object) -> dict[str, object]:
                observed_commands.append(command)
                return {"command": command, "returncode": 0}

            with (
                patch(
                    "scripts.capture_bsim_project._run_logged",
                    side_effect=completed_run,
                ),
                patch(
                    "scripts.capture_bsim_project.profile_signature_directory",
                    return_value=dumped,
                ),
            ):
                result = _h2_round_trip(
                    root / "ghidra/support/bsim",
                    signature_directory,
                    normalized,
                    semantic_summary_path,
                    work_root,
                    {},
                    60,
                    "medium_nosize",
                    root / "ghidra",
                    None,
                    ["-Xmx2G"],
                )

            self.assertEqual(len(observed_commands), 3)
            self.assertEqual(observed_commands[0][1], "createdatabase")
            self.assertEqual(observed_commands[1][1], "commitsigs")
            self.assertIn("bsim_bulk_dumpsigs.py", observed_commands[2][1])
            self.assertIn(str(semantic_summary_path), observed_commands[2])
            self.assertIn("--vm-arg=-Xmx2G", observed_commands[2])
            self.assertEqual(result["dump_mode"], "single-process-bulk-signatures")
            self.assertEqual(result["dump_process_count"], 1)
            self.assertEqual(len(result["commands"]), 3)


class LoggedSubprocessTests(unittest.TestCase):
    def test_completed_command_preserves_combined_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_path = Path(temporary) / "completed.log"
            result = _run_logged(
                [
                    sys.executable,
                    "-c",
                    "import sys; print('stdout', flush=True); "
                    "print('stderr', file=sys.stderr, flush=True); sys.exit(7)",
                ],
                environment=dict(os.environ),
                log_path=log_path,
                timeout_seconds=5,
            )

            self.assertEqual(result["returncode"], 7)
            self.assertFalse(result["timed_out"])
            self.assertFalse(result["process_group"]["term_sent"])
            self.assertFalse(result["process_group"]["kill_sent"])
            self.assertTrue(result["process_group"]["cleanup_confirmed"])
            self.assertEqual(log_path.read_text(encoding="utf-8"), "stdout\nstderr\n")

    def _run_terminal_receipt_hang(
        self, root: Path, payload: dict[str, object]
    ) -> tuple[dict[str, object], Path]:
        receipt_path = root / "terminal-receipt.json"
        log_path = root / "terminal-receipt.log"
        script = "\n".join(
            (
                "import json, os, signal, sys, time",
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
                "receipt, payload = sys.argv[1], json.loads(sys.argv[2])",
                "temporary = receipt + '.tmp'",
                "with open(temporary, 'x', encoding='utf-8') as stream:",
                "    json.dump(payload, stream, sort_keys=True)",
                "    stream.flush()",
                "    os.fsync(stream.fileno())",
                "os.link(temporary, receipt)",
                "os.unlink(temporary)",
                "print('receipt-published-before-jvm-hang', flush=True)",
                "time.sleep(60)",
            )
        )
        result = _run_logged(
            [sys.executable, "-c", script, str(receipt_path), json.dumps(payload)],
            environment=dict(os.environ),
            log_path=log_path,
            timeout_seconds=5,
            terminal_receipt_path=receipt_path,
            terminal_receipt_schema="fidb-test-terminal/v1",
            terminal_receipt_poll_seconds=0.02,
            terminal_receipt_exit_grace_seconds=0.05,
            terminal_receipt_termination_grace_seconds=0.05,
            terminal_receipt_kill_reap_seconds=1,
        )
        return result, log_path

    def test_failed_terminal_receipt_ends_useful_waiting_and_kills_hang(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result, log_path = self._run_terminal_receipt_hang(
                Path(temporary),
                {
                    "schema_version": "fidb-test-terminal/v1",
                    "status": "failed",
                    "error": {"type": "NativeThreadError", "message": "exhausted"},
                },
            )

            self.assertEqual(result["returncode"], 2)
            self.assertFalse(result["timed_out"])
            self.assertLess(result["wall_seconds"], 3)
            self.assertTrue(result["terminal_receipt"]["valid"])
            self.assertEqual(result["terminal_receipt"]["status"], "failed")
            self.assertTrue(result["terminal_receipt_triggered_cleanup"])
            self.assertTrue(result["process_group"]["term_sent"])
            self.assertTrue(result["process_group"]["kill_sent"])
            self.assertTrue(result["process_group"]["cleanup_confirmed"])
            log = log_path.read_text(encoding="utf-8")
            self.assertIn("terminal receipt detected: status=failed", log)
            self.assertIn("terminal receipt ended useful waiting", log)

    def test_pass_terminal_receipt_can_finish_despite_jvm_shutdown_hang(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result, _ = self._run_terminal_receipt_hang(
                Path(temporary),
                {
                    "schema_version": "fidb-test-terminal/v1",
                    "status": "pass",
                },
            )

            self.assertEqual(result["returncode"], 0)
            self.assertFalse(result["timed_out"])
            self.assertTrue(result["terminal_receipt"]["valid"])
            self.assertEqual(result["terminal_receipt"]["status"], "pass")
            self.assertTrue(result["terminal_receipt_triggered_cleanup"])
            self.assertTrue(result["process_group"]["cleanup_confirmed"])

    def test_invalid_terminal_receipt_fails_closed_and_cleans_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result, _ = self._run_terminal_receipt_hang(
                Path(temporary),
                {"schema_version": "wrong/v1", "status": "failed"},
            )

            self.assertEqual(result["returncode"], 125)
            self.assertFalse(result["terminal_receipt"]["valid"])
            self.assertIn("schema differs", result["terminal_receipt"]["validation_error"])
            self.assertTrue(result["terminal_receipt_triggered_cleanup"])
            self.assertTrue(result["process_group"]["cleanup_confirmed"])

    def test_timeout_terminates_cooperative_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_path = Path(temporary) / "cooperative.log"
            result = _run_logged(
                [
                    sys.executable,
                    "-c",
                    "import time; print('ready', flush=True); time.sleep(60)",
                ],
                environment=dict(os.environ),
                log_path=log_path,
                timeout_seconds=1,
                termination_grace_seconds=0.5,
                kill_reap_seconds=1,
            )

            self.assertEqual(result["returncode"], 124)
            self.assertTrue(result["timed_out"])
            self.assertTrue(result["process_group"]["term_sent"])
            self.assertFalse(result["process_group"]["kill_sent"])
            self.assertTrue(result["process_group"]["cleanup_confirmed"])
            log = log_path.read_text(encoding="utf-8")
            self.assertIn("ready", log)
            self.assertIn("sent SIGTERM to process group", log)
            self.assertIn("process-group cleanup confirmed", log)

    def test_external_sigterm_cleans_detached_stage_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_path = root / "stage.py"
            stage_path.write_text(
                "\n".join(
                    (
                        "import os, signal, subprocess, sys, time",
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
                        "child = subprocess.Popen([",
                        "    sys.executable, '-c',",
                        "    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',",
                        "])",
                        "with open(sys.argv[1], 'w', encoding='utf-8') as stream:",
                        "    stream.write(f'{os.getpgrp()} {child.pid}\\n')",
                        "print('external-termination-ready', flush=True)",
                        "time.sleep(60)",
                    )
                ),
                encoding="utf-8",
            )
            harness_path = root / "harness.py"
            harness_path.write_text(
                "\n".join(
                    (
                        "import json, os, sys",
                        "from pathlib import Path",
                        "sys.path.insert(0, sys.argv[1])",
                        "from scripts.capture_bsim_project import _run_logged",
                        "result = _run_logged(",
                        "    [sys.executable, sys.argv[2], sys.argv[3]],",
                        "    environment=dict(os.environ),",
                        "    log_path=Path(sys.argv[4]),",
                        "    timeout_seconds=60,",
                        "    external_termination_grace_seconds=0.1,",
                        "    external_kill_reap_seconds=1,",
                        ")",
                        "Path(sys.argv[5]).write_text(json.dumps(result), encoding='utf-8')",
                    )
                ),
                encoding="utf-8",
            )
            identity_path = root / "external-processes.txt"
            log_path = root / "external.log"
            result_path = root / "external-result.json"
            project_root = Path(__file__).resolve().parents[1]
            harness = subprocess.Popen(
                [
                    sys.executable,
                    str(harness_path),
                    str(project_root),
                    str(stage_path),
                    str(identity_path),
                    str(log_path),
                    str(result_path),
                ],
                cwd=project_root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            process_group_id: int | None = None
            try:
                deadline = time.monotonic() + 5
                while not identity_path.is_file() and time.monotonic() < deadline:
                    if harness.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(identity_path.is_file())
                process_group_id, descendant_pid = map(
                    int, identity_path.read_text(encoding="utf-8").split()
                )
                harness.send_signal(signal.SIGTERM)
                _, stderr = harness.communicate(timeout=5)
                self.assertEqual(harness.returncode, 0, stderr)

                result = json.loads(result_path.read_text(encoding="utf-8"))
                self.assertEqual(result["returncode"], 128 + signal.SIGTERM)
                self.assertEqual(result["external_signal"], "SIGTERM")
                self.assertTrue(result["process_group"]["term_sent"])
                self.assertTrue(result["process_group"]["kill_sent"])
                self.assertTrue(result["process_group"]["cleanup_confirmed"])
                self.assertFalse(Path(f"/proc/{descendant_pid}").exists())
                log = log_path.read_text(encoding="utf-8")
                self.assertIn("received SIGTERM", log)
                self.assertIn("sent SIGKILL to process group", log)
            finally:
                if harness.poll() is None:
                    harness.kill()
                harness.communicate(timeout=5)
                if process_group_id is None and identity_path.is_file():
                    process_group_id = int(
                        identity_path.read_text(encoding="utf-8").split()[0]
                    )
                if process_group_id is not None:
                    try:
                        os.killpg(process_group_id, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_timeout_kills_uncooperative_descendant_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            identity_path = root / "processes.txt"
            log_path = root / "uncooperative.log"
            script = "\n".join(
                (
                    "import os, signal, subprocess, sys, time",
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
                    "child = subprocess.Popen([",
                    "    sys.executable, '-c',",
                    "    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',",
                    "])",
                    "with open(sys.argv[1], 'w', encoding='utf-8') as stream:",
                    "    stream.write(f'{os.getpgrp()} {child.pid}\\n')",
                    "print('parent-and-descendant-ready', flush=True)",
                    "time.sleep(60)",
                )
            )
            process_group_id: int | None = None
            try:
                result = _run_logged(
                    [sys.executable, "-c", script, str(identity_path)],
                    environment=dict(os.environ),
                    log_path=log_path,
                    timeout_seconds=1,
                    termination_grace_seconds=0.1,
                    kill_reap_seconds=1,
                )
                process_group_id, descendant_pid = map(
                    int, identity_path.read_text(encoding="utf-8").split()
                )

                self.assertEqual(result["returncode"], 124)
                self.assertTrue(result["process_group"]["term_sent"])
                self.assertTrue(result["process_group"]["kill_sent"])
                self.assertTrue(result["process_group"]["cleanup_confirmed"])
                self.assertFalse(Path(f"/proc/{descendant_pid}").exists())
                log = log_path.read_text(encoding="utf-8")
                self.assertIn("parent-and-descendant-ready", log)
                self.assertIn("sent SIGTERM to process group", log)
                self.assertIn("sent SIGKILL to process group", log)
            finally:
                if process_group_id is None and identity_path.is_file():
                    process_group_id = int(
                        identity_path.read_text(encoding="utf-8").split()[0]
                    )
                if process_group_id is not None:
                    try:
                        os.killpg(process_group_id, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_keyboard_interrupt_kills_and_reaps_detached_stage_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_path = root / "stage.py"
            stage_path.write_text(
                "\n".join(
                    (
                        "import os, signal, subprocess, sys, time",
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
                        "child = subprocess.Popen([",
                        "    sys.executable, '-c',",
                        "    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',",
                        "])",
                        "with open(sys.argv[1], 'w', encoding='utf-8') as stream:",
                        "    stream.write(f'{os.getpgrp()} {child.pid}\\n')",
                        "print('keyboard-interrupt-ready', flush=True)",
                        "time.sleep(60)",
                    )
                ),
                encoding="utf-8",
            )
            harness_path = root / "harness.py"
            harness_path.write_text(
                "\n".join(
                    (
                        "import os, sys",
                        "from pathlib import Path",
                        "sys.path.insert(0, sys.argv[1])",
                        "from scripts.capture_bsim_project import _run_logged",
                        "try:",
                        "    _run_logged(",
                        "        [sys.executable, sys.argv[2], sys.argv[3]],",
                        "        environment=dict(os.environ),",
                        "        log_path=Path(sys.argv[4]),",
                        "        timeout_seconds=60,",
                        "        external_termination_grace_seconds=0.1,",
                        "        external_kill_reap_seconds=1,",
                        "    )",
                        "except KeyboardInterrupt:",
                        "    Path(sys.argv[5]).write_text('caught', encoding='utf-8')",
                    )
                ),
                encoding="utf-8",
            )
            identity_path = root / "keyboard-processes.txt"
            log_path = root / "keyboard.log"
            caught_path = root / "keyboard-caught"
            project_root = Path(__file__).resolve().parents[1]
            harness = subprocess.Popen(
                [
                    sys.executable,
                    str(harness_path),
                    str(project_root),
                    str(stage_path),
                    str(identity_path),
                    str(log_path),
                    str(caught_path),
                ],
                cwd=project_root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            process_group_id: int | None = None
            try:
                deadline = time.monotonic() + 5
                while not identity_path.is_file() and time.monotonic() < deadline:
                    if harness.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(identity_path.is_file())
                process_group_id, descendant_pid = map(
                    int, identity_path.read_text(encoding="utf-8").split()
                )
                harness.send_signal(signal.SIGINT)
                _, stderr = harness.communicate(timeout=5)
                self.assertEqual(harness.returncode, 0, stderr)
                self.assertTrue(caught_path.is_file())
                self.assertFalse(Path(f"/proc/{descendant_pid}").exists())
                log = log_path.read_text(encoding="utf-8")
                self.assertIn("interrupted by KeyboardInterrupt", log)
                self.assertIn("process-group cleanup confirmed", log)
            finally:
                if harness.poll() is None:
                    harness.kill()
                harness.communicate(timeout=5)
                if process_group_id is None and identity_path.is_file():
                    process_group_id = int(
                        identity_path.read_text(encoding="utf-8").split()[0]
                    )
                if process_group_id is not None:
                    try:
                        os.killpg(process_group_id, signal.SIGKILL)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
