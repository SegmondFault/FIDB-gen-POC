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

from scripts.capture_bsim_project import _run_logged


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
