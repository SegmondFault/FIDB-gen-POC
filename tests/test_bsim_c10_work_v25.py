from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from scripts import bsim_c10_work_v25 as runner


class V25QualificationRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.plan_path = self.root / "bsim/backfill-c10-fresh-v25.toml"
        self.manifest_path = (
            self.root
            / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v25/materialized-plan.json"
        )
        self.runtime_root = self.manifest_path.parent
        self.report_root = self.root / "var/fidb-bsim/scheduled-c10-20261025-v25"
        self.service = self.root / runner.QUALIFICATION_SERVICE
        self.recorder = self.root / runner.QUALIFICATION_RECORDER
        for path in (self.plan_path, self.manifest_path, self.service, self.recorder):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.plan_path.write_text("id = 'fixture-v25'\n", encoding="utf-8")
        self.manifest_path.write_text('{"fixture":true}\n', encoding="utf-8")
        self.service.write_text("[Service]\nType=exec\n", encoding="utf-8")
        self.recorder.write_text("# recorder\n", encoding="utf-8")
        self.report_root.mkdir(parents=True)
        (self.runtime_root / "qualification-worker-runtime").mkdir()
        self.typed_canary_root = self.runtime_root / "typed-canary"
        self.typed_canary_root.mkdir()
        self.installed = self.root / "installed" / runner.QUALIFICATION_UNIT
        self.installed.parent.mkdir()
        self.installed.write_bytes(self.service.read_bytes())
        self.plan = {
            "outputs": {
                "runtime_root": runner.RUNTIME_RELATIVE.as_posix(),
                "report_root": runner.REPORT_RELATIVE.as_posix(),
            }
        }
        self.qualification = {
            "qualification_systemd_unit": runner.QUALIFICATION_UNIT,
            "qualification_service_template": runner.QUALIFICATION_SERVICE,
            "qualification_service_template_sha256": runner._sha256_file(self.service),
            "qualification_terminal_recorder": runner.QUALIFICATION_RECORDER,
            "qualification_terminal_recorder_sha256": runner._sha256_file(
                self.recorder
            ),
        }
        self.invocation = "a" * 32
        self.cgroup_path = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            + runner.QUALIFICATION_UNIT
        )
        self.proc_cgroup = self.root / "proc-self-cgroup"
        self.proc_cgroup.write_text(f"0::{self.cgroup_path}\n", encoding="utf-8")
        self.cgroup_root = self.root / "cgroup"
        cgroup = self.cgroup_root / self.cgroup_path.lstrip("/")
        cgroup.mkdir(parents=True)
        for name, value in (
            ("cpu.max", "400000 100000\n"),
            ("memory.high", f"{6 * 1024**3}\n"),
            ("memory.max", f"{8 * 1024**3}\n"),
            ("pids.max", "2048\n"),
        ):
            (cgroup / name).write_text(value, encoding="ascii")
        self.main_pid = 4242
        self.proc_root = self.root / "proc"
        process = self.proc_root / str(self.main_pid)
        process.mkdir(parents=True)
        (process / "cgroup").write_text(f"0::{self.cgroup_path}\n", encoding="utf-8")
        main_argv = runner._supervisor_command(
            self.root, self.plan_path, self.manifest_path
        )
        (process / "cmdline").write_bytes(
            b"\0".join(value.encode("utf-8") for value in main_argv) + b"\0"
        )
        self.mountinfo = self.root / "mountinfo"
        rows = [
            "1 0 0:1 / / ro,nosuid - btrfs /dev/root ro",
            "2 1 0:1 / /home ro,nosuid - btrfs /dev/root ro",
            "3 1 0:2 / /tmp ro,nosuid - tmpfs tmpfs ro",
            "4 1 0:1 / /var/tmp ro,nosuid - btrfs /dev/root ro",
            "5 1 0:3 / /dev/shm ro,nosuid - tmpfs tmpfs ro",
            "6 1 0:4 / /sys/fs/cgroup ro,nosuid - cgroup2 cgroup2 ro",
            (f"7 1 0:1 / {self.runtime_root} rw,nosuid " "- btrfs /dev/root rw"),
            (f"8 1 0:1 / {self.report_root} rw,nosuid " "- btrfs /dev/root rw"),
            (f"9 7 0:1 / {self.manifest_path} ro,nosuid " "- btrfs /dev/root ro"),
            (f"10 7 0:1 / {self.typed_canary_root} ro,nosuid " "- btrfs /dev/root ro"),
        ]
        self.mountinfo.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _systemctl_output(self) -> str:
        private = self.runtime_root / ".qualification-runtime"
        environment = " ".join(
            (
                "PATH=/usr/bin:/bin",
                "LANG=C",
                "LC_ALL=C",
                "TZ=UTC",
                f"TMPDIR={private / 'tmp'}",
                f"TMP={private / 'tmp'}",
                f"TEMP={private / 'tmp'}",
                f"HOME={private / 'home'}",
            )
        )
        pre = [
            f"/usr/bin/install -d -m 0700 {private / 'tmp'}",
            f"/usr/bin/install -d -m 0700 {private / 'home'}",
            (
                "/usr/bin/install -d -m 0700 "
                f"{self.runtime_root / 'qualification-worker-runtime'}"
            ),
        ]
        start = " ".join(
            runner._supervisor_command(self.root, self.plan_path, self.manifest_path)
        )
        stop = " ".join(
            runner._terminal_recorder_command(
                self.root,
                self.plan_path,
                self.manifest_path,
                self.runtime_root,
                self.report_root,
                self.installed,
            )
        )
        lines = [
            f"FragmentPath={self.installed}",
            "DropInPaths=",
            *[
                "ExecStartPre={ path=/usr/bin/install ; "
                f"argv[]={command} ; ignore_errors=no ; }}"
                for command in pre
            ],
            ("ExecStart={ path=/python ; " f"argv[]={start} ; ignore_errors=no ; }}"),
            # systemd 261 omits an empty ExecStartPost property.
            ("ExecStopPost={ path=/python ; " f"argv[]={stop} ; ignore_errors=no ; }}"),
            f"Environment={environment}",
            "UnsetEnvironment=" + " ".join(sorted(runner._OUTER_UNSET_ENVIRONMENT)),
            f"ControlGroup={self.cgroup_path}",
            f"MainPID={self.main_pid}",
            f"InvocationID={self.invocation}",
            "ActiveState=active",
            "SubState=running",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            f"ReadWritePaths={self.runtime_root} {self.report_root}",
            (
                f"ReadOnlyPaths={self.manifest_path} {self.typed_canary_root} "
                "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
            ),
            "PrivateTmp=no",
            "PrivateDevices=yes",
            "PrivateUsers=yes",
            "ProtectKernelTunables=yes",
            "NoNewPrivileges=yes",
            "SystemCallFilter=~mount umount",
            "RestrictNamespaces=yes",
            "LimitCORE=0",
        ]
        return "\n".join(lines) + "\n"

    def _runtime_document(self) -> dict[str, object]:
        completed = SimpleNamespace(returncode=0, stdout=self._systemctl_output())
        with patch.dict(
            runner.os.environ, {"INVOCATION_ID": self.invocation}, clear=True
        ):
            return runner._qualification_runtime_document(
                root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                plan=self.plan,
                qualification=self.qualification,
                installed_unit=self.installed,
                proc_cgroup=self.proc_cgroup,
                proc_mountinfo=self.mountinfo,
                proc_root=self.proc_root,
                cgroup_root=self.cgroup_root,
                run_command=lambda *args, **kwargs: completed,
            )

    def test_accepts_systemd_shaped_repeated_and_omitted_properties(self) -> None:
        document = self._runtime_document()

        self.assertEqual(runner.WORKER_RUNTIME_SCHEMA, document["schema_version"])
        self.assertEqual(self.invocation, document["invocation_id"])
        sandbox = document["sandbox"]
        self.assertIsInstance(sandbox, dict)
        assert isinstance(sandbox, dict)
        self.assertEqual(runner.QUALIFICATION_SANDBOX_SCHEMA, sandbox["schema_version"])
        properties = sandbox["properties"]
        assert isinstance(properties, dict)
        self.assertEqual("", properties["ExecStartPost"])
        self.assertEqual(3, len(properties["ExecStartPre"].splitlines()))
        namespace = sandbox["mount_namespace"]
        assert isinstance(namespace, dict)
        targets = namespace["targets"]
        assert isinstance(targets, dict)
        self.assertFalse(targets["materialized_manifest"]["writable"])
        self.assertFalse(targets["typed_canary_root"]["writable"])

    def test_create_only_runtime_receipt_rejects_another_invocation(self) -> None:
        path = self.runtime_root / "qualification-worker-runtime/runtime-evidence.json"
        first = self._runtime_document()
        runner._write_or_reuse_create_only(path, first)
        runner._write_or_reuse_create_only(path, first)
        original = path.read_bytes()
        second = json.loads(json.dumps(first))
        second["invocation_id"] = "b" * 32

        with self.assertRaisesRegex(runner.V25RunnerError, "conflicts"):
            runner._write_or_reuse_create_only(path, second)

        self.assertEqual(original, path.read_bytes())
        self.assertEqual(0o600, path.stat().st_mode & 0o777)

    def test_capture_command_always_binds_runtime_receipt(self) -> None:
        evidence = (
            self.runtime_root / "qualification-worker-runtime/runtime-evidence.json"
        ).resolve()
        digest = hashlib.sha256(b"receipt").hexdigest()

        command = runner._capture_command_with_runtime_evidence(
            command=["/python", "/capture.py", "seal.json", "output"],
            sealed_runtime={"python": "sealed"},
            evidence_path=evidence,
            evidence_sha256=digest,
            isolated_python_command=lambda runtime, script, *arguments: [
                "isolated",
                str(script),
                *arguments,
            ],
        )

        self.assertIn("--worker-runtime-evidence", command)
        self.assertEqual(str(evidence), command[-3])
        self.assertEqual("--expected-worker-runtime-sha256", command[-2])
        self.assertEqual(digest, command[-1])

    def test_runtime_receipt_path_rejects_symlinked_parent(self) -> None:
        evidence_parent = self.runtime_root / "qualification-worker-runtime"
        alternate = self.runtime_root / "alternate-runtime-evidence"
        evidence_parent.rmdir()
        alternate.mkdir()
        evidence_parent.symlink_to(alternate, target_is_directory=True)

        with self.assertRaisesRegex(runner.V25RunnerError, "traverses a symlink"):
            runner._write_or_reuse_create_only(
                self.root / runner.RUNTIME_EVIDENCE_RELATIVE,
                {"status": "pass"},
            )


if __name__ == "__main__":
    unittest.main()
