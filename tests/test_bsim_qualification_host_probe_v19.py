from __future__ import annotations

import copy
import hashlib
import json
import os
import errno
from pathlib import Path
import shutil
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import bsim_capture_verify
from fidb_poc import bsim_runtime
from scripts import bsim_c10_work_v19 as runner
from scripts import probe_bsim_qualification_v19 as probe
from scripts import record_bsim_qualification_terminal_v19 as recorder


class QualificationHostProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.project_patch = patch.object(probe, "PROJECT_ROOT", self.root)
        self.project_patch.start()
        for relative in (
            probe.PROBE_SCRIPT,
            probe.V19_RUNNER,
            probe.V19_TERMINAL_RECORDER,
            Path("src/fidb_poc/__init__.py"),
            probe.RUNTIME_MODULE,
        ):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = Path(__file__).resolve().parents[1] / relative
            destination.write_bytes(source.read_bytes())
        python = self.root / ".venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text("probe python placeholder\n", encoding="utf-8")
        self.token = "a" * 32
        self.paths = probe.ProbePaths.for_token(self.root, self.token)
        self.invocation = "b" * 32
        self.cgroup_path = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/" + self.paths.unit
        )

    def _git_inspector(
        self, paths: probe.ProbePaths, revision: str
    ) -> dict[str, object]:
        self.assertIn(revision, {"HEAD", "d" * 40})
        files = {}
        for spelling in probe.SOURCE_GIT_PATHS:
            path = paths.root / spelling
            payload = path.read_bytes()
            blob = hashlib.sha1(
                f"blob {len(payload)}\0".encode("ascii") + payload
            ).hexdigest()
            files[spelling] = {
                "mode": "100755" if path.stat().st_mode & 0o111 else "100644",
                "blob": blob,
                "working": probe._stable_reference(path, relative_to=paths.root),
            }
        return {
            "schema_version": probe.SOURCE_GIT_SCHEMA,
            "status": "exact-head",
            "object_format": "sha1",
            "commit": "d" * 40,
            "tool": probe._stable_reference(Path("/usr/bin/git"), relative_to=None),
            "files": files,
        }

    def tearDown(self) -> None:
        self.project_patch.stop()
        self.temporary.cleanup()

    def _prepare(self) -> dict[str, object]:
        return probe.prepare_probe(self.paths, git_inspector=self._git_inspector)

    def test_command_is_exact_transient_scratch_only_boundary(self) -> None:
        command = probe.build_systemd_run_argv(self.paths)
        rendered = "\n".join(command)

        self.assertEqual("/usr/bin/systemd-run", command[0])
        for option in ("--user", "--wait", "--collect", "--no-pager"):
            self.assertIn(option, command)
        self.assertIn("--property=Type=exec", command)
        self.assertIn("--property=CPUQuota=400%", command)
        self.assertIn("--property=RuntimeMaxSec=300", command)
        self.assertIn("--property=MemoryHigh=6G", command)
        self.assertIn("--property=MemoryMax=8G", command)
        self.assertIn("--property=TasksMax=2048", command)
        self.assertIn("--property=KillMode=control-group", command)
        self.assertIn("--property=ProtectSystem=strict", command)
        self.assertIn("--property=ProtectHome=read-only", command)
        self.assertIn("--property=SystemCallFilter=~@mount", command)
        self.assertIn("--property=RestrictNamespaces=yes", command)
        self.assertIn("--property=LimitCORE=0", command)
        self.assertIn(
            f"--property=ReadWritePaths={self.paths.runtime} {self.paths.report}",
            command,
        )
        self.assertIn(str(self.paths.manifest), rendered)
        self.assertIn(str(self.paths.typed_root), rendered)
        self.assertIn("ExecStopPost=", rendered)
        self.assertIn("record-terminal", rendered)
        self.assertNotIn("RemainAfterExit", rendered)
        self.assertNotIn("coordinator.sqlite3", rendered)
        self.assertNotIn("qualification-ledger.sqlite3", rendered)
        self.assertNotIn("c10-bsim-fresh-sealed-generation-v17", rendered)
        self.assertNotIn("c10-bsim-fresh-sealed-generation-v19", rendered)

    def test_prepare_is_create_only_and_never_creates_a_ledger(self) -> None:
        authority = self._prepare()

        self.assertEqual(probe.AUTHORITY_SCHEMA, authority["schema_version"])
        self.assertEqual("none", authority["admission_effect"])
        self.assertTrue(self.paths.runtime.is_dir())
        self.assertTrue(self.paths.report.is_dir())
        self.assertTrue(self.paths.manifest.is_file())
        self.assertTrue(self.paths.typed_sentinel.is_file())
        self.assertTrue(self.paths.project_sentinel.is_file())
        self.assertEqual(
            authority,
            probe.load_probe_authority(self.paths, git_inspector=self._git_inspector),
        )
        self.assertFalse((self.paths.runtime / "coordinator.sqlite3").exists())
        self.assertFalse((self.paths.runtime / "qualification-ledger.sqlite3").exists())
        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "already exists"
        ):
            probe.prepare_probe(self.paths, git_inspector=self._git_inspector)

    def test_git_failure_precedes_all_probe_writes_and_plan_stays_pure(self) -> None:
        with patch.object(
            probe,
            "_source_git_authority",
            side_effect=AssertionError("plan consulted Git"),
        ):
            plan = probe._plan(self.paths)
        self.assertEqual("none", plan["admission_effect"])
        self.assertFalse(self.paths.base.exists())

        def rejected_git(_paths: probe.ProbePaths, _revision: str) -> dict[str, object]:
            raise probe.QualificationHostProbeError("dirty probe source")

        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "dirty probe source"
        ):
            probe.prepare_probe(self.paths, git_inspector=rejected_git)
        self.assertFalse(self.paths.base.exists())

    @patch.object(
        probe,
        "REVIEWED_GIT_SHA256",
        hashlib.sha256(Path("/usr/bin/git").read_bytes()).hexdigest(),
    )
    def test_source_git_gate_requires_normal_exact_head_files(self) -> None:
        rows = {}
        for spelling in probe.SOURCE_GIT_PATHS:
            path = self.root / spelling
            payload = path.read_bytes()
            mode = "100755" if path.stat().st_mode & 0o111 else "100644"
            blob = hashlib.sha1(
                f"blob {len(payload)}\0".encode("ascii") + payload
            ).hexdigest()
            rows[spelling] = (mode, blob)

        def git_result(
            command: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            arguments = command[3:]
            if arguments == ["rev-parse", "--show-object-format"]:
                output = "sha1\n"
            elif arguments == ["rev-parse", "--verify", "HEAD^{commit}"]:
                output = "d" * 40 + "\n"
            elif arguments[:4] == ["ls-files", "-v", "-z", "--"]:
                output = "".join(f"H {name}\0" for name in probe.SOURCE_GIT_PATHS)
            elif arguments[:4] == ["ls-files", "--stage", "-z", "--"]:
                output = "".join(
                    f"{rows[name][0]} {rows[name][1]} 0\t{name}\0"
                    for name in probe.SOURCE_GIT_PATHS
                )
            elif arguments[:5] == [
                "ls-tree",
                "-r",
                "-z",
                "--full-tree",
                "d" * 40,
            ]:
                output = "".join(
                    f"{rows[name][0]} blob {rows[name][1]}\t{name}\0"
                    for name in probe.SOURCE_GIT_PATHS
                )
            else:
                self.fail(f"unexpected Git command: {arguments}")
            return subprocess.CompletedProcess(command, 0, output, "")

        authority = probe._source_git_authority(self.paths, run_command=git_result)
        self.assertEqual("d" * 40, authority["commit"])
        self.assertEqual(set(probe.SOURCE_GIT_PATHS), set(authority["files"]))
        self.assertEqual(probe.REVIEWED_GIT_SHA256, authority["tool"]["sha256"])

        def abnormal_flags(
            command: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            completed = git_result(command, **kwargs)
            if command[3:7] == ["ls-files", "-v", "-z", "--"]:
                completed.stdout = completed.stdout.replace("H ", "S ", 1)
            return completed

        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "abnormal Git index flag"
        ):
            probe._source_git_authority(self.paths, run_command=abnormal_flags)

        for relative in (probe.V19_RUNNER, Path("src/fidb_poc/__init__.py")):
            with self.subTest(dirty_source=relative.as_posix()):
                source_path = self.root / relative
                original = source_path.read_bytes()
                source_path.write_bytes(original + b"# dirty\n")
                with self.assertRaisesRegex(
                    probe.QualificationHostProbeError, "working bytes differ"
                ):
                    probe._source_git_authority(self.paths, run_command=git_result)
                source_path.write_bytes(original)

    def test_recorded_git_identity_allows_head_only_to_advance(self) -> None:
        recorded = self._git_inspector(self.paths, "HEAD")

        def advanced_head(paths: probe.ProbePaths, revision: str) -> dict[str, object]:
            result = self._git_inspector(paths, revision)
            if revision == "HEAD":
                result["commit"] = "e" * 40
            return result

        self.assertEqual(
            recorded,
            probe._validate_source_git_authority(
                self.paths,
                recorded,
                inspector=advanced_head,
                relation_checker=lambda _paths, _ancestor, _descendant: True,
            ),
        )

        def changed_head(paths: probe.ProbePaths, revision: str) -> dict[str, object]:
            result = advanced_head(paths, revision)
            if revision == "HEAD":
                result["files"] = copy.deepcopy(result["files"])
                result["files"][probe.V19_RUNNER.as_posix()]["blob"] = "0" * 40
            return result

        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "identity changed"
        ):
            probe._validate_source_git_authority(
                self.paths,
                recorded,
                inspector=changed_head,
                relation_checker=lambda _paths, _ancestor, _descendant: True,
            )

        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "does not descend"
        ):
            probe._validate_source_git_authority(
                self.paths,
                recorded,
                inspector=advanced_head,
                relation_checker=lambda _paths, _ancestor, _descendant: False,
            )

    def test_failed_launch_retains_journal_before_missing_terminal_fails(self) -> None:
        for timed_out, token in ((False, "a" * 32), (True, "c" * 32)):
            with self.subTest(timed_out=timed_out):
                paths = probe.ProbePaths.for_token(self.root, token)
                calls = []
                journal = (
                    json.dumps(
                        {
                            "_SYSTEMD_INVOCATION_ID": self.invocation,
                            "MESSAGE": "failed probe",
                        }
                    )
                    + "\n"
                )

                def failed_service(
                    command: list[str], **kwargs: object
                ) -> subprocess.CompletedProcess[str]:
                    calls.append((command, kwargs))
                    if command[0] == "/usr/bin/systemd-run":
                        if timed_out:
                            raise subprocess.TimeoutExpired(
                                command,
                                probe.SYSTEMD_RUN_TIMEOUT_SECONDS,
                                output="partial output",
                                stderr="client timeout",
                            )
                        return subprocess.CompletedProcess(
                            command, 23, "failed output", "service failed"
                        )
                    if command[0] == "/usr/bin/journalctl":
                        return subprocess.CompletedProcess(command, 0, journal, "")
                    self.fail(f"unexpected probe command: {command}")

                with self.assertRaisesRegex(
                    probe.QualificationHostProbeError,
                    "terminal evidence.*journal were retained",
                ):
                    probe.run_probe(
                        paths,
                        execute=True,
                        run_command=failed_service,
                        git_inspector=self._git_inspector,
                    )
                self.assertEqual("/usr/bin/systemd-run", calls[0][0][0])
                self.assertEqual(
                    probe.SYSTEMD_RUN_TIMEOUT_SECONDS, calls[0][1]["timeout"]
                )
                self.assertEqual(3, len(calls))
                launcher = probe._load_json(paths.launcher, "launcher")
                self.assertEqual("fail", launcher["status"])
                self.assertEqual(self.invocation, launcher["invocation_id"])
                self.assertEqual(timed_out, launcher["timed_out"])
                self.assertEqual(124 if timed_out else 23, launcher["returncode"])
                self.assertEqual(journal, paths.journal.read_text(encoding="utf-8"))

    def test_rejects_invalid_token_and_symlinked_probe_parent(self) -> None:
        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "32 lowercase hexadecimal"
        ):
            probe.ProbePaths.for_token(self.root, "NOT-A-TOKEN")

        parent = self.root / probe.PROBE_PARENT_RELATIVE
        parent.parent.mkdir(parents=True)
        alternate = self.root / "alternate-probe-root"
        alternate.mkdir()
        parent.symlink_to(alternate, target_is_directory=True)
        with self.assertRaisesRegex(probe.QualificationHostProbeError, "symlink"):
            probe.ProbePaths.for_token(self.root, "c" * 32)

    def _systemd_fixture(self) -> tuple[Path, Path, Path, str]:
        self._prepare()
        transient_root = self.root / "transient"
        transient_root.mkdir()
        fragment = transient_root / self.paths.unit
        fragment.write_text(
            "# This is a transient unit file.\n[Service]\nType=exec\n",
            encoding="utf-8",
        )
        proc_root = self.root / "proc"
        process = proc_root / str(os.getpid())
        process.mkdir(parents=True)
        (process / "cgroup").write_text(f"0::{self.cgroup_path}\n", encoding="utf-8")
        (process / "cmdline").write_bytes(
            b"\0".join(
                value.encode("utf-8")
                for value in probe._isolated_command(self.paths, "inside")
            )
            + b"\0"
        )
        environment = " ".join(
            f"{name}={value}"
            for name, value in probe._expected_environment(self.paths).items()
        )
        start = " ".join(probe._isolated_command(self.paths, "inside"))
        stop = " ".join(probe._terminal_command(self.paths))
        output = "\n".join(
            (
                "Transient=yes",
                f"FragmentPath={fragment}",
                "DropInPaths=",
                "Type=exec",
                (
                    "ExecStart={ path=/python ; "
                    f"argv[]={start} ; ignore_errors=no ; }}"
                ),
                # systemd 261 omits the empty ExecStartPost complex-array row.
                (
                    "ExecStopPost={ path=/python ; "
                    f"argv[]={stop} ; ignore_errors=no ; }}"
                ),
                f"Environment={environment}",
                "UnsetEnvironment=" + " ".join(sorted(probe.OUTER_UNSET_ENVIRONMENT)),
                f"WorkingDirectory={self.root}",
                f"ControlGroup={self.cgroup_path}",
                f"MainPID={os.getpid()}",
                f"InvocationID={self.invocation}",
                "ActiveState=active",
                "SubState=running",
                "CPUQuotaPerSecUSec=4s",
                f"MemoryHigh={6 * 1024**3}",
                f"MemoryMax={8 * 1024**3}",
                "TasksMax=2048",
                "Restart=no",
                "RuntimeMaxUSec=5min",
                "TimeoutStopUSec=3min",
                "KillMode=control-group",
                "ProtectSystem=strict",
                "ProtectHome=read-only",
                f"ReadWritePaths={self.paths.runtime} {self.paths.report}",
                (
                    f"ReadOnlyPaths={self.paths.manifest} {self.paths.typed_root} "
                    "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
                ),
                "PrivateTmp=no",
                "PrivateDevices=yes",
                "PrivateUsers=yes",
                "ProtectKernelTunables=yes",
                "NoNewPrivileges=yes",
                f"SystemCallFilter={probe.EXPECTED_MOUNT_SYSTEM_CALL_FILTER}",
                "RestrictNamespaces=yes",
                "LimitCORE=0",
                "CollectMode=inactive-or-failed",
                "StandardOutput=journal",
                "StandardError=journal",
                "",
            )
        )
        return transient_root, proc_root, fragment, output

    def test_accepts_host_shaped_omitted_execstartpost(self) -> None:
        transient_root, proc_root, fragment, output = self._systemd_fixture()
        completed = SimpleNamespace(returncode=0, stdout=output)

        sandbox = probe._effective_systemd_sandbox(
            self.paths,
            runner=runner,
            invocation_id=self.invocation,
            cgroup_path=self.cgroup_path,
            run_command=lambda *args, **kwargs: completed,
            proc_root=proc_root,
            transient_root=transient_root,
        )

        properties = sandbox["properties"]
        self.assertIsInstance(properties, dict)
        assert isinstance(properties, dict)
        self.assertEqual("", properties["ExecStartPost"])
        self.assertEqual(
            hashlib.sha256(fragment.read_bytes()).hexdigest(),
            sandbox["fragment"]["sha256"],
        )

    def test_rejects_repeated_scalar_systemd_property(self) -> None:
        transient_root, proc_root, _fragment, output = self._systemd_fixture()
        output += "MemoryMax=8589934592\n"
        completed = SimpleNamespace(returncode=0, stdout=output)

        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "repeats scalar"
        ):
            probe._effective_systemd_sandbox(
                self.paths,
                runner=runner,
                invocation_id=self.invocation,
                cgroup_path=self.cgroup_path,
                run_command=lambda *args, **kwargs: completed,
                proc_root=proc_root,
                transient_root=transient_root,
            )

    def test_checks_property_and_cgroup_resource_limits(self) -> None:
        cgroup_root = self.root / "cgroup"
        directory = cgroup_root / self.cgroup_path.lstrip("/")
        directory.mkdir(parents=True)
        for name, value in (
            ("cpu.max", "400000 100000\n"),
            ("memory.high", f"{6 * 1024**3}\n"),
            ("memory.max", f"{8 * 1024**3}\n"),
            ("pids.max", "2048\n"),
        ):
            (directory / name).write_text(value, encoding="ascii")

        limits = probe._cgroup_limits(
            self.paths, self.cgroup_path, cgroup_root=cgroup_root
        )
        self.assertEqual(4, limits["cpu_quota_ratio"])
        self.assertEqual(6 * 1024**3, limits["memory_high"])
        (directory / "pids.max").write_text("2049\n", encoding="ascii")
        with self.assertRaisesRegex(probe.QualificationHostProbeError, "2048"):
            probe._cgroup_limits(self.paths, self.cgroup_path, cgroup_root=cgroup_root)

    def test_denied_write_requires_protection_errno(self) -> None:
        target = self.root / "denied"
        denied = OSError(errno.EROFS, "read-only")
        with patch.object(probe.os, "open", side_effect=denied):
            result = probe._denied_write(target, create=True)
        self.assertTrue(result["denied"])
        self.assertEqual(errno.EROFS, result["errno"])

        target.write_text("unexpected\n", encoding="utf-8")
        with self.assertRaisesRegex(
            probe.QualificationHostProbeError, "unexpectedly allowed"
        ):
            probe._denied_write(target, create=False)

    def test_real_v19_capture_wrapper_binds_only_probe_receipt(self) -> None:
        self._prepare()
        receipt = {"schema_version": probe.WORKER_RUNTIME_SCHEMA, "status": "pass"}
        probe._write_json_create_only(self.paths.runtime_evidence, receipt)
        digest = hashlib.sha256(self.paths.runtime_evidence.read_bytes()).hexdigest()
        base = [
            str(self.root / ".venv/bin/python"),
            str(self.root / probe.PROBE_SCRIPT),
            "--project-root",
            str(self.root),
            "--token",
            self.token,
            "dummy-capture",
        ]

        command = runner._capture_command_with_runtime_evidence(
            command=base,
            sealed_runtime={
                "python": {"executable": str(self.root / ".venv/bin/python")}
            },
            evidence_path=self.paths.runtime_evidence,
            evidence_sha256=digest,
            isolated_python_command=bsim_runtime.isolated_python_command,
        )

        self.assertEqual(1, command.count("--worker-runtime-evidence"))
        self.assertEqual(str(self.paths.runtime_evidence), command[-3])
        self.assertEqual("--expected-worker-runtime-sha256", command[-2])
        self.assertEqual(digest, command[-1])
        self.assertNotIn(str(self.paths.typed_decoy), command)
        self.assertNotIn(str(self.paths.production_decoy), command)

    def test_probe_sandbox_cannot_substitute_for_any_canonical_worker_class(
        self,
    ) -> None:
        capture = {
            "execution_environment": {
                "worker_runtime": {
                    "document": {"sandbox": {"schema_version": probe.SANDBOX_SCHEMA}}
                }
            }
        }
        for schema in (
            "fidb-bsim-typed-canary-systemd-sandbox/v1",
            "fidb-bsim-production-systemd-sandbox/v1",
            "fidb-bsim-qualification-systemd-sandbox/v1",
        ):
            with (
                self.subTest(schema=schema),
                self.assertRaisesRegex(
                    bsim_capture_verify.BSimCaptureVerificationError,
                    "sandbox class differs",
                ),
            ):
                bsim_capture_verify._add_worker_fragment_authority(
                    {},
                    project_root=self.root,
                    capture=capture,
                    plan={},
                    expected_sandbox_schema=schema,
                )

    def _seed_success_chain(self) -> dict[str, dict[str, object]]:
        self._prepare()
        transient_root = self.root / "success-transient"
        transient_root.mkdir()
        fragment = transient_root / self.paths.unit
        fragment.write_text(
            "# This is a transient unit file.\n[Service]\nType=exec\n",
            encoding="utf-8",
        )
        self.success_transient_root = transient_root
        main_pid = 100
        child = {
            "role": "child",
            "pid": 101,
            "parent_pid": main_pid,
            "invocation_id": self.invocation,
            "cgroup_path": self.cgroup_path,
            "argv": probe._isolated_command(
                self.paths, "descendant", "--role", "child"
            ),
        }
        grandchild = probe._domain_document(
            "fidb-bsim-qualification-host-probe-grandchild-v1",
            {
                "schema_version": ("fidb-bsim-qualification-host-probe-process/v1"),
                "status": "pass",
                "role": "grandchild",
                "pid": 102,
                "parent_pid": 101,
                "invocation_id": self.invocation,
                "cgroup_path": self.cgroup_path,
                "argv": probe._isolated_command(
                    self.paths, "descendant", "--role", "grandchild"
                ),
            },
        )
        descendants = probe._domain_document(
            "fidb-bsim-qualification-host-probe-descendants-v1",
            {
                "schema_version": probe.DESCENDANTS_SCHEMA,
                "status": "pass",
                "unit": self.paths.unit,
                "invocation_id": self.invocation,
                "cgroup_path": self.cgroup_path,
                "child": child,
                "grandchild": grandchild,
            },
        )
        probe._write_json_create_only(self.paths.descendants, descendants)
        probe._write_json_create_only(
            self.paths.runtime_write,
            {
                "schema_version": "fidb-bsim-qualification-host-probe-write/v1",
                "token": self.token,
                "target": "runtime",
            },
        )
        probe._write_json_create_only(
            self.paths.report_write,
            {
                "schema_version": "fidb-bsim-qualification-host-probe-write/v1",
                "token": self.token,
                "target": "report",
            },
        )
        environment = " ".join(
            f"{name}={value}"
            for name, value in probe._expected_environment(self.paths).items()
        )
        start = " ".join(probe._isolated_command(self.paths, "inside"))
        stop = " ".join(probe._terminal_command(self.paths))
        properties = {
            "Transient": "yes",
            "FragmentPath": str(fragment),
            "DropInPaths": "",
            "Type": "exec",
            "ExecStart": (f"{{ path=/python ; argv[]={start} ; ignore_errors=no ; }}"),
            "ExecStartPost": "",
            "ExecStopPost": (
                f"{{ path=/python ; argv[]={stop} ; ignore_errors=no ; }}"
            ),
            "Environment": environment,
            "UnsetEnvironment": " ".join(sorted(probe.OUTER_UNSET_ENVIRONMENT)),
            "WorkingDirectory": str(self.root),
            "ControlGroup": self.cgroup_path,
            "MainPID": str(main_pid),
            "InvocationID": self.invocation,
            "ActiveState": "active",
            "SubState": "running",
            "CPUQuotaPerSecUSec": "4s",
            "MemoryHigh": str(6 * 1024**3),
            "MemoryMax": str(8 * 1024**3),
            "TasksMax": "2048",
            "Restart": "no",
            "RuntimeMaxUSec": "5min",
            "TimeoutStopUSec": "3min",
            "KillMode": "control-group",
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ReadWritePaths": f"{self.paths.runtime} {self.paths.report}",
            "ReadOnlyPaths": (
                f"{self.paths.manifest} {self.paths.typed_root} "
                "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
            ),
            "PrivateTmp": "no",
            "PrivateDevices": "yes",
            "PrivateUsers": "yes",
            "ProtectKernelTunables": "yes",
            "NoNewPrivileges": "yes",
            "SystemCallFilter": probe.EXPECTED_MOUNT_SYSTEM_CALL_FILTER,
            "RestrictNamespaces": "yes",
            "LimitCORE": "0",
            "CollectMode": "inactive-or-failed",
            "StandardOutput": "journal",
            "StandardError": "journal",
        }
        self.assertEqual(set(probe.SYSTEMD_PROPERTY_NAMES), set(properties))
        target_paths = {
            "runtime_root": self.paths.runtime.resolve(),
            "report_root": self.paths.report.resolve(),
            "materialized_manifest": self.paths.manifest.resolve(),
            "typed_canary_root": self.paths.typed_root.resolve(),
            "project_root": self.root.resolve(),
            "home": Path("/home/grayadmin"),
            "tmp": Path("/tmp"),
            "var_tmp": Path("/var/tmp"),
            "dev_shm": Path("/dev/shm"),
            "cgroup": Path("/sys/fs/cgroup"),
        }
        mount_targets = {}
        for index, (name, path) in enumerate(target_paths.items(), start=1):
            writable = name in {"runtime_root", "report_root"}
            mount_targets[name] = {
                "path": str(path),
                "mount_id": str(index),
                "mount_point": str(path),
                "options": ["rw" if writable else "ro"],
                "filesystem": "tmpfs",
                "source": "tmpfs",
                "writable": writable,
            }
        mount_namespace = {
            "schema_version": probe.QUALIFICATION_MOUNT_SCHEMA,
            "status": "pass",
            "targets": mount_targets,
            "only_qualification_roots_writable_below_project": True,
        }
        denied = {}
        for name, (path, operation) in {
            "materialized_manifest": (self.paths.manifest, "append"),
            "typed_canary": (self.paths.typed_sentinel, "append"),
            "project_sentinel": (self.paths.project_sentinel, "append"),
            "tmp": (Path("/tmp") / f"fidb-bsim-v19-preseal-{self.token}", "create"),
            "var_tmp": (
                Path("/var/tmp") / f"fidb-bsim-v19-preseal-{self.token}",
                "create",
            ),
            "dev_shm": (
                Path("/dev/shm") / f"fidb-bsim-v19-preseal-{self.token}",
                "create",
            ),
            "cgroup": (
                Path("/sys/fs/cgroup")
                / self.cgroup_path.lstrip("/")
                / f"fidb-bsim-v19-preseal-{self.token}",
                "create",
            ),
        }.items():
            denied[name] = {
                "path": str(path),
                "operation": operation,
                "denied": True,
                "errno": errno.EROFS,
            }
        write_barriers = {
            "writable": {
                "runtime": probe._stable_reference(
                    self.paths.runtime_write, relative_to=self.root
                ),
                "report": probe._stable_reference(
                    self.paths.report_write, relative_to=self.root
                ),
            },
            "denied": denied,
        }
        runtime = probe._domain_document(
            "fidb-bsim-qualification-host-probe-runtime-evidence-v1",
            {
                "schema_version": probe.WORKER_RUNTIME_SCHEMA,
                "status": "pass",
                "worker_id": "qualification-v19-preseal-host-probe",
                "worker_ordinal": 1,
                "unit": self.paths.unit,
                "cgroup_path": self.cgroup_path,
                "invocation_id": self.invocation,
                "limits": {
                    "cpu_max": "400000 100000",
                    "cpu_quota_ratio": 4,
                    "memory_high": 6 * 1024**3,
                    "memory_max": 8 * 1024**3,
                    "pids_max": 2048,
                },
                "sandbox": {
                    "schema_version": probe.SANDBOX_SCHEMA,
                    "status": "pass",
                    "admission_effect": "none",
                    "unit": self.paths.unit,
                    "invocation_id": self.invocation,
                    "transient_fragment": probe._stable_reference(
                        fragment, relative_to=None
                    ),
                    "properties": properties,
                    "process_argv": probe._isolated_command(self.paths, "inside"),
                    "authority": probe._stable_reference(
                        self.paths.authority, relative_to=self.root
                    ),
                    "descendants": probe._stable_reference(
                        self.paths.descendants, relative_to=self.root
                    ),
                    "environment": {
                        **probe._expected_environment(self.paths),
                        "INVOCATION_ID": self.invocation,
                    },
                    "mount_namespace": mount_namespace,
                    "write_barriers": write_barriers,
                },
            },
        )
        probe._write_json_create_only(self.paths.runtime_evidence, runtime)
        runtime_reference = probe._stable_reference(
            self.paths.runtime_evidence, relative_to=None
        )
        command = probe._dummy_capture_command(
            self.paths,
            runner=runner,
            runtime_module=bsim_runtime,
            evidence_sha256=str(runtime_reference["sha256"]),
        )
        dummy = probe._domain_document(
            "fidb-bsim-qualification-host-probe-dummy-capture-v1",
            {
                "schema_version": probe.DUMMY_CAPTURE_SCHEMA,
                "status": "pass",
                "admission_effect": "none",
                "unit": self.paths.unit,
                "invocation_id": self.invocation,
                "cgroup_path": self.cgroup_path,
                "worker_runtime": {
                    "file": {
                        "path": str(self.paths.runtime_evidence),
                        "bytes": runtime_reference["bytes"],
                        "sha256": runtime_reference["sha256"],
                    },
                    "document": runtime,
                },
                "typed_and_production_decoys_rejected": True,
                "decoys": probe._validate_decoys(self.paths),
                "argv": command[6:],
            },
        )
        probe._write_json_create_only(self.paths.dummy_capture, dummy)
        return {
            "authority": probe.load_probe_authority(
                self.paths, git_inspector=self._git_inspector
            ),
            "runtime": runtime,
            "descendants": descendants,
            "dummy": dummy,
        }

    def _record_success_terminal(self) -> dict[str, object]:
        environment = {
            "SERVICE_RESULT": "success",
            "EXIT_CODE": "exited",
            "EXIT_STATUS": "0",
            "INVOCATION_ID": self.invocation,
        }
        return probe.record_terminal(
            self.paths,
            environment=environment,
            recorder=recorder,
            runner=runner,
            runtime_module=bsim_runtime,
            transient_root=self.success_transient_root,
            git_inspector=self._git_inspector,
        )

    def test_strict_semantic_validator_rejects_omissions_and_tampering(self) -> None:
        chain = self._seed_success_chain()
        arguments = {
            "paths": self.paths,
            "invocation_id": self.invocation,
            "runner": runner,
            "runtime_module": bsim_runtime,
            "transient_root": self.success_transient_root,
            "rehash_fragment": True,
        }
        probe._validate_probe_semantic_chain(**arguments, **chain)

        def remove_limit(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["limits"].pop("memory_high")

        def remove_property(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["sandbox"]["properties"].pop("MemoryMax")

        def change_fragment(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["sandbox"]["transient_fragment"]["sha256"] = "0" * 64

        def change_process_argv(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["sandbox"]["process_argv"].append("--drift")

        def remove_environment(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["sandbox"]["environment"].pop("HOME")

        def make_manifest_writable(value: dict[str, dict[str, object]]) -> None:
            target = value["runtime"]["sandbox"]["mount_namespace"]["targets"][
                "materialized_manifest"
            ]
            target["options"] = ["rw"]
            target["writable"] = True

        def allow_protected_write(value: dict[str, dict[str, object]]) -> None:
            value["runtime"]["sandbox"]["write_barriers"]["denied"]["tmp"][
                "denied"
            ] = False

        def break_grandchild(value: dict[str, dict[str, object]]) -> None:
            value["descendants"]["grandchild"]["parent_pid"] = 999

        def change_runtime_binding(value: dict[str, dict[str, object]]) -> None:
            value["dummy"]["worker_runtime"]["file"]["sha256"] = "0" * 64

        def remove_decoy(value: dict[str, dict[str, object]]) -> None:
            value["dummy"]["decoys"].pop("typed")

        def change_capture_argv(value: dict[str, dict[str, object]]) -> None:
            value["dummy"]["argv"].append("--wrong-runtime")

        cases = (
            ("cgroup-limit", remove_limit, "cgroup limits"),
            ("systemd-property", remove_property, "properties"),
            ("fragment", change_fragment, "fragment"),
            ("process-argv", change_process_argv, "main-process argv"),
            ("environment", remove_environment, "environment"),
            ("mount", make_manifest_writable, "access mode"),
            ("write-barrier", allow_protected_write, "denied write"),
            ("descendant", break_grandchild, "process chain"),
            ("runtime-binding", change_runtime_binding, "capture binding"),
            ("decoy", remove_decoy, "capture binding"),
            ("capture-argv", change_capture_argv, "capture argv"),
        )
        for name, mutate, message in cases:
            with self.subTest(name=name):
                changed = copy.deepcopy(chain)
                mutate(changed)
                with self.assertRaisesRegex(probe.QualificationHostProbeError, message):
                    probe._validate_probe_semantic_chain(**arguments, **changed)

    def test_terminal_is_create_only_and_binds_exact_tuple(self) -> None:
        self._seed_success_chain()
        document = self._record_success_terminal()

        self.assertEqual("pass", document["status"])
        self.assertEqual("success", document["service_result"])
        self.assertEqual("exited", document["exit_code"])
        self.assertEqual("0", document["exit_status"])
        self.assertEqual(self.invocation, document["invocation_id"])
        self.assertEqual("none", document["admission_effect"])
        original = self.paths.terminal.read_bytes()
        with self.assertRaisesRegex(
            recorder.QualificationTerminalEvidenceError, "refusing to replace"
        ):
            self._record_success_terminal()
        self.assertEqual(original, self.paths.terminal.read_bytes())

    def test_terminal_records_invocation_tamper_as_fail(self) -> None:
        self._seed_success_chain()
        document = probe.record_terminal(
            self.paths,
            environment={
                "SERVICE_RESULT": "success",
                "EXIT_CODE": "exited",
                "EXIT_STATUS": "0",
                "INVOCATION_ID": "c" * 32,
            },
            recorder=recorder,
            runner=runner,
            runtime_module=bsim_runtime,
            transient_root=self.success_transient_root,
            git_inspector=self._git_inspector,
        )
        self.assertEqual("fail", document["status"])
        self.assertIn("runtime-evidence", document["failures"])
        self.assertIn("descendants", document["failures"])
        self.assertIn("dummy-capture", document["failures"])

    def test_full_verifier_requires_success_and_collected_unit(self) -> None:
        self._seed_success_chain()
        self._record_success_terminal()
        launcher = probe._domain_document(
            "fidb-bsim-qualification-host-probe-launcher-v1",
            {
                "schema_version": probe.LAUNCHER_SCHEMA,
                "status": "pass",
                "admission_effect": "none",
                "unit": self.paths.unit,
                "invocation_id": self.invocation,
                "returncode": 0,
                "timed_out": False,
                "systemd_run_argv": probe.build_systemd_run_argv(self.paths),
                "stdout": "",
                "stderr": "",
            },
        )
        probe._write_json_create_only(self.paths.launcher, launcher)
        probe._write_bytes_create_only(
            self.paths.journal,
            (
                json.dumps(
                    {
                        "_SYSTEMD_INVOCATION_ID": self.invocation,
                        "MESSAGE": "probe complete",
                    },
                    sort_keys=True,
                )
                + "\n"
            ).encode("utf-8"),
        )
        not_found = SimpleNamespace(returncode=1, stdout="not-found\n", stderr="")

        result = probe.verify_probe(
            self.paths,
            require_collected=True,
            runner=runner,
            runtime_module=bsim_runtime,
            run_command=lambda *args, **kwargs: not_found,
            transient_root=self.success_transient_root,
            git_inspector=self._git_inspector,
        )

        self.assertEqual("pass", result["status"])
        self.assertTrue(result["collected"])
        self.assertEqual(self.invocation, result["invocation_id"])


@unittest.skipUnless(
    os.environ.get("FIDB_RUN_V19_QUALIFICATION_HOST_PROBE") == "1",
    "set FIDB_RUN_V19_QUALIFICATION_HOST_PROBE=1 and a fresh token to run systemd",
)
class LiveQualificationHostProbeTests(unittest.TestCase):
    def test_exact_transient_service_and_post_gc_evidence(self) -> None:
        token = os.environ.get("FIDB_V19_QUALIFICATION_HOST_PROBE_TOKEN", "")
        self.assertRegex(token, r"[0-9a-f]{32}\Z")
        root = Path(__file__).resolve().parents[1]
        command = [
            str(root / ".venv/bin/python"),
            "-I",
            "-S",
            "-B",
            "-X",
            f"pycache_prefix={probe.PYCACHE_PREFIX}",
            str(root / probe.PROBE_SCRIPT),
            "--project-root",
            str(root),
            "--token",
            token,
        ]
        environment = {
            "HOME": "/home/grayadmin",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "TZ": "UTC",
        }
        plan = subprocess.run(
            [*command, "plan"],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )
        self.assertEqual(0, plan.returncode, plan.stderr)
        execution = subprocess.run(
            [*command, "run", "--execute"],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )
        self.assertEqual(0, execution.returncode, execution.stderr)
        verification = subprocess.run(
            [*command, "verify", "--require-collected"],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )
        self.assertEqual(0, verification.returncode, verification.stderr)


if __name__ == "__main__":
    unittest.main()
