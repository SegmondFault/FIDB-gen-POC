from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import bsim_c10_preflight as preflight

NOW = datetime(2026, 10, 23, 10, 0, tzinfo=UTC)
INVOCATION_ID = "a" * 32
LIBRARIES = (
    "openssl",
    "sqlite",
    "xz",
    "zstd",
    "pcre2",
    "lz4",
    "gettext",
    "nghttp2",
    "readline",
    "gmp",
)


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


class QualificationTerminalPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.plan_path = self.root / "bsim/backfill-c10-fresh-v32.toml"
        self.runtime_root = (
            self.root / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v32"
        )
        self.report_root = self.root / "var/fidb-bsim/scheduled-c10-20261112-v32"
        self.manifest_path = self.runtime_root / "materialized-plan.json"
        self.qualification_root = self.runtime_root / "qualifications"
        self.canary_root = self.runtime_root / "canaries"
        self.typed_canary_root = self.runtime_root / "typed-canary"
        self.runtime_path = (
            self.runtime_root / "qualification-worker-runtime/runtime-evidence.json"
        )
        self.terminal_path = self.runtime_root / "qualification-terminal-evidence.json"
        self.progress_path = (
            self.report_root / "supervisor-progress/000021-canaries-complete.json"
        )
        self.service = self.root / "operations/fidb-bsim-qualification-v32.service"
        self.recorder = self.root / "scripts/record_bsim_qualification_terminal_v32.py"
        self.unit_root = self.root / "user-units"
        self.installed = self.unit_root / preflight.QUALIFICATION_UNIT
        for path, body in (
            (self.service, b"reviewed qualification service\n"),
            (self.recorder, b"qualification recorder\n"),
            (self.installed, b"reviewed qualification service\n"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        self.plan_path.parent.mkdir(parents=True, exist_ok=True)
        self.plan_path.write_text("generated v32 plan\n", encoding="utf-8")
        self.plan = {
            "id": "c10-bsim-fresh-sealed-generation-v32",
            "outputs": {
                "runtime_root": self.runtime_root.relative_to(self.root).as_posix(),
                "report_root": self.report_root.relative_to(self.root).as_posix(),
                "qualification_root": self.qualification_root.relative_to(
                    self.root
                ).as_posix(),
                "canary_root": self.canary_root.relative_to(self.root).as_posix(),
            },
            "qualification_execution": {
                "qualification_systemd_unit": preflight.QUALIFICATION_UNIT,
                "qualification_service_template": self.service.relative_to(
                    self.root
                ).as_posix(),
                "qualification_service_template_sha256": preflight.sha256_file(
                    self.service
                ),
                "qualification_terminal_recorder": self.recorder.relative_to(
                    self.root
                ).as_posix(),
                "qualification_terminal_recorder_sha256": preflight.sha256_file(
                    self.recorder
                ),
            },
        }
        self.manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": self.plan["id"],
            "plan": self._authority_reference(self.plan_path),
            "counts": {
                "libraries": 10,
                "work_items": 2220,
                "canary_chunks": 10,
                "production_chunks": 10,
                "chunks": 20,
            },
            "libraries": [
                {
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                }
                for library in LIBRARIES
            ],
            "work_items": [
                {
                    "source_cell_id": f"{library}-{ordinal:03d}",
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                }
                for library in LIBRARIES
                for ordinal in range(1, 223)
            ],
            "continuation": {
                "schema_version": "fidb-bsim-successor-continuation/v1",
                "selected_cells": 100,
                "source_cell_ids": [
                    f"openssl-{ordinal:03d}" for ordinal in range(2, 102)
                ],
            },
        }
        _write_json(self.manifest_path, self.manifest)
        self.typed_canary_root.mkdir()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _reference(self, path: Path) -> dict[str, object]:
        return preflight._file_reference(path, self.root)

    def _authority_reference(self, path: Path) -> dict[str, object]:
        reference = self._reference(path)
        return {key: reference[key] for key in ("path", "sha256")}

    def _supervisor_command(self) -> list[str]:
        return preflight._qualification_supervisor_command(
            self.root, self.plan_path, self.manifest_path
        )

    def _runtime_document(self, *, memory_high: int = 6 * 1024**3) -> dict[str, object]:
        cgroup_path = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            + preflight.QUALIFICATION_UNIT
        )
        private = self.runtime_root / ".qualification-runtime"
        expected_pre = [
            f"/usr/bin/install -d -m 0700 {private / 'tmp'}",
            f"/usr/bin/install -d -m 0700 {private / 'home'}",
            (
                "/usr/bin/install -d -m 0700 "
                f"{self.runtime_root / 'qualification-worker-runtime'}"
            ),
        ]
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
        properties = {
            "FragmentPath": str(self.installed),
            "DropInPaths": "",
            "ExecStartPre": "\n".join(
                "{ path=/usr/bin/install ; " f"argv[]={command} ; ignore_errors=no ; }}"
                for command in expected_pre
            ),
            "ExecStart": (
                "{ path=/python ; argv[]="
                + " ".join(self._supervisor_command())
                + " ; ignore_errors=no ; }"
            ),
            "ExecStartPost": "",
            "ExecStopPost": (
                "{ path=/python ; argv[]="
                + " ".join(
                    preflight._qualification_terminal_recorder_command(
                        self.root,
                        self.plan_path,
                        self.manifest_path,
                        self.runtime_root,
                        self.report_root,
                        self.installed,
                    )
                )
                + " ; ignore_errors=no ; }"
            ),
            "Environment": environment,
            "UnsetEnvironment": " ".join(sorted(preflight.OUTER_UNSET_ENVIRONMENT)),
            "ControlGroup": cgroup_path,
            "MainPID": "12345",
            "InvocationID": INVOCATION_ID,
            "ActiveState": "active",
            "SubState": "running",
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ReadWritePaths": f"{self.runtime_root} {self.report_root}",
            "ReadOnlyPaths": (
                f"{self.manifest_path} {self.typed_canary_root} "
                "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
            ),
            "PrivateTmp": "no",
            "PrivateDevices": "yes",
            "PrivateUsers": "yes",
            "ProtectKernelTunables": "yes",
            "NoNewPrivileges": "yes",
            "SystemCallFilter": "~mount umount",
            "RestrictNamespaces": "yes",
            "LimitCORE": "0",
        }
        targets: dict[str, dict[str, object]] = {}
        target_paths = {
            "runtime_root": self.runtime_root,
            "report_root": self.report_root,
            "materialized_manifest": self.manifest_path,
            "typed_canary_root": self.typed_canary_root,
            "project_root": self.root,
            "home": Path("/home/grayadmin"),
            "tmp": Path("/tmp"),
            "var_tmp": Path("/var/tmp"),
            "dev_shm": Path("/dev/shm"),
            "cgroup": Path("/sys/fs/cgroup"),
        }
        for ordinal, (name, path) in enumerate(target_paths.items(), start=1):
            writable = name in {"runtime_root", "report_root"}
            exact_mount = writable or name in {
                "materialized_manifest",
                "typed_canary_root",
            }
            targets[name] = {
                "path": str(path),
                "mount_id": str(ordinal),
                "mount_point": str(path if exact_mount else Path("/")),
                "options": ["rw" if writable else "ro"],
                "filesystem": "ext4",
                "source": "/dev/test",
                "writable": writable,
            }
        sandbox = {
            "schema_version": preflight.QUALIFICATION_SANDBOX_SCHEMA,
            "status": "pass",
            "unit": preflight.QUALIFICATION_UNIT,
            "invocation_id": INVOCATION_ID,
            "fragment": self._reference(self.installed),
            "reviewed_fragment": self._reference(self.service),
            "properties": properties,
            "process_argv": self._supervisor_command(),
            "plan": self._reference(self.plan_path),
            "manifest": self._reference(self.manifest_path),
            "mount_namespace": {
                "schema_version": preflight.QUALIFICATION_MOUNT_SCHEMA,
                "status": "pass",
                "targets": targets,
                "only_qualification_roots_writable_below_project": True,
            },
        }
        core = {
            "schema_version": preflight.QUALIFICATION_RUNTIME_SCHEMA,
            "status": "pass",
            "worker_id": "qualification-v32",
            "worker_ordinal": 1,
            "unit": preflight.QUALIFICATION_UNIT,
            "cgroup_path": cgroup_path,
            "invocation_id": INVOCATION_ID,
            "limits": {
                "cpu_max": "400000 100000",
                "cpu_quota_ratio": 4,
                "memory_high": memory_high,
                "memory_max": 8 * 1024**3,
                "pids_max": 2048,
            },
            "sandbox": sandbox,
        }
        return {
            **core,
            "evidence_id": preflight.canonical_sha256(
                {
                    "domain": preflight.QUALIFICATION_RUNTIME_DOMAIN,
                    "evidence": core,
                }
            ),
        }

    def _build_fixture(
        self,
        *,
        capture_invocation: str = INVOCATION_ID,
        exit_status: str = "0",
        memory_high: int = 6 * 1024**3,
    ) -> dict[str, object]:
        runtime = self._runtime_document(memory_high=memory_high)
        _write_json(self.runtime_path, runtime)
        runtime_wrapper = {
            "file": {
                "path": str(self.runtime_path),
                "bytes": self.runtime_path.stat().st_size,
                "sha256": preflight.sha256_file(self.runtime_path),
            },
            "document": json.loads(json.dumps(runtime)),
        }
        runtime_wrapper["document"]["invocation_id"] = capture_invocation
        qualification_refs = []
        progress_qualifications = []
        for ordinal, library in enumerate(LIBRARIES[:1], start=1):
            stratum = f"c10-{library}"
            capture_path = (
                self.canary_root
                / f"canary-{ordinal:02d}-{library}"
                / "cells/cell-0001/capture-result.json"
            )
            capture = {
                "schema_version": "fidb-bsim-project-capture-result/v1",
                "status": "pass",
                "execution_environment": {"worker_runtime": runtime_wrapper},
            }
            _write_json(capture_path, capture)
            qualification_path = self.qualification_root / f"{stratum}.json"
            qualification = {
                "schema_version": "fidb-bsim-c10-stratum-qualification/v1",
                "status": "pass",
                "plan": self._authority_reference(self.plan_path),
                "manifest": self._authority_reference(self.manifest_path),
                "library_id": library,
                "workload_stratum_id": stratum,
                "capture": self._authority_reference(capture_path),
            }
            _write_json(qualification_path, qualification)
            digest = preflight.sha256_file(qualification_path)
            qualification_refs.append(
                {
                    "library_id": library,
                    "workload_stratum_id": stratum,
                    "path": qualification_path.relative_to(self.root).as_posix(),
                    "sha256": digest,
                }
            )
            progress_qualifications.append(
                {
                    "library_id": library,
                    "workload_stratum_id": stratum,
                    "state": "qualified",
                    "receipt_sha256": digest,
                }
            )
        next_chunk = {
            "chunk_id": "qualification-production-01-openssl",
            "kind": "production",
            "library_id": "openssl",
            "workload_stratum_id": "c10-openssl",
            "state": "planned",
        }
        progress = {
            "schema_version": "fidb-bsim-c10-supervisor-progress/v1",
            "event": "canaries-complete",
            "created_at": NOW.isoformat(),
            "campaign_id": self.plan["id"],
            "campaign_state": "disarmed",
            "plan": self._authority_reference(self.plan_path),
            "manifest": self._authority_reference(self.manifest_path),
            "ledger": {
                "path": "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v32/qualification-ledger.sqlite3",
                "sha256": "d" * 64,
            },
            "ledger_status": {
                "schema_version": "fidb-bsim-c10-work-ledger-status/v2",
                "snapshot": {
                    "campaign": {
                        "campaign_id": self.plan["id"],
                        "state": "disarmed",
                        "plan_sha256": preflight.sha256_file(self.plan_path),
                        "manifest_sha256": preflight.sha256_file(self.manifest_path),
                    },
                    "chunks": {"complete": 1, "planned": 1},
                    "jobs": {"complete": 1, "planned": 221},
                    "next_chunk": next_chunk,
                    "qualifications": progress_qualifications,
                    "running_chunks": [],
                },
            },
        }
        progress["ledger_status"]["canonical_sha256"] = preflight.canonical_sha256(
            progress["ledger_status"]["snapshot"]
        )
        status_sha256 = progress["ledger_status"]["canonical_sha256"]
        _write_json(self.progress_path, progress)
        core = {
            "schema_version": preflight.QUALIFICATION_TERMINAL_SCHEMA,
            "status": "pass",
            "recorded_at": (NOW + timedelta(seconds=1)).isoformat(),
            "systemd_unit": preflight.QUALIFICATION_UNIT,
            "invocation_id": INVOCATION_ID,
            "service_result": "success",
            "exit_code": "exited",
            "exit_status": exit_status,
            "plan": self._reference(self.plan_path),
            "manifest": self._reference(self.manifest_path),
            "qualification_runtime_evidence": self._reference(self.runtime_path),
            "canaries_complete_progress": self._reference(self.progress_path),
            "recorder": self._reference(self.recorder),
            "reviewed_unit_fragment": self._reference(self.service),
            "unit_fragment": self._reference(self.installed),
            "failures": [],
        }
        terminal = {
            **core,
            "evidence_id": preflight.canonical_sha256(
                {
                    "domain": preflight.QUALIFICATION_TERMINAL_DOMAIN,
                    "evidence": core,
                }
            ),
        }
        _write_json(self.terminal_path, terminal)
        return {
            "path": "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v32/qualification-ledger.sqlite3",
            "sha256": "d" * 64,
            "status_sha256": status_sha256,
            "qualifications": qualification_refs,
            "next_chunk": next_chunk,
        }

    def _verify(self, binding: dict[str, object]) -> dict[str, object]:
        with patch.object(preflight, "QUALIFICATION_UNIT_ROOT", self.unit_root):
            return preflight.verify_qualification_terminal_evidence(
                self.root,
                self.plan,
                self.manifest,
                self.plan_path,
                self.manifest_path,
                binding,
            )

    def test_accepts_one_exact_invocation_for_the_openssl_scope(self) -> None:
        result = self._verify(self._build_fixture())

        self.assertEqual(INVOCATION_ID, result["invocation_id"])
        self.assertEqual("success", result["service_result"])
        self.assertEqual(1, len(result["qualification_captures"]))

    def test_rejects_one_capture_from_another_invocation(self) -> None:
        binding = self._build_fixture(capture_invocation="b" * 32)

        with self.assertRaisesRegex(
            preflight.C10PreflightError, "different service invocation"
        ):
            self._verify(binding)

    def test_rejects_nonzero_terminal_tuple(self) -> None:
        binding = self._build_fixture(exit_status="1")

        with self.assertRaisesRegex(preflight.C10PreflightError, "exact exited/0 pass"):
            self._verify(binding)

    def test_rejects_weakened_qualification_cgroup(self) -> None:
        binding = self._build_fixture(memory_high=5 * 1024**3)

        with self.assertRaisesRegex(preflight.C10PreflightError, "4CPU/6G/8G/2048"):
            self._verify(binding)

    def test_rejects_installed_unit_symlink(self) -> None:
        binding = self._build_fixture()
        self.installed.unlink()
        self.installed.symlink_to(self.service)

        with self.assertRaisesRegex(preflight.C10PreflightError, "traverses a symlink"):
            self._verify(binding)


if __name__ == "__main__":
    unittest.main()
