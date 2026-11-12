from __future__ import annotations

import os
from pathlib import Path
import io
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts import supervise_bsim_c10_v32 as supervisor


class V32QualificationSupervisorTests(unittest.TestCase):
    def test_terminal_summary_waits_for_all_ten_qualifications(self) -> None:
        checks = SimpleNamespace(
            _qualification_scope=Mock(return_value={"libraries": 10}),
            verify_c10_ledger=Mock(),
            verify_qualification_terminal_evidence=Mock(),
        )
        status = {"qualifications": [{"state": "qualified"}] * 9}

        self.assertIsNone(
            supervisor._qualification_terminal_summary(
                SimpleNamespace(manifest={}), status, checks
            )
        )
        checks.verify_c10_ledger.assert_not_called()
        checks.verify_qualification_terminal_evidence.assert_not_called()

    def test_terminal_summary_revalidates_completed_qualification(self) -> None:
        authority = SimpleNamespace(
            project_root=Path("/project"),
            plan={"id": "v32"},
            manifest={"campaign_id": "v32"},
            ledger=Path("/project/ledger.sqlite"),
            plan_path=Path("/project/plan.toml"),
            manifest_path=Path("/project/manifest.json"),
        )
        c10_binding = {"qualifications": ["bound"]}
        terminal = {"status": "pass", "invocation_id": "a" * 32}
        checks = SimpleNamespace(
            _qualification_scope=Mock(return_value={"libraries": 10}),
            verify_c10_ledger=Mock(return_value=c10_binding),
            verify_qualification_terminal_evidence=Mock(return_value=terminal),
        )
        status = {"qualifications": [{"state": "qualified"}] * 10}

        self.assertEqual(
            terminal,
            supervisor._qualification_terminal_summary(authority, status, checks),
        )
        checks.verify_c10_ledger.assert_called_once_with(
            authority.project_root,
            authority.plan,
            authority.manifest,
            authority.ledger,
            authority.plan_path,
            authority.manifest_path,
        )
        checks.verify_qualification_terminal_evidence.assert_called_once_with(
            authority.project_root,
            authority.plan,
            authority.manifest,
            authority.plan_path,
            authority.manifest_path,
            c10_binding,
        )

    def test_reduced_environment_preserves_validated_invocation(self) -> None:
        with patch.dict(
            os.environ,
            {"INVOCATION_ID": "c" * 32, "PYTHONPATH": "/hostile"},
            clear=True,
        ):
            supervisor._reduce_environment()
            self.assertEqual("c" * 32, os.environ["INVOCATION_ID"])
            self.assertNotIn("PYTHONPATH", os.environ)

    def test_accepts_exact_service_invocation_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc_cgroup = Path(temporary) / "cgroup"
            proc_cgroup.write_text(
                "0::/user.slice/user-1000.slice/"
                "user@1000.service/app.slice/"
                "fidb-bsim-qualification-v32.service\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"INVOCATION_ID": "a" * 32}, clear=True):
                self.assertEqual(
                    "a" * 32,
                    supervisor._require_qualification_service_boundary(proc_cgroup),
                )

    def test_rejects_invalid_invocation_or_cgroup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc_cgroup = Path(temporary) / "cgroup"
            proc_cgroup.write_text(
                "0::/user.slice/fidb-bsim-qualification-v32.service\n",
                encoding="utf-8",
            )
            with (
                patch.dict(os.environ, {"INVOCATION_ID": "A" * 32}, clear=True),
                self.assertRaisesRegex(
                    supervisor.V32SupervisorError, "systemd invocation ID"
                ),
            ):
                supervisor._require_qualification_service_boundary(proc_cgroup)

            proc_cgroup.write_text(
                "0::/user.slice/session.scope\n",
                encoding="utf-8",
            )
            with (
                patch.dict(os.environ, {"INVOCATION_ID": "b" * 32}, clear=True),
                self.assertRaisesRegex(
                    supervisor.V32SupervisorError, "reviewed systemd unit"
                ),
            ):
                supervisor._require_qualification_service_boundary(proc_cgroup)

    def test_execute_guard_runs_before_authority_bootstrap(self) -> None:
        arguments = [
            "--project-root",
            str(supervisor.PROJECT_ROOT),
            "--plan",
            "plan.toml",
            "--manifest",
            "manifest.json",
            "canaries",
            "--execute",
        ]
        with (
            patch.object(
                supervisor,
                "_require_qualification_service_boundary",
                side_effect=supervisor.V32SupervisorError("outside reviewed unit"),
            ) as guard,
            patch.object(supervisor, "_bootstrap") as bootstrap,
            patch.object(supervisor.sys, "stderr", io.StringIO()),
        ):
            self.assertEqual(2, supervisor.main(arguments))
        guard.assert_called_once_with()
        bootstrap.assert_not_called()

    def test_init_and_status_do_not_require_service_boundary(self) -> None:
        for command in ("init", "status"):
            with self.subTest(command=command):
                arguments = [
                    "--plan",
                    "plan.toml",
                    "--manifest",
                    "manifest.json",
                    command,
                ]
                with (
                    patch.object(
                        supervisor, "_require_qualification_service_boundary"
                    ) as guard,
                    patch.object(
                        supervisor,
                        "_bootstrap",
                        side_effect=supervisor.V32SupervisorError("stop after guard"),
                    ),
                    patch.object(supervisor.sys, "stderr", io.StringIO()),
                ):
                    self.assertEqual(2, supervisor.main(arguments))
                guard.assert_not_called()


if __name__ == "__main__":
    unittest.main()
