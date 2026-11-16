from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import bsim_isolated_cli
from scripts import bsim_c10_work_v18
from scripts import supervise_bsim_c10_v18


class BSimIsolatedCliTests(unittest.TestCase):
    def test_pathological_quarantine_is_a_supported_typed_command(self) -> None:
        self.assertIn("quarantine-pathological", bsim_isolated_cli._BSIM_QUEUE_COMMANDS)
        self.assertIn("sequence", bsim_isolated_cli._BSIM_QUEUE_COMMANDS)
        self.assertIn("sequence", bsim_isolated_cli._COMMANDS_REQUIRING_QUEUE)

    def test_v18_wrappers_reject_every_scripts_namespace_anchor(self) -> None:
        cases = (
            (
                supervise_bsim_c10_v18._require_scripts_namespace_anchor_absent,
                supervise_bsim_c10_v18.V18SupervisorError,
            ),
            (
                bsim_c10_work_v18._require_scripts_namespace_anchor_absent,
                bsim_c10_work_v18.V18RunnerError,
            ),
        )
        for relative in ("scripts.py", "scripts/__init__.py"):
            for validator, error_type in cases:
                with self.subTest(relative=relative, validator=validator.__module__):
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        validator(root)
                        candidate = root / relative
                        candidate.parent.mkdir(parents=True, exist_ok=True)
                        candidate.write_text("raise RuntimeError('shadowed')\n")
                        with self.assertRaisesRegex(
                            error_type, "anchor must be absent"
                        ):
                            validator(root)

    def test_v18_supervisor_binds_imported_legacy_runner_origin(self) -> None:
        legacy_supervisor = Path("/reviewed/scripts/supervise_bsim_c10.py")
        legacy_runner = Path("/reviewed/scripts/bsim_c10_work.py")
        v18_runner = Path("/reviewed/scripts/bsim_c10_work_v18.py")
        sealed = {
            "campaign_supervisor": Path(supervise_bsim_c10_v18.__file__).resolve(),
            "legacy_campaign_supervisor": legacy_supervisor,
            "legacy_work_runner": legacy_runner,
            "work_runner": v18_runner,
            "qualification_service_template": Path(
                "/reviewed/operations/fidb-bsim-qualification-v18.service"
            ),
            "qualification_terminal_recorder": Path(
                "/reviewed/scripts/record_bsim_qualification_terminal.py"
            ),
        }
        imported = SimpleNamespace(
            __file__=str(legacy_supervisor),
            runner_processes=SimpleNamespace(__file__="/unreviewed/runner.py"),
        )
        with (
            patch.object(
                supervise_bsim_c10_v18.importlib,
                "import_module",
                return_value=imported,
            ),
            patch.object(
                supervise_bsim_c10_v18,
                "_sealed_file",
                side_effect=lambda _root, _section, key, _expected: sealed[key],
            ),
            self.assertRaisesRegex(
                supervise_bsim_c10_v18.V18SupervisorError,
                "imported another work runner",
            ),
        ):
            supervise_bsim_c10_v18._install_v18_adapter(
                root=Path("/reviewed"),
                plan_path=Path("/reviewed/plan.toml"),
                plan={},
                profile={},
                qualification={},
                legacy_path=legacy_supervisor,
                legacy_runner=legacy_runner,
                v18_runner=v18_runner,
            )

    def test_qualification_imports_stop_on_immediate_rehash_drift(self) -> None:
        supervisor_import = patch.object(
            supervise_bsim_c10_v18.importlib, "import_module"
        )
        with (
            supervisor_import as import_module,
            patch.object(
                supervise_bsim_c10_v18,
                "_sealed_file",
                side_effect=supervise_bsim_c10_v18.V18SupervisorError(
                    "changed immediately before import"
                ),
            ),
            self.assertRaisesRegex(
                supervise_bsim_c10_v18.V18SupervisorError,
                "changed immediately before import",
            ),
        ):
            supervise_bsim_c10_v18._install_v18_adapter(
                root=Path("/reviewed"),
                plan_path=Path("/reviewed/plan.toml"),
                plan={},
                profile={},
                qualification={},
                legacy_path=Path("/reviewed/scripts/supervise_bsim_c10.py"),
                legacy_runner=Path("/reviewed/scripts/bsim_c10_work.py"),
                v18_runner=Path("/reviewed/scripts/bsim_c10_work_v18.py"),
            )
        import_module.assert_not_called()

        with (
            patch.object(bsim_c10_work_v18.importlib, "import_module") as import_module,
            patch.object(
                bsim_c10_work_v18,
                "_sealed_file",
                side_effect=bsim_c10_work_v18.V18RunnerError(
                    "changed immediately before import"
                ),
            ),
            self.assertRaisesRegex(
                bsim_c10_work_v18.V18RunnerError, "changed immediately before import"
            ),
        ):
            bsim_c10_work_v18._install_adapter(
                root=Path("/reviewed"),
                plan_path=Path("/reviewed/plan.toml"),
                manifest_path=Path("/reviewed/manifest.json"),
                plan={},
                profile={},
                qualification={},
                legacy_path=Path("/reviewed/scripts/bsim_c10_work.py"),
            )
        import_module.assert_not_called()

    def test_v18_runner_authenticates_manifest_before_plan_selected_code(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            plan = project / "bsim/backfill-c10-fresh-v18.toml"
            plan.parent.mkdir(parents=True)
            plan.write_text(
                'id = "c10-bsim-fresh-sealed-generation-v18"\n',
                encoding="utf-8",
            )
            manifest = (
                project
                / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v18/materialized-plan.json"
            )
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
                        "state": "materialized-disarmed",
                        "campaign_id": "c10-bsim-fresh-sealed-generation-v18",
                        "plan": {
                            "path": "bsim/backfill-c10-fresh-v18.toml",
                            "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                        },
                    }
                ),
                encoding="utf-8",
            )
            with patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("authority was read twice"),
            ):
                bsim_c10_work_v18._authenticate(
                    project, plan.resolve(), manifest.resolve()
                )
            plan.write_bytes(b"tampered before import\n")
            with self.assertRaisesRegex(
                bsim_c10_work_v18.V18RunnerError,
                "does not authenticate",
            ):
                bsim_c10_work_v18._authenticate(
                    project, plan.resolve(), manifest.resolve()
                )

    def test_v18_supervisor_authenticates_manifest_before_plan_selected_code(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            plan = project / "bsim/backfill-c10-fresh-v18.toml"
            plan.parent.mkdir(parents=True)
            plan.write_text(
                'id = "c10-bsim-fresh-sealed-generation-v18"\n',
                encoding="utf-8",
            )
            manifest = (
                project
                / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v18/materialized-plan.json"
            )
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
                        "state": "materialized-disarmed",
                        "campaign_id": "c10-bsim-fresh-sealed-generation-v18",
                        "plan": {
                            "path": "bsim/backfill-c10-fresh-v18.toml",
                            "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                        },
                    }
                ),
                encoding="utf-8",
            )
            with patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("authority was read twice"),
            ):
                supervise_bsim_c10_v18._authenticate_plan_manifest(
                    project, plan.resolve(), manifest.resolve()
                )
            plan.write_bytes(b"tampered before import\n")
            with self.assertRaisesRegex(
                supervise_bsim_c10_v18.V18SupervisorError,
                "does not authenticate",
            ):
                supervise_bsim_c10_v18._authenticate_plan_manifest(
                    project, plan.resolve(), manifest.resolve()
                )

    def test_single_read_rejects_path_identity_swap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "authority.toml"
            replacement = Path(temporary) / "replacement.toml"
            path.write_bytes(b"sealed = true\n")
            replacement.write_bytes(b"sealed = false\n")
            original_read = os.read
            swapped = False

            def swap_after_read(descriptor: int, count: int) -> bytes:
                nonlocal swapped
                payload = original_read(descriptor, count)
                if payload and not swapped:
                    os.replace(replacement, path)
                    swapped = True
                return payload

            with (
                patch.object(bsim_isolated_cli.os, "read", side_effect=swap_after_read),
                self.assertRaisesRegex(
                    bsim_isolated_cli.IsolatedLauncherError,
                    "changed while it was read",
                ),
            ):
                bsim_isolated_cli._read_regular_file_once(path, "test authority")

    def test_single_read_preserves_small_authority_bytes_for_hash_and_parse(
        self,
    ) -> None:
        payload = b'schema_version = "fidb-queue/v1"\n[[batch]]\nid = "one"\n'
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "small-authority.toml"
            path.write_bytes(payload)
            observed = bsim_isolated_cli._read_regular_file_once(
                path, "small authority"
            )
        self.assertEqual(payload, observed)
        self.assertEqual(
            hashlib.sha256(payload).digest(), hashlib.sha256(observed).digest()
        )
        self.assertEqual(
            "fidb-queue/v1", tomllib.loads(observed.decode())["schema_version"]
        )

    def test_launcher_rejects_preserved_generations_and_v46_hardlink_routes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            source = project / "src"
            site = project / ".venv/lib/python3.14/site-packages"
            source.mkdir(parents=True)
            site.mkdir(parents=True)
            queue_root = project / "bsim"
            queue_root.mkdir()
            current = queue_root / "backfill-c10-fresh-v46.queue.toml"
            alias = queue_root / "v46-hardlink.queue.toml"
            current.write_text('schema_version = "fidb-queue/v1"\n')
            os.link(current, alias)
            command = ["bsim-queue", "status", "--project-root", str(project)]
            historical = []
            for generation in (
                "v14",
                "v15",
                "v16",
                "v17",
                "v18",
                "v19",
                "v20",
                "v21",
                "v22",
                "v23",
                "v24",
                "v25",
                "v26",
                "v27",
            ):
                queue = queue_root / f"backfill-c10-fresh-{generation}.queue.toml"
                queue.write_text('schema_version = "fidb-queue/v1"\n')
                historical.append(queue)
            for queue in (*historical, alias):
                with (
                    self.subTest(queue=queue.name),
                    self.assertRaisesRegex(
                        bsim_isolated_cli.IsolatedLauncherError,
                        "unreviewed queue",
                    ),
                ):
                    bsim_isolated_cli._bootstrap_profile(
                        project, source, site, command, queue
                    )

    def test_launcher_ignores_pythonpath_and_does_not_execute_sitecustomize(
        self,
    ) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "sitecustomize-ran"
            malicious = root / "malicious"
            malicious.mkdir()
            (malicious / "sitecustomize.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            environment = dict(os.environ)
            environment.update(
                {
                    "PYTHONPATH": str(malicious),
                    "PYTHONSTARTUP": str(malicious / "sitecustomize.py"),
                    "JDK_JAVA_OPTIONS": "-Xmx99g",
                    "_JAVA_OPTIONS": "-Xmx98g",
                    "JAVA_TOOL_OPTIONS": "-Xmx97g",
                    "LD_LIBRARY_PATH": str(malicious),
                }
            )
            result = subprocess.run(
                [
                    str(project / ".venv/bin/python"),
                    "-I",
                    "-S",
                    "-B",
                    "-X",
                    "pycache_prefix=/proc/fidb-bsim-disabled-pycache",
                    str(project / "scripts/bsim_isolated_cli.py"),
                    "--project-root",
                    str(project),
                    "--source-root",
                    str(project / "src"),
                    "--site-packages",
                    str(project / ".venv/lib/python3.14/site-packages"),
                    "--",
                    "bsim-queue",
                    "run",
                    "--help",
                ],
                cwd=project,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("requires an explicit --queue", result.stderr)
            self.assertFalse(marker.exists())

    def test_environment_is_reduced_before_application_import(self) -> None:
        hostile = {
            "HOME": "/sealed/home",
            "TMPDIR": "/sealed/tmp",
            "XDG_RUNTIME_DIR": "/tmp/spoofed-runtime",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/spoofed-bus",
            "LD_PRELOAD": "/hostile/inject.so",
            "LD_LIBRARY_PATH": "/hostile/lib",
            "PYTHON_FUTURE_OVERRIDE": "enabled",
            "PYTHONPATH": "/hostile/python",
            "JAVA_TOOL_OPTIONS": "-Xmx99g",
            "UNRELATED_SECRET": "not-authorized",
        }
        with patch.dict(os.environ, hostile, clear=True):
            result = bsim_isolated_cli._seal_process_environment()
            self.assertEqual(dict(os.environ), result)
        self.assertEqual(result["PATH"], "/usr/bin:/bin")
        self.assertEqual(result["LANG"], "C")
        self.assertEqual(result["LC_ALL"], "C")
        self.assertEqual(result["TZ"], "UTC")
        self.assertEqual(result["HOME"], "/sealed/home")
        self.assertEqual(result["TMPDIR"], "/sealed/tmp")
        trusted_bus = bsim_isolated_cli._trusted_user_bus_environment()
        self.assertEqual(result["XDG_RUNTIME_DIR"], trusted_bus["XDG_RUNTIME_DIR"])
        self.assertEqual(
            result["DBUS_SESSION_BUS_ADDRESS"],
            trusted_bus["DBUS_SESSION_BUS_ADDRESS"],
        )
        for name in (
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PYTHON_FUTURE_OVERRIDE",
            "PYTHONPATH",
            "JAVA_TOOL_OPTIONS",
            "UNRELATED_SECRET",
        ):
            self.assertNotIn(name, result)

    def test_worker_environment_file_cannot_override_fixed_service_values(self) -> None:
        project = Path("/home/grayadmin/Projects/circl/FIDB-POC-unified")
        runtime = project / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46"
        command = [
            "bsim-queue",
            "run",
            "--project-root",
            str(project),
            "--queue",
            "bsim/backfill-c10-fresh-v46.armed.queue.toml",
            "--state",
            "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46/coordinator.sqlite3",
            "--worker-id",
            "fidb-bsim-production-01-openssl-2",
            "--worker-ordinal",
            "2",
            "--worker-allocation",
            "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v46/worker-resolutions/a.json",
            "--chunk-id",
            "production-01-openssl",
            "--use-synced-queue",
        ]
        environment_root = runtime / "worker-runtime/worker-2"
        environment = {
            **bsim_isolated_cli._FIXED_ENVIRONMENT,
            **bsim_isolated_cli._trusted_user_bus_environment(),
            "HOME": str(environment_root / "home"),
            "TMPDIR": str(environment_root / "tmp"),
            "TMP": str(environment_root / "tmp"),
            "TEMP": str(environment_root / "tmp"),
            "XDG_CACHE_HOME": str(environment_root / "xdg-cache"),
            "XDG_CONFIG_HOME": str(environment_root / "xdg-config"),
            "XDG_DATA_HOME": str(environment_root / "xdg-data"),
            "FIDB_BSIM_QUEUE": command[command.index("--queue") + 1],
            "FIDB_BSIM_STATE": command[command.index("--state") + 1],
            "FIDB_BSIM_WORKER_ALLOCATION": command[
                command.index("--worker-allocation") + 1
            ],
            "FIDB_BSIM_CHUNK_ID": command[command.index("--chunk-id") + 1],
        }
        with patch.dict(os.environ, environment, clear=True):
            bsim_isolated_cli._validate_service_environment(project, command)
            os.environ["HOME"] = "/tmp/override"
            with self.assertRaisesRegex(
                bsim_isolated_cli.IsolatedLauncherError,
                "overrides fixed HOME",
            ):
                bsim_isolated_cli._validate_service_environment(project, command)
            os.environ["HOME"] = str(environment_root / "home")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/tmp/spoofed-bus"
            with self.assertRaisesRegex(
                bsim_isolated_cli.IsolatedLauncherError,
                "overrides fixed DBUS_SESSION_BUS_ADDRESS",
            ):
                bsim_isolated_cli._validate_service_environment(project, command)

    def test_launcher_rejects_unapproved_dispatch(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with self.assertRaisesRegex(
            bsim_isolated_cli.IsolatedLauncherError, "only permits"
        ):
            bsim_isolated_cli._arguments(
                [
                    "--project-root",
                    str(project),
                    "--source-root",
                    str(project / "src"),
                    "--site-packages",
                    str(project / ".venv/lib/python3.14/site-packages"),
                    "--",
                    "queue",
                    "run",
                ]
            )

    def test_import_path_keeps_sealed_stdlib_ahead_of_source_and_site(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stdlib = root / "stdlib"
            dynload = stdlib / "lib-dynload"
            source = root / "src"
            site = root / "site-packages"
            for path in (dynload, source, site):
                path.mkdir(parents=True)
            absent_zip = root / "required-absent.zip"
            flags = SimpleNamespace(
                isolated=1,
                no_site=1,
                ignore_environment=1,
                dont_write_bytecode=1,
            )
            with (
                patch.object(bsim_isolated_cli, "_PYTHON_STDLIB", stdlib),
                patch.object(bsim_isolated_cli, "_PYTHON_LIB_DYNLOAD", dynload),
                patch.object(
                    bsim_isolated_cli,
                    "_PYTHON_REQUIRED_ABSENT_PATH",
                    absent_zip,
                ),
                patch.object(sys, "flags", flags),
                patch.object(sys, "pycache_prefix", "/proc/fidb-bsim-disabled-pycache"),
                patch.object(
                    sys,
                    "path",
                    [str(absent_zip), str(stdlib), str(dynload)],
                ),
            ):
                bsim_isolated_cli._seal_import_path(source, site)
                self.assertEqual(
                    sys.path,
                    [str(stdlib), str(dynload), str(source), str(site)],
                )

    def test_bootstrap_rehashes_all_import_trees_before_application_import(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            source = project / "src"
            package = source / "fidb_poc"
            package.mkdir(parents=True)
            source_file = package / "queue.py"
            source_file.write_bytes(b"sealed source\n")
            (package / "__pycache__").mkdir()
            (package / "__pycache__/queue.pyc").write_bytes(b"excluded")

            site = project / ".venv/lib/python3.14/site-packages"
            site.mkdir(parents=True)
            site_file = site / "third_party.py"
            site_file.write_bytes(b"sealed package\n")

            stdlib = project / "stdlib"
            (stdlib / "lib-dynload").mkdir(parents=True)
            stdlib_file = stdlib / "json.py"
            stdlib_file.write_bytes(b"sealed stdlib\n")
            (stdlib / "lib-dynload/_sealed.so").write_bytes(b"extension")
            (stdlib / "site-packages").mkdir()
            (stdlib / "site-packages/ignored.py").write_bytes(b"excluded")

            subprocess.run(
                ["/usr/bin/git", "init", "--quiet"],
                cwd=project,
                check=True,
            )
            subprocess.run(
                ["/usr/bin/git", "add", "src"],
                cwd=project,
                check=True,
            )
            subprocess.run(
                [
                    "/usr/bin/git",
                    "-c",
                    "user.name=BSim test",
                    "-c",
                    "user.email=bsim-test@example.invalid",
                    "commit",
                    "--quiet",
                    "-m",
                    "sealed source",
                ],
                cwd=project,
                check=True,
            )
            source_commit = subprocess.run(
                ["/usr/bin/git", "rev-parse", "HEAD"],
                cwd=project,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            source_tree = subprocess.run(
                ["/usr/bin/git", "rev-parse", "HEAD:src"],
                cwd=project,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            profile: dict[str, object] = {
                "source_git_commit": source_commit,
                "source_git_tree": source_tree,
                "source_revision_executable": "/usr/bin/git",
                "source_revision_executable_sha256": hashlib.sha256(
                    Path("/usr/bin/git").read_bytes()
                ).hexdigest(),
                "python_stdlib_root": str(stdlib),
                "python_project_source": "src",
                "python_site_packages": ".venv/lib/python3.14/site-packages",
            }
            authorities = (
                (
                    "python_stdlib_manifest",
                    "fidb-python-stdlib-regular-file-sha256sum-manifest/v1",
                    stdlib,
                    ("./site-packages",),
                    (),
                ),
                (
                    "python_project_source_manifest",
                    "fidb-python-project-source-regular-file-sha256sum-manifest/v1",
                    source,
                    (),
                    ("__pycache__",),
                ),
                (
                    "python_site_packages_manifest",
                    "fidb-python-site-packages-regular-file-sha256sum-manifest/v1",
                    site,
                    (),
                    (),
                ),
            )
            for prefix, schema, root, excluded, excluded_names in authorities:
                payload = bsim_isolated_cli._manifest_payload(
                    root,
                    excluded_paths=excluded,
                    excluded_directory_names=excluded_names,
                )
                digest = hashlib.sha256(payload).hexdigest()
                relative = Path(
                    f"artifacts/bsim/profiles/sha256/{digest[:2]}/{digest}.manifest"
                )
                target = project / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                profile.update(
                    {
                        f"{prefix}_schema": schema,
                        f"{prefix}_algorithm": (bsim_isolated_cli._MANIFEST_ALGORITHM),
                        f"{prefix}_path_spelling": (
                            bsim_isolated_cli._MANIFEST_PATH_SPELLING
                        ),
                        f"{prefix}_symlink_policy": (
                            "reject-all-symlinks-and-special-files"
                        ),
                        f"{prefix}_sha256": digest,
                        f"{prefix}_object_key": relative.as_posix(),
                        f"{prefix}_state": bsim_isolated_cli._MANIFEST_STATE,
                    }
                )
                if excluded:
                    profile[f"{prefix}_excluded_paths"] = list(excluded)
                if excluded_names:
                    profile[f"{prefix}_excluded_directory_names"] = list(excluded_names)

            launcher = project / "scripts/bsim_isolated_cli.py"
            launcher.parent.mkdir()
            launcher.write_bytes(b"sealed launcher\n")
            plan = project / "bsim/generated-v46.toml"
            plan.parent.mkdir()

            def toml_value(value: object) -> str:
                if isinstance(value, str):
                    return json.dumps(value)
                if isinstance(value, list):
                    return json.dumps(value)
                raise AssertionError(type(value))

            plan.write_text(
                "\n".join(
                    [
                        'schema_version = "fidb-bsim-backfill-plan/v2"',
                        "",
                        "[profile]",
                        *(
                            f"{key} = {toml_value(value)}"
                            for key, value in profile.items()
                        ),
                        "",
                        "[execution]",
                        'isolated_cli_launcher = "scripts/bsim_isolated_cli.py"',
                        (
                            "isolated_cli_launcher_sha256 = "
                            f'"{hashlib.sha256(launcher.read_bytes()).hexdigest()}"'
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            manifest = project / "var/runtime/materialized-plan.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": ("fidb-bsim-c10-materialized-work-plan/v1"),
                        "plan": {
                            "path": plan.relative_to(project).as_posix(),
                            "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            queue = project / "bsim/backfill-c10-fresh-v46.armed.queue.toml"
            queue.write_text(
                'schema_version = "fidb-queue/v1"\n\n'
                "[[batch]]\n"
                'id = "c10-test"\n'
                f'plan = "{manifest.relative_to(project).as_posix()}"\n'
                f'plan_sha256 = "{hashlib.sha256(manifest.read_bytes()).hexdigest()}"\n',
                encoding="utf-8",
            )
            command = [
                "bsim-queue",
                "run",
                "--project-root",
                str(project),
                "--queue",
                str(queue),
            ]
            with (
                patch.object(bsim_isolated_cli, "_PYTHON_STDLIB", stdlib),
                patch.object(bsim_isolated_cli, "__file__", str(launcher)),
            ):
                bsim_isolated_cli._bootstrap_profile(project, source, site, command)
                bsim_isolated_cli._bootstrap_profile(
                    project,
                    source,
                    site,
                    ["bsim-queue", "status", "--project-root", str(project)],
                    queue,
                )
                for target in (source_file, site_file, stdlib_file):
                    with self.subTest(target=target):
                        original = target.read_bytes()
                        target.write_bytes(original + b"drift")
                        with self.assertRaisesRegex(
                            bsim_isolated_cli.IsolatedLauncherError,
                            "tree or CAS object changed",
                        ):
                            bsim_isolated_cli._bootstrap_profile(
                                project, source, site, command
                            )
                        target.write_bytes(original)

                (project / "README.md").write_text(
                    "commit after authority generation\n", encoding="utf-8"
                )
                subprocess.run(
                    ["/usr/bin/git", "add", "README.md"],
                    cwd=project,
                    check=True,
                )
                subprocess.run(
                    [
                        "/usr/bin/git",
                        "-c",
                        "user.name=BSim test",
                        "-c",
                        "user.email=bsim-test@example.invalid",
                        "commit",
                        "--quiet",
                        "-m",
                        "invalidate generated authority",
                    ],
                    cwd=project,
                    check=True,
                )
                with self.assertRaisesRegex(
                    bsim_isolated_cli.IsolatedLauncherError,
                    "source commit differs from HEAD",
                ):
                    bsim_isolated_cli._bootstrap_profile(project, source, site, command)


if __name__ == "__main__":
    unittest.main()
