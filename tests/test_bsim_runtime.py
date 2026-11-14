from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import bsim_runtime
from fidb_poc.bsim_capture_verify import (
    BSimCaptureVerificationError,
    _verify_v12_execution_manifest,
)
from fidb_poc.bsim_evidence import (
    file_identity,
    materialize_runtime_manifest,
    sha256_file,
)
from fidb_poc.bsim_runtime import (
    BSimRuntimeError,
    CANONICAL_GENERATION_JAVA_TOOL_OPTIONS,
    CANONICAL_JAVA_TOOL_OPTIONS,
    FORBIDDEN_SUBPROCESS_ENVIRONMENT,
    JAVA_DISABLE_PERF_DATA_OPTION,
    forbidden_environment_snapshot,
    isolated_python_command,
    load_worker_runtime_evidence,
    minimal_capture_environment,
    minimal_generation_environment,
    minimal_probe_environment,
    regular_tree_manifest_payload,
    validate_recorded_execution_environment,
)


class BSimRuntimeTests(unittest.TestCase):
    def test_execution_manifest_detects_support_tree_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            execution_root = project / "installed-ghidra"
            (execution_root / "Ghidra").mkdir(parents=True)
            support = execution_root / "support"
            support.mkdir()
            (execution_root / "Ghidra/application.properties").write_text(
                "application.version=12\n", encoding="utf-8"
            )
            launcher = support / "launch.sh"
            launcher.write_text("original support launcher\n", encoding="utf-8")

            output = project / "capture"
            manifest_path = output / "profile/ghidra-execution.manifest"
            manifest = materialize_runtime_manifest(execution_root, manifest_path)
            digest = str(manifest["manifest"]["sha256"])
            object_key = (
                f"artifacts/bsim/profiles/sha256/{digest[:2]}/{digest}.manifest"
            )
            authority = project / object_key
            authority.parent.mkdir(parents=True)
            authority.write_bytes(manifest_path.read_bytes())
            manifest["authority_object"] = file_identity(authority)
            profile = {
                "ghidra_execution_root": str(execution_root),
                "ghidra_execution_manifest_schema": (
                    "fidb-ghidra-regular-file-sha256sum-manifest/v1"
                ),
                "ghidra_execution_manifest_algorithm": (
                    "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
                ),
                "ghidra_execution_manifest_path_spelling": (
                    "dot-slash-prefixed-posix-relative-paths"
                ),
                "ghidra_execution_manifest_symlink_policy": (
                    "reject-all-symlinks-and-special-files"
                ),
                "ghidra_execution_manifest_sha256": digest,
                "ghidra_execution_manifest_object_key": object_key,
                "ghidra_execution_manifest_state": ("materialized-and-sha256-verified"),
            }
            capture = {"execution_manifest": manifest}
            _verify_v12_execution_manifest(
                project_root=project,
                output=output,
                capture=capture,
                profile=profile,
            )

            launcher.write_text("tampered support launcher\n", encoding="utf-8")
            with self.assertRaisesRegex(
                BSimCaptureVerificationError, "execution-root manifest differs"
            ):
                _verify_v12_execution_manifest(
                    project_root=project,
                    output=output,
                    capture=capture,
                    profile=profile,
                )

            launcher.write_text("original support launcher\n", encoding="utf-8")
            (support / "symlinked-launcher").symlink_to(launcher)
            with self.assertRaisesRegex(
                BSimCaptureVerificationError, "forbidden symlink"
            ):
                _verify_v12_execution_manifest(
                    project_root=project,
                    output=output,
                    capture=capture,
                    profile=profile,
                )

    def test_regular_tree_manifests_cover_content_and_symlink_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            java = root / "java"
            configuration = root / "configuration"
            java.mkdir()
            configuration.mkdir()
            (java / "libjvm.so").write_bytes(b"jvm-v1")
            (configuration / "java.security").write_bytes(b"security-v1")
            (java / "conf").symlink_to(configuration, target_is_directory=True)
            first, count = regular_tree_manifest_payload(
                java,
                symlink_policy=(
                    "follow-symlinks-to-regular-files-and-directories-"
                    "reject-broken-special-and-cycles"
                ),
            )
            self.assertEqual(count, 2)
            self.assertIn(b"./conf/java.security", first)
            (configuration / "java.security").write_bytes(b"security-v2")
            second, _ = regular_tree_manifest_payload(
                java,
                symlink_policy=(
                    "follow-symlinks-to-regular-files-and-directories-"
                    "reject-broken-special-and-cycles"
                ),
            )
            self.assertNotEqual(first, second)

            site = root / "site"
            site.mkdir()
            (site / "module.py").write_text("value = 1\n", encoding="utf-8")
            (site / "escape.py").symlink_to(root / "outside.py")
            with self.assertRaisesRegex(BSimRuntimeError, "forbidden symlink"):
                regular_tree_manifest_payload(
                    site,
                    symlink_policy="reject-all-symlinks-and-special-files",
                )

    def test_java_manifest_excludes_only_the_reviewed_external_man_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            java = root / "java"
            configuration = root / "configuration"
            manuals = root / "system-manuals"
            java.mkdir()
            configuration.mkdir()
            manuals.mkdir()
            (java / "bin").mkdir()
            (java / "bin/java").write_bytes(b"java-v1")
            (configuration / "java.security").write_bytes(b"security-v1")
            (manuals / "unrelated.1").write_bytes(b"manual-v1")
            (java / "conf").symlink_to(configuration, target_is_directory=True)
            (java / "man").symlink_to(manuals, target_is_directory=True)

            first, count = regular_tree_manifest_payload(
                java,
                symlink_policy=bsim_runtime.JAVA_HOME_MANIFEST_SYMLINK_POLICY,
                excluded_relative_paths=("./man",),
            )
            self.assertEqual(count, 2)
            self.assertIn(b"./bin/java", first)
            self.assertIn(b"./conf/java.security", first)
            self.assertNotIn(b"unrelated.1", first)

            (manuals / "unrelated.1").write_bytes(b"manual-v2")
            after_manual_update, _ = regular_tree_manifest_payload(
                java,
                symlink_policy=bsim_runtime.JAVA_HOME_MANIFEST_SYMLINK_POLICY,
                excluded_relative_paths=("./man",),
            )
            self.assertEqual(first, after_manual_update)

            (configuration / "java.security").write_bytes(b"security-v2")
            after_runtime_update, _ = regular_tree_manifest_payload(
                java,
                symlink_policy=bsim_runtime.JAVA_HOME_MANIFEST_SYMLINK_POLICY,
                excluded_relative_paths=("./man",),
            )
            self.assertNotEqual(first, after_runtime_update)

    def test_stdlib_manifest_excludes_only_explicit_site_packages(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "lib-dynload").mkdir(parents=True)
            (root / "lib-dynload/_sealed.so").write_bytes(b"extension")
            (root / "__pycache__").mkdir()
            (root / "__pycache__/sealed.pyc").write_bytes(b"pyc")
            (root / "site-packages").mkdir()
            (root / "site-packages/unsealed.py").write_bytes(b"ignored")
            payload, count = regular_tree_manifest_payload(
                root,
                symlink_policy="reject-all-symlinks-and-special-files",
                excluded_relative_paths=("./site-packages",),
            )
            self.assertEqual(count, 2)
            self.assertIn(b"./lib-dynload/_sealed.so", payload)
            self.assertIn(b"./__pycache__/sealed.pyc", payload)
            self.assertNotIn(b"unsealed.py", payload)

    def test_project_source_manifest_covers_src_siblings_and_excludes_pyc(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src"
            package = source / "fidb_poc"
            package.mkdir(parents=True)
            (package / "runtime.py").write_bytes(b"runtime-v1")
            (source / "json.py").write_bytes(b"sealed-shadow-candidate")
            cache = package / "__pycache__"
            cache.mkdir()
            (cache / "runtime.pyc").write_bytes(b"unreadable-by-sealed-runtime")
            first, count = regular_tree_manifest_payload(
                source,
                symlink_policy="reject-all-symlinks-and-special-files",
                excluded_directory_names=("__pycache__",),
            )
            self.assertEqual(count, 2)
            self.assertIn(b"./fidb_poc/runtime.py", first)
            self.assertIn(b"./json.py", first)
            self.assertNotIn(b"runtime.pyc", first)

            (source / "json.py").write_bytes(b"drift")
            second, _ = regular_tree_manifest_payload(
                source,
                symlink_policy="reject-all-symlinks-and-special-files",
                excluded_directory_names=("__pycache__",),
            )
            self.assertNotEqual(first, second)

    def test_recorded_java_and_python_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            site_packages = project / ".venv/lib/python3.14/site-packages"
            site_packages.mkdir(parents=True)
            for module in ("jpype", "pyghidra"):
                origin = site_packages / module / "__init__.py"
                origin.parent.mkdir()
                origin.write_text("# pinned test module\n", encoding="utf-8")
            outer_home = project / "capture/work/ghidra-user"
            stage_home = project / "capture/evidence/fresh-import-ghidra-user"
            scratch = outer_home / ".tmp"
            outer_options = (
                f"{CANONICAL_JAVA_TOOL_OPTIONS} -Duser.home={outer_home.resolve()} "
                f"-Djava.io.tmpdir={scratch.resolve()} "
                f"{JAVA_DISABLE_PERF_DATA_OPTION}"
            )
            effective = f"{outer_options} -Duser.home={stage_home.resolve()}"
            launch_args = ["-Djava.system.class.loader=ghidra.GhidraClassLoader"]
            profile = {
                "java_home": "/usr/lib/jvm/java-21-openjdk",
                "java_runtime_version": "21.0.11+10",
                "java_tool_options": CANONICAL_JAVA_TOOL_OPTIONS,
                "python_executable": ".venv/bin/python",
                "python_resolved_executable": "/usr/bin/python3.14",
                "python_site_packages": ".venv/lib/python3.14/site-packages",
            }
            document = {
                "requested": {
                    "JAVA_HOME": "/usr/lib/jvm/java-21-openjdk",
                    "JAVA_TOOL_OPTIONS": outer_options,
                    "LC_ALL": "C",
                    "TZ": "UTC",
                    "TMPDIR": str(scratch.resolve()),
                    "TMP": str(scratch.resolve()),
                    "TEMP": str(scratch.resolve()),
                },
                "forbidden_environment": {
                    name: None for name in FORBIDDEN_SUBPROCESS_ENVIRONMENT
                },
                "effective_java_tool_options": effective,
                "appended_vm_args": [],
                "launch_property_vm_args": launch_args,
                "final_launcher_vm_args": launch_args,
                "jvm_input_args": [
                    "-Xms256m",
                    "-Xmx4g",
                    "-XX:ActiveProcessorCount=4",
                    f"-Duser.home={outer_home.resolve()}",
                    f"-Djava.io.tmpdir={scratch.resolve()}",
                    JAVA_DISABLE_PERF_DATA_OPTION,
                    f"-Duser.home={stage_home.resolve()}",
                    *launch_args,
                ],
                "available_processors": 4,
                "ghidra_default_thread_pool_size": 5,
                "system_properties": {
                    "file.encoding": "UTF8",
                    "java.home": "/usr/lib/jvm/java-21-openjdk",
                    "java.io.tmpdir": str(scratch.resolve()),
                    "java.runtime.version": "21.0.11+10",
                    "user.home": str(stage_home.resolve()),
                    "user.timezone": "UTC",
                },
                "python": {
                    "executable": str(project / ".venv/bin/python"),
                    "resolved_executable": "/usr/bin/python3.14",
                    "prefix": str(project / ".venv"),
                    "isolated": True,
                    "no_site": True,
                    "ignore_environment": True,
                    "dont_write_bytecode": True,
                    "pycache_prefix": "/proc/fidb-bsim-disabled-pycache",
                    "site_packages": str(site_packages),
                    "module_origins": {
                        "jpype": str(site_packages / "jpype/__init__.py"),
                        "pyghidra": str(site_packages / "pyghidra/__init__.py"),
                    },
                },
            }
            validate_recorded_execution_environment(
                document,
                profile=profile,
                project_root=project,
                outer_user_home=outer_home,
                stage_user_home=stage_home,
            )
            drift_cases = (
                (
                    lambda value: value["requested"].__setitem__(
                        "JAVA_TOOL_OPTIONS", "-Xmx8g"
                    ),
                    "requested Java execution environment",
                ),
                (
                    lambda value: value.__setitem__("appended_vm_args", ["-Xmx8g"]),
                    "appended arguments",
                ),
                (
                    lambda value: value.__setitem__("available_processors", 8),
                    "processor count",
                ),
                (
                    lambda value: value.__setitem__(
                        "ghidra_default_thread_pool_size", 9
                    ),
                    "thread-pool size",
                ),
                (
                    lambda value: value["system_properties"].__setitem__(
                        "java.home", "/unreviewed/java"
                    ),
                    "system properties",
                ),
                (
                    lambda value: value["python"].__setitem__(
                        "resolved_executable", "/unreviewed/python"
                    ),
                    "Python runtime differs",
                ),
                (
                    lambda value: value["python"].__setitem__(
                        "dont_write_bytecode", False
                    ),
                    "-I -S -B",
                ),
            )
            for mutate, message in drift_cases:
                with self.subTest(message=message):
                    changed = json.loads(json.dumps(document))
                    mutate(changed)
                    with self.assertRaisesRegex(BSimRuntimeError, message):
                        validate_recorded_execution_environment(
                            changed,
                            profile=profile,
                            project_root=project,
                            outer_user_home=outer_home,
                            stage_user_home=stage_home,
                        )

    def test_minimal_environment_scrubs_python_loader_and_hidden_java_inputs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = {
                "java_home": "/usr/lib/jvm/java-21-openjdk",
                "java_tool_options": CANONICAL_JAVA_TOOL_OPTIONS,
                "ghidra_execution_root": "/opt/ghidra",
            }
            environment = minimal_capture_environment(profile, root / "user")
            self.assertTrue(
                all(
                    name not in environment for name in FORBIDDEN_SUBPROCESS_ENVIRONMENT
                )
            )
            self.assertEqual(
                environment["PATH"],
                "/usr/lib/jvm/java-21-openjdk/bin:/usr/bin:/bin",
            )
            expected_temp = str((root / "user/.tmp").resolve())
            self.assertEqual(environment["TMPDIR"], expected_temp)
            self.assertEqual(environment["TMP"], expected_temp)
            self.assertEqual(environment["TEMP"], expected_temp)
            self.assertEqual(
                environment["JAVA_TOOL_OPTIONS"],
                f"{CANONICAL_JAVA_TOOL_OPTIONS} "
                f"-Duser.home={(root / 'user').resolve()} "
                f"-Djava.io.tmpdir={expected_temp} "
                f"{JAVA_DISABLE_PERF_DATA_OPTION}",
            )

            generation_profile = {
                **profile,
                "java_generation_tool_options": (
                    CANONICAL_GENERATION_JAVA_TOOL_OPTIONS
                ),
                "java_generation_active_processor_count": 1,
                "java_generation_thread_pool_size": 1,
            }
            generation = minimal_generation_environment(
                generation_profile, root / "generation-user"
            )
            generation_temp = str((root / "generation-user/.tmp").resolve())
            self.assertEqual(
                generation["JAVA_TOOL_OPTIONS"],
                f"{CANONICAL_GENERATION_JAVA_TOOL_OPTIONS} "
                f"-Duser.home={(root / 'generation-user').resolve()} "
                f"-Djava.io.tmpdir={generation_temp} "
                f"{JAVA_DISABLE_PERF_DATA_OPTION}",
            )
            legacy_generation = minimal_generation_environment(
                profile, root / "legacy-generation-user"
            )
            self.assertTrue(
                legacy_generation["JAVA_TOOL_OPTIONS"].startswith(
                    CANONICAL_JAVA_TOOL_OPTIONS + " "
                )
            )

            typed_temp = root / "typed-attempt/tmp"
            explicit = minimal_capture_environment(
                profile, root / "second-user", temp_root=typed_temp
            )
            self.assertEqual(explicit["TMPDIR"], str(typed_temp.resolve()))
            probe = minimal_probe_environment(
                Path("/usr/bin/zstd"), temp_root=typed_temp
            )
            self.assertEqual(probe["TMPDIR"], str(typed_temp.resolve()))
            self.assertEqual(
                probe["JAVA_TOOL_OPTIONS"],
                f"-Duser.home={typed_temp.resolve()} "
                f"-Djava.io.tmpdir={typed_temp.resolve()} "
                f"{JAVA_DISABLE_PERF_DATA_OPTION}",
            )
            self.assertTrue(
                all(name not in probe for name in FORBIDDEN_SUBPROCESS_ENVIRONMENT)
            )

    def test_isolated_python_command_disables_bytecode(self) -> None:
        command = isolated_python_command(
            {"python": {"executable": "/sealed/.venv/bin/python"}},
            Path("/sealed/capture.py"),
            "argument",
        )
        self.assertEqual(
            command,
            [
                "/sealed/.venv/bin/python",
                "-I",
                "-S",
                "-B",
                "-X",
                "pycache_prefix=/proc/fidb-bsim-disabled-pycache",
                "/sealed/capture.py",
                "argument",
            ],
        )

    def test_fresh_isolated_python_bootstraps_exact_pinned_sqlite_mapping(
        self,
    ) -> None:
        project = Path(__file__).resolve().parents[1]
        script = f"""
import sys
from pathlib import Path

sys.path.insert(0, {str(project / "src")!r})
from fidb_poc import bsim_runtime

native_by_role = {{
    role: {{"path": path}}
    for role, path in bsim_runtime.NATIVE_RUNTIME_LIBRARY_PATHS
}}
sqlite_path = Path(native_by_role["libsqlite3"]["path"]).resolve()
if sqlite_path in bsim_runtime._loaded_shared_objects():
    raise RuntimeError("fresh isolated Python unexpectedly preloaded libsqlite3")
bsim_runtime._bootstrap_and_validate_loaded_python_runtime(native_by_role)
loaded = bsim_runtime._loaded_shared_objects()
missing = [
    role
    for role in ("libpython", "libsqlite3", "libcrypto")
    if Path(native_by_role[role]["path"]).resolve() not in loaded
]
if missing:
    raise RuntimeError(f"pinned mappings remain absent: {{missing}}")
"""
        result = subprocess.run(
            [
                str(project / ".venv/bin/python"),
                "-I",
                "-S",
                "-B",
                "-X",
                "pycache_prefix=/proc/fidb-bsim-disabled-pycache",
                "-c",
                script,
            ],
            cwd=project,
            env={
                "HOME": "/nonexistent",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
                "TZ": "UTC",
            },
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_python_runtime_bootstrap_rejects_missing_pinned_mapping(self) -> None:
        native_by_role = {
            role: {"path": path}
            for role, path in bsim_runtime.NATIVE_RUNTIME_LIBRARY_PATHS
        }
        loaded = {
            Path(native_by_role[role]["path"]).resolve()
            for role in ("libpython", "libcrypto")
        }
        with (
            patch.object(bsim_runtime, "_loaded_shared_objects", return_value=loaded),
            self.assertRaisesRegex(BSimRuntimeError, "plan-pinned libsqlite3"),
        ):
            bsim_runtime._bootstrap_and_validate_loaded_python_runtime(native_by_role)

    def test_python_runtime_bootstrap_reports_import_error(self) -> None:
        native_by_role = {
            role: {"path": path}
            for role, path in bsim_runtime.NATIVE_RUNTIME_LIBRARY_PATHS
        }
        original_import = __import__

        def reject_sqlite(name: str, *args: object, **kwargs: object) -> object:
            if name == "sqlite3":
                raise ImportError("sqlite unavailable")
            return original_import(name, *args, **kwargs)

        with (
            patch("builtins.__import__", side_effect=reject_sqlite),
            patch.object(bsim_runtime, "_loaded_shared_objects") as loaded,
            self.assertRaisesRegex(BSimRuntimeError, "could not bootstrap"),
        ):
            bsim_runtime._bootstrap_and_validate_loaded_python_runtime(native_by_role)
        loaded.assert_not_called()

    def test_loaded_shared_objects_reports_unreadable_process_map(self) -> None:
        with (
            patch.object(Path, "read_text", side_effect=OSError("denied")),
            self.assertRaisesRegex(BSimRuntimeError, "shared objects are unreadable"),
        ):
            bsim_runtime._loaded_shared_objects()

    def test_forbidden_environment_snapshot_covers_python_and_loader_wildcards(
        self,
    ) -> None:
        snapshot = forbidden_environment_snapshot(
            {
                "PYTHON_FUTURE_HIDDEN_INPUT": "set",
                "LD_FUTURE_LOADER_INPUT": "set",
                "DYLD_INSERT_LIBRARIES": "set",
                "UNRELATED": "allowed",
            }
        )
        self.assertEqual(snapshot["PYTHON_FUTURE_HIDDEN_INPUT"], "set")
        self.assertEqual(snapshot["LD_FUTURE_LOADER_INPUT"], "set")
        self.assertEqual(snapshot["DYLD_INSERT_LIBRARIES"], "set")
        self.assertNotIn("UNRELATED", snapshot)

    def test_isolated_script_does_not_execute_pythonpath_sitecustomize(self) -> None:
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
            environment["PYTHONPATH"] = str(malicious)
            result = subprocess.run(
                [
                    str(project / ".venv/bin/python"),
                    "-I",
                    "-S",
                    "-B",
                    "-X",
                    "pycache_prefix=/proc/fidb-bsim-disabled-pycache",
                    str(project / "scripts/bsim_program_inventory.py"),
                    "--help",
                ],
                cwd=project,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())

    def test_worker_runtime_receipt_is_schema_and_digest_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "worker-runtime.json"
            document = {
                "schema_version": "fidb-bsim-worker-runtime/v1",
                "status": "pass",
                "worker_id": "worker-1",
            }
            path.write_text(json.dumps(document) + "\n", encoding="utf-8")
            result = load_worker_runtime_evidence(path, sha256_file(path))
            self.assertEqual(result["document"], document)
            with self.assertRaisesRegex(BSimRuntimeError, "digest differs"):
                load_worker_runtime_evidence(path, "0" * 64)


if __name__ == "__main__":
    unittest.main()
