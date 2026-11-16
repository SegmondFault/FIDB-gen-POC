from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import materialize_bsim_runtime_manifests as runtime_materializer

from scripts.materialize_bsim_runtime_manifests import (
    _native_runtime_libraries_line,
    _store_object,
    _update_intent,
    REVIEWED_GIT_SHA256,
    authoritative_index_head_issues,
    authoritative_path_dirt,
    require_clean_source_authority,
    source_git_revision,
    untracked_authoritative_files,
)


class BSimRuntimeManifestMaterializerTests(unittest.TestCase):
    def test_materializer_entry_requires_isolation_and_scrubs_python_env(self) -> None:
        flags = SimpleNamespace(
            isolated=1,
            no_site=1,
            ignore_environment=1,
            dont_write_bytecode=1,
            optimize=0,
        )
        with (
            patch.object(runtime_materializer.sys, "flags", flags),
            patch.object(
                runtime_materializer.sys,
                "executable",
                str(runtime_materializer.PROJECT_ROOT / ".venv/bin/python"),
            ),
            patch.object(
                runtime_materializer.sys,
                "pycache_prefix",
                runtime_materializer.PYCACHE_PREFIX,
            ),
            patch.dict(
                os.environ,
                {"PYTHONPATH": "/hostile", "JAVA_TOOL_OPTIONS": "-Xmx99g"},
                clear=True,
            ),
        ):
            runtime_materializer._require_isolated_entry()
            self.assertNotIn("PYTHONPATH", os.environ)
            self.assertNotIn("JAVA_TOOL_OPTIONS", os.environ)
            self.assertEqual(os.environ["PATH"], "/usr/bin:/bin")

        with (
            patch.object(
                runtime_materializer.sys,
                "flags",
                SimpleNamespace(
                    isolated=1,
                    no_site=1,
                    ignore_environment=1,
                    dont_write_bytecode=1,
                    optimize=1,
                ),
            ),
            patch.object(
                runtime_materializer.sys,
                "executable",
                str(runtime_materializer.PROJECT_ROOT / ".venv/bin/python"),
            ),
            patch.object(
                runtime_materializer.sys,
                "pycache_prefix",
                runtime_materializer.PYCACHE_PREFIX,
            ),
            self.assertRaisesRegex(SystemExit, "no optimization"),
        ):
            runtime_materializer._require_isolated_entry()

        with (
            patch.object(runtime_materializer.sys, "flags", flags),
            patch.object(
                runtime_materializer.sys,
                "executable",
                str(runtime_materializer.PROJECT_ROOT / ".venv/bin/python"),
            ),
            patch.object(
                runtime_materializer.sys,
                "pycache_prefix",
                runtime_materializer.PYCACHE_PREFIX,
            ),
            patch.dict(os.environ, {"LD_PRELOAD": "/hostile.so"}, clear=True),
            self.assertRaisesRegex(SystemExit, "loader overrides"),
        ):
            runtime_materializer._require_isolated_entry()

    def test_bootstrap_git_pin_matches_exact_executable(self) -> None:
        self.assertEqual(
            REVIEWED_GIT_SHA256,
            hashlib.sha256(Path("/usr/bin/git").read_bytes()).hexdigest(),
        )

    def test_source_authority_retains_historical_generations_and_adds_v47(
        self,
    ) -> None:
        paths = set(runtime_materializer.AUTHORITATIVE_GIT_PATHS)
        for generation in (
            "v14",
            "v15",
            "v16",
            "v17",
            "v18",
            "v19",
            "v21",
            "v22",
            "v23",
            "v26",
            "v27",
            "v28",
            "v29",
            "v33",
            "v37",
            "v38",
            "v39",
            "v40",
            "v42",
            "v43",
            "v44",
            "v45",
            "v47",
        ):
            with self.subTest(generation=generation):
                self.assertIn(f"scripts/supervise_bsim_c10_{generation}.py", paths)
                self.assertIn(f"scripts/bsim_c10_work_{generation}.py", paths)
                self.assertIn(
                    f"operations/fidb-bsim-typed-canary-{generation}.service",
                    paths,
                )
        self.assertIn("scripts/record_bsim_typed_terminal.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v21.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v22.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v23.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v26.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v27.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v28.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v29.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v33.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v38.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v39.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v40.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v42.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v43.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v44.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v45.py", paths)
        self.assertIn("scripts/record_bsim_typed_terminal_v47.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v21.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v22.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v23.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v26.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v27.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v28.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v29.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v33.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v38.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v39.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v40.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v42.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v43.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v44.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v45.py", paths)
        self.assertIn("scripts/record_bsim_qualification_terminal_v47.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v21.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v22.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v23.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v26.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v27.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v28.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v29.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v33.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v38.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v39.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v40.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v42.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v43.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v44.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v45.py", paths)
        self.assertIn("scripts/probe_bsim_qualification_v47.py", paths)
        self.assertIn("operations/fidb-bsim-qualification-v21.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v22.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v23.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v26.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v27.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v28.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v29.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v33.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v38.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v39.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v40.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v42.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v43.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v44.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v45.service", paths)
        self.assertIn("operations/fidb-bsim-qualification-v47.service", paths)
        self.assertIn("NOTICE", paths)
        self.assertIn("patches/ghidra-12.2-bsim-cache-race.patch", paths)
        self.assertIn("scripts/build_ghidra_bsim_patched_runtime.py", paths)

    def test_clean_git_revision_is_bound_and_authoritative_drift_is_rejected(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            source = project / "src/fidb_poc/runtime.py"
            source.parent.mkdir(parents=True)
            source.write_text("sealed = True\n", encoding="utf-8")
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            intent.write_text('[runtime]\npython_project_source = "src"\n')

            def git(*arguments: str) -> None:
                subprocess.run(
                    ["/usr/bin/git", *arguments],
                    cwd=project,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            git("init", "--quiet")
            git("add", "src", "bsim/backfill-c10-fresh-v47.intent.toml")
            git(
                "-c",
                "user.name=BSim test",
                "-c",
                "user.email=bsim-test@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "sealed fixture",
            )

            revision = source_git_revision(project)
            self.assertEqual(set(revision), {"source_git_commit", "source_git_tree"})
            self.assertTrue(all(len(value) in {40, 64} for value in revision.values()))
            runtime = {
                "source_git_tree": revision["source_git_tree"],
                "source_revision_executable": "/usr/bin/git",
                "source_revision_executable_sha256": REVIEWED_GIT_SHA256,
            }
            self.assertEqual(
                revision,
                require_clean_source_authority(
                    project,
                    intent_path=intent,
                    runtime=runtime,
                ),
            )

            with self.assertRaisesRegex(ValueError, "does not match"):
                require_clean_source_authority(
                    project,
                    intent_path=intent,
                    runtime={**runtime, "source_git_tree": "0" * 40},
                )

            with self.assertRaisesRegex(ValueError, "must not pin"):
                require_clean_source_authority(
                    project,
                    intent_path=intent,
                    runtime={
                        **runtime,
                        "source_git_commit": revision["source_git_commit"],
                    },
                )

            source.write_text("sealed = False\n", encoding="utf-8")
            dirt = authoritative_path_dirt(project, intent_path=intent)
            self.assertTrue(any("src/fidb_poc/runtime.py" in row for row in dirt))
            with self.assertRaisesRegex(
                ValueError, "authoritative source paths are dirty"
            ):
                require_clean_source_authority(project, intent_path=intent)

            source.write_text("sealed = True\n", encoding="utf-8")
            runner = project / "scripts/bsim_c10_work_v47.py"
            runner.parent.mkdir(parents=True)
            runner.write_text("# unreviewed runner\n", encoding="utf-8")
            dirt = authoritative_path_dirt(project, intent_path=intent)
            self.assertTrue(any("scripts/bsim_c10_work_v47.py" in row for row in dirt))

            host_probe = project / "scripts/probe_bsim_qualification_v47.py"
            host_probe.write_text("# unreviewed host probe\n", encoding="utf-8")
            dirt = authoritative_path_dirt(project, intent_path=intent)
            self.assertTrue(
                any("scripts/probe_bsim_qualification_v47.py" in row for row in dirt)
            )

            catalogue_builder = project / "scripts/build_bsim_capture_catalogue.py"
            catalogue_builder.write_text(
                "# unreviewed catalogue builder\n", encoding="utf-8"
            )
            dirt = authoritative_path_dirt(project, intent_path=intent)
            self.assertTrue(
                any("scripts/build_bsim_capture_catalogue.py" in row for row in dirt)
            )

    def test_index_flags_cannot_hide_authoritative_worktree_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            first = project / "src/fidb_poc/first.py"
            second = project / "src/fidb_poc/second.py"
            first.parent.mkdir(parents=True)
            first.write_text("value = 1\n", encoding="utf-8")
            second.write_text("value = 2\n", encoding="utf-8")
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            intent.write_text("[runtime]\n", encoding="utf-8")

            def git(*arguments: str) -> None:
                subprocess.run(
                    ["/usr/bin/git", *arguments],
                    cwd=project,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            git("init", "--quiet")
            git("add", "src", "bsim/backfill-c10-fresh-v47.intent.toml")
            git(
                "-c",
                "user.name=BSim test",
                "-c",
                "user.email=bsim-test@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "sealed fixture",
            )
            git("update-index", "--skip-worktree", "src/fidb_poc/first.py")
            git("update-index", "--assume-unchanged", "src/fidb_poc/second.py")
            first.write_text("value = 10\n", encoding="utf-8")
            second.write_text("value = 20\n", encoding="utf-8")

            issues = authoritative_index_head_issues(project, intent_path=intent)
            self.assertTrue(
                any("first.py: abnormal index flag S" in row for row in issues)
            )
            self.assertTrue(
                any("second.py: abnormal index flag h" in row for row in issues)
            )
            self.assertTrue(
                any("first.py: working bytes differ from HEAD" in row for row in issues)
            )
            self.assertTrue(
                any(
                    "second.py: working bytes differ from HEAD" in row for row in issues
                )
            )
            with self.assertRaisesRegex(
                ValueError, "authoritative source paths are dirty"
            ):
                require_clean_source_authority(project, intent_path=intent)

    def test_tracked_scripts_namespace_anchor_is_still_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            source = project / "src/fidb_poc/runtime.py"
            source.parent.mkdir(parents=True)
            source.write_text("sealed = True\n", encoding="utf-8")
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            intent.write_text("[runtime]\n", encoding="utf-8")
            anchor = project / "scripts.py"
            anchor.write_text("raise RuntimeError('shadowed')\n", encoding="utf-8")

            def git(*arguments: str) -> None:
                subprocess.run(
                    ["/usr/bin/git", *arguments],
                    cwd=project,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            git("init", "--quiet")
            git("add", "src", "scripts.py", "bsim/backfill-c10-fresh-v47.intent.toml")
            git(
                "-c",
                "user.name=BSim test",
                "-c",
                "user.email=bsim-test@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "sealed fixture",
            )
            issues = authoritative_index_head_issues(project, intent_path=intent)
            self.assertIn("scripts.py: scripts namespace anchor must be absent", issues)
            with self.assertRaisesRegex(ValueError, "anchor must be absent"):
                require_clean_source_authority(project, intent_path=intent)

    def test_cas_preview_is_read_only_then_write_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            payload = b"digest  ./runtime-file\n"
            digest, relative = _store_object(project, payload, write=False)
            self.assertFalse((project / relative).exists())

            digest, relative = _store_object(project, payload, write=True)
            target = project / relative
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(target.name, f"{digest}.manifest")
            self.assertEqual(
                (digest, relative), _store_object(project, payload, write=True)
            )

            target.write_bytes(b"conflict")
            with self.assertRaisesRegex(ValueError, "conflicts"):
                _store_object(project, payload, write=True)

    def test_ignored_source_bytes_are_not_accepted_as_committed_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            source = project / "src/fidb_poc/runtime.py"
            source.parent.mkdir(parents=True)
            source.write_text("sealed = True\n", encoding="utf-8")
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            intent.write_text("[runtime]\n", encoding="utf-8")
            (project / ".gitignore").write_text(
                "src/fidb_poc/ignored.py\n", encoding="utf-8"
            )

            def git(*arguments: str) -> None:
                subprocess.run(
                    ["/usr/bin/git", *arguments],
                    cwd=project,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            git("init", "--quiet")
            git("add", "src", "bsim/backfill-c10-fresh-v47.intent.toml")
            git(
                "-c",
                "user.name=BSim test",
                "-c",
                "user.email=bsim-test@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "sealed fixture",
            )
            ignored = project / "src/fidb_poc/ignored.py"
            ignored.write_text("unreviewed = True\n", encoding="utf-8")
            self.assertIn(
                "src/fidb_poc/ignored.py",
                untracked_authoritative_files(project, intent_path=intent),
            )
            with self.assertRaisesRegex(ValueError, "not committed"):
                require_clean_source_authority(project, intent_path=intent)

    def test_native_runtime_library_schema_round_trips_as_inline_tables(self) -> None:
        rows = [
            {
                "role": "libpython",
                "path": "/usr/lib/libpython.so",
                "sha256": "a" * 64,
            },
            {
                "role": "libcrypto",
                "path": "/usr/lib/libcrypto.so",
                "sha256": "b" * 64,
            },
        ]
        parsed = tomllib.loads(
            "[runtime]\n" + _native_runtime_libraries_line(rows) + "\n"
        )
        self.assertEqual(parsed["runtime"]["native_runtime_libraries"], rows)

        with self.assertRaisesRegex(ValueError, "unexpected fields"):
            _native_runtime_libraries_line([{**rows[0], "extra": "rejected"}])

    def test_intent_update_changes_only_generated_runtime_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            intent.write_text(
                'schema_version = "test"\n\n'
                "[runtime]\n"
                'java_home = "/java"\n'
                'generated_digest = "old"\n'
                'java_executable = "/java/bin/java"\n'
                'python_executable = ".venv/bin/python"\n'
                'python_venv_config = ".venv/pyvenv.cfg"\n'
                'python_site_packages = "site"\n'
                'zstd_executable = "/usr/bin/zstd"\n'
                "require_worker_cgroup_evidence = true\n\n"
                "[next]\n"
                "preserved = true\n",
                encoding="utf-8",
            )
            groups = (
                ("java_home", ['generated_digest = "new"']),
                ("java_executable", ['generated_java = "new"']),
                ("python_executable", ['generated_python = "new"']),
                ("python_venv_config", ['generated_venv = "new"']),
                ("python_site_packages", ['generated_site = "new"']),
                ("zstd_executable", ['generated_zstd = "new"']),
            )
            _update_intent(project, groups)
            first = intent.read_text(encoding="utf-8")
            self.assertIn('generated_digest = "new"', first)
            self.assertNotIn('generated_digest = "old"', first)
            self.assertIn("require_worker_cgroup_evidence = true", first)
            self.assertIn("[next]\npreserved = true", first)

            _update_intent(project, groups)
            self.assertEqual(first, intent.read_text(encoding="utf-8"))

    def test_intent_update_rejects_missing_anchor_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            intent = project / "bsim/backfill-c10-fresh-v47.intent.toml"
            intent.parent.mkdir(parents=True)
            original = '[runtime]\njava_home = "/java"\n\n[next]\npreserved = true\n'
            intent.write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "insertion anchors"):
                _update_intent(
                    project,
                    (("python_executable_sha256", ["generated = true"]),),
                )
            self.assertEqual(intent.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
