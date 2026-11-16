#!/usr/bin/env python3
"""Build content-addressed Ghidra, Java and Python runtime manifests.

The default mode is read-only and prints the exact TOML fields for the v47
intent.  ``--write`` additionally installs immutable manifest bytes beneath
``artifacts/bsim/profiles/sha256``.  ``--update-intent`` performs the one
supported deterministic update of the reviewed v47 intent; generated campaign
authority remains outside this tool's scope.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import tomllib
import types
from typing import Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"


AUTHORITATIVE_GIT_PATHS = (
    "NOTICE",
    "patches/ghidra-12.2-bsim-cache-race.patch",
    "src",
    "scripts.py",
    "scripts/__init__.py",
    "scripts/materialize_bsim_runtime_manifests.py",
    "scripts/materialize_bsim_c10_authority.py",
    "scripts/build_ghidra_bsim_patched_runtime.py",
    "scripts/plan_bsim_c10.py",
    "scripts/bsim_isolated_cli.py",
    "scripts/record_bsim_typed_terminal.py",
    "scripts/record_bsim_typed_terminal_v18.py",
    "scripts/record_bsim_typed_terminal_v19.py",
    "scripts/record_bsim_typed_terminal_v21.py",
    "scripts/record_bsim_typed_terminal_v22.py",
    "scripts/record_bsim_typed_terminal_v23.py",
    "scripts/record_bsim_typed_terminal_v24.py",
    "scripts/record_bsim_typed_terminal_v25.py",
    "scripts/record_bsim_typed_terminal_v26.py",
    "scripts/record_bsim_typed_terminal_v27.py",
    "scripts/record_bsim_typed_terminal_v28.py",
    "scripts/record_bsim_typed_terminal_v29.py",
    "scripts/record_bsim_typed_terminal_v33.py",
    "scripts/record_bsim_typed_terminal_v34.py",
    "scripts/record_bsim_typed_terminal_v35.py",
    "scripts/record_bsim_typed_terminal_v36.py",
    "scripts/record_bsim_typed_terminal_v37.py",
    "scripts/record_bsim_typed_terminal_v38.py",
    "scripts/record_bsim_typed_terminal_v39.py",
    "scripts/record_bsim_typed_terminal_v40.py",
    "scripts/record_bsim_typed_terminal_v42.py",
    "scripts/record_bsim_typed_terminal_v43.py",
    "scripts/record_bsim_typed_terminal_v44.py",
    "scripts/record_bsim_typed_terminal_v45.py",
    "scripts/record_bsim_typed_terminal_v47.py",
    "scripts/record_bsim_qualification_terminal.py",
    "scripts/record_bsim_qualification_terminal_v19.py",
    "scripts/record_bsim_qualification_terminal_v21.py",
    "scripts/record_bsim_qualification_terminal_v22.py",
    "scripts/record_bsim_qualification_terminal_v23.py",
    "scripts/record_bsim_qualification_terminal_v24.py",
    "scripts/record_bsim_qualification_terminal_v25.py",
    "scripts/record_bsim_qualification_terminal_v26.py",
    "scripts/record_bsim_qualification_terminal_v27.py",
    "scripts/record_bsim_qualification_terminal_v28.py",
    "scripts/record_bsim_qualification_terminal_v29.py",
    "scripts/record_bsim_qualification_terminal_v33.py",
    "scripts/record_bsim_qualification_terminal_v34.py",
    "scripts/record_bsim_qualification_terminal_v35.py",
    "scripts/record_bsim_qualification_terminal_v36.py",
    "scripts/record_bsim_qualification_terminal_v37.py",
    "scripts/record_bsim_qualification_terminal_v38.py",
    "scripts/record_bsim_qualification_terminal_v39.py",
    "scripts/record_bsim_qualification_terminal_v40.py",
    "scripts/record_bsim_qualification_terminal_v42.py",
    "scripts/record_bsim_qualification_terminal_v43.py",
    "scripts/record_bsim_qualification_terminal_v44.py",
    "scripts/record_bsim_qualification_terminal_v45.py",
    "scripts/record_bsim_qualification_terminal_v47.py",
    "scripts/capture_bsim_objects.py",
    "scripts/capture_bsim_project.py",
    "scripts/build_bsim_capture_catalogue.py",
    "scripts/import_bsim_sealed_objects.py",
    "scripts/bsim_program_inventory.py",
    "scripts/bsim_bulk_dumpsigs.py",
    "scripts/supervise_bsim_c10.py",
    "scripts/supervise_bsim_c10_v14.py",
    "scripts/supervise_bsim_c10_v15.py",
    "scripts/supervise_bsim_c10_v16.py",
    "scripts/supervise_bsim_c10_v17.py",
    "scripts/supervise_bsim_c10_v18.py",
    "scripts/supervise_bsim_c10_v19.py",
    "scripts/supervise_bsim_c10_v21.py",
    "scripts/supervise_bsim_c10_v22.py",
    "scripts/supervise_bsim_c10_v23.py",
    "scripts/supervise_bsim_c10_v24.py",
    "scripts/supervise_bsim_c10_v25.py",
    "scripts/supervise_bsim_c10_v26.py",
    "scripts/supervise_bsim_c10_v27.py",
    "scripts/supervise_bsim_c10_v28.py",
    "scripts/supervise_bsim_c10_v29.py",
    "scripts/supervise_bsim_c10_v33.py",
    "scripts/supervise_bsim_c10_v34.py",
    "scripts/supervise_bsim_c10_v35.py",
    "scripts/supervise_bsim_c10_v36.py",
    "scripts/supervise_bsim_c10_v37.py",
    "scripts/supervise_bsim_c10_v38.py",
    "scripts/supervise_bsim_c10_v39.py",
    "scripts/supervise_bsim_c10_v40.py",
    "scripts/supervise_bsim_c10_v42.py",
    "scripts/supervise_bsim_c10_v43.py",
    "scripts/supervise_bsim_c10_v44.py",
    "scripts/supervise_bsim_c10_v45.py",
    "scripts/supervise_bsim_c10_v47.py",
    "scripts/bsim_c10_work.py",
    "scripts/bsim_c10_work_v14.py",
    "scripts/bsim_c10_work_v15.py",
    "scripts/bsim_c10_work_v16.py",
    "scripts/bsim_c10_work_v17.py",
    "scripts/bsim_c10_work_v18.py",
    "scripts/bsim_c10_work_v19.py",
    "scripts/bsim_c10_work_v21.py",
    "scripts/bsim_c10_work_v22.py",
    "scripts/bsim_c10_work_v23.py",
    "scripts/bsim_c10_work_v24.py",
    "scripts/bsim_c10_work_v25.py",
    "scripts/bsim_c10_work_v26.py",
    "scripts/bsim_c10_work_v27.py",
    "scripts/bsim_c10_work_v28.py",
    "scripts/bsim_c10_work_v29.py",
    "scripts/bsim_c10_work_v33.py",
    "scripts/bsim_c10_work_v34.py",
    "scripts/bsim_c10_work_v35.py",
    "scripts/bsim_c10_work_v36.py",
    "scripts/bsim_c10_work_v37.py",
    "scripts/bsim_c10_work_v38.py",
    "scripts/bsim_c10_work_v39.py",
    "scripts/bsim_c10_work_v40.py",
    "scripts/bsim_c10_work_v42.py",
    "scripts/bsim_c10_work_v43.py",
    "scripts/bsim_c10_work_v44.py",
    "scripts/bsim_c10_work_v45.py",
    "scripts/bsim_c10_work_v47.py",
    "scripts/probe_bsim_qualification_v18.py",
    "scripts/probe_bsim_qualification_v19.py",
    "scripts/probe_bsim_qualification_v21.py",
    "scripts/probe_bsim_qualification_v22.py",
    "scripts/probe_bsim_qualification_v23.py",
    "scripts/probe_bsim_qualification_v24.py",
    "scripts/probe_bsim_qualification_v25.py",
    "scripts/probe_bsim_qualification_v26.py",
    "scripts/probe_bsim_qualification_v27.py",
    "scripts/probe_bsim_qualification_v28.py",
    "scripts/probe_bsim_qualification_v29.py",
    "scripts/probe_bsim_qualification_v33.py",
    "scripts/probe_bsim_qualification_v34.py",
    "scripts/probe_bsim_qualification_v35.py",
    "scripts/probe_bsim_qualification_v36.py",
    "scripts/probe_bsim_qualification_v37.py",
    "scripts/probe_bsim_qualification_v38.py",
    "scripts/probe_bsim_qualification_v39.py",
    "scripts/probe_bsim_qualification_v40.py",
    "scripts/probe_bsim_qualification_v42.py",
    "scripts/probe_bsim_qualification_v43.py",
    "scripts/probe_bsim_qualification_v44.py",
    "scripts/probe_bsim_qualification_v45.py",
    "scripts/probe_bsim_qualification_v47.py",
    "scripts/resolve_bsim_c10_workers.py",
    "scripts/preflight_bsim_c10.py",
    "operations/fidb-bsim-worker@.service",
    "operations/fidb-bsim-typed-canary-v14.service",
    "operations/fidb-bsim-typed-canary-v15.service",
    "operations/fidb-bsim-typed-canary-v16.service",
    "operations/fidb-bsim-typed-canary-v17.service",
    "operations/fidb-bsim-typed-canary-v18.service",
    "operations/fidb-bsim-typed-canary-v19.service",
    "operations/fidb-bsim-typed-canary-v21.service",
    "operations/fidb-bsim-typed-canary-v22.service",
    "operations/fidb-bsim-typed-canary-v23.service",
    "operations/fidb-bsim-typed-canary-v24.service",
    "operations/fidb-bsim-typed-canary-v25.service",
    "operations/fidb-bsim-typed-canary-v26.service",
    "operations/fidb-bsim-typed-canary-v27.service",
    "operations/fidb-bsim-typed-canary-v28.service",
    "operations/fidb-bsim-typed-canary-v29.service",
    "operations/fidb-bsim-typed-canary-v33.service",
    "operations/fidb-bsim-typed-canary-v34.service",
    "operations/fidb-bsim-typed-canary-v35.service",
    "operations/fidb-bsim-typed-canary-v36.service",
    "operations/fidb-bsim-typed-canary-v37.service",
    "operations/fidb-bsim-typed-canary-v38.service",
    "operations/fidb-bsim-typed-canary-v39.service",
    "operations/fidb-bsim-typed-canary-v40.service",
    "operations/fidb-bsim-typed-canary-v42.service",
    "operations/fidb-bsim-typed-canary-v43.service",
    "operations/fidb-bsim-typed-canary-v44.service",
    "operations/fidb-bsim-typed-canary-v45.service",
    "operations/fidb-bsim-typed-canary-v47.service",
    "operations/fidb-bsim-qualification-v18.service",
    "operations/fidb-bsim-qualification-v19.service",
    "operations/fidb-bsim-qualification-v21.service",
    "operations/fidb-bsim-qualification-v22.service",
    "operations/fidb-bsim-qualification-v23.service",
    "operations/fidb-bsim-qualification-v24.service",
    "operations/fidb-bsim-qualification-v25.service",
    "operations/fidb-bsim-qualification-v26.service",
    "operations/fidb-bsim-qualification-v27.service",
    "operations/fidb-bsim-qualification-v28.service",
    "operations/fidb-bsim-qualification-v29.service",
    "operations/fidb-bsim-qualification-v33.service",
    "operations/fidb-bsim-qualification-v34.service",
    "operations/fidb-bsim-qualification-v35.service",
    "operations/fidb-bsim-qualification-v36.service",
    "operations/fidb-bsim-qualification-v37.service",
    "operations/fidb-bsim-qualification-v38.service",
    "operations/fidb-bsim-qualification-v39.service",
    "operations/fidb-bsim-qualification-v40.service",
    "operations/fidb-bsim-qualification-v42.service",
    "operations/fidb-bsim-qualification-v43.service",
    "operations/fidb-bsim-qualification-v44.service",
    "operations/fidb-bsim-qualification-v45.service",
    "operations/fidb-bsim-qualification-v47.service",
    "operations/bsim-worker.env.example",
    "bsim/work-ledger-v2.sql",
)
SCRIPT_NAMESPACE_REQUIRED_ABSENT_PATHS = (
    "scripts.py",
    "scripts/__init__.py",
)
REVIEWED_GIT_SHA256 = "6ecf9d07e5243c833b603e1d4c9684b7f337b0db314c4ca5833db2dfea29e7a8"


def _require_isolated_entry() -> None:
    expected_python = PROJECT_ROOT / ".venv/bin/python"
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.flags.optimize != 0
        or sys.pycache_prefix != PYCACHE_PREFIX
        or Path(sys.executable) != expected_python
    ):
        raise SystemExit(
            "runtime manifest materializer requires exact .venv Python with "
            "-I -S -B, no optimization, and the sealed pycache prefix"
        )
    injected_loader = sorted(
        name
        for name, value in os.environ.items()
        if value and name.startswith(("LD_", "DYLD_"))
    )
    if injected_loader:
        raise SystemExit(
            "runtime manifest materializer rejects loader overrides: "
            + ", ".join(injected_loader)
        )
    os.environ.clear()
    os.environ.update(
        {
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "TZ": "UTC",
        }
    )


def _git(
    project_root: Path, *arguments: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    executable = Path("/usr/bin/git")
    if (
        not executable.is_file()
        or executable.is_symlink()
        or hashlib.sha256(executable.read_bytes()).hexdigest() != REVIEWED_GIT_SHA256
    ):
        raise ValueError("exact /usr/bin/git authority tool is unavailable")
    environment = {
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "HOME": "/dev/null",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "TZ": "UTC",
    }
    result = subprocess.run(
        [
            str(executable),
            "-c",
            "core.excludesFile=/dev/null",
            *arguments,
        ],
        cwd=project_root,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
        timeout=30,
    )
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "git failed"
        raise ValueError(f"could not inspect source Git authority: {detail}")
    return result


def _verified_head_payload(project_root: Path, relative: str) -> tuple[Path, bytes]:
    """Read one regular source file and bind those exact bytes to ``HEAD``."""

    spelling = PurePosixPath(relative)
    if spelling.is_absolute() or any(
        part in {"", ".", ".."} for part in spelling.parts
    ):
        raise ValueError("verified source path is unsafe")
    path = project_root.resolve()
    for part in spelling.parts:
        path /= part
        if path.is_symlink():
            raise ValueError(f"verified source traverses a symlink: {relative}")
    if not path.is_file():
        raise ValueError(f"verified source is unavailable: {relative}")
    rows = _parse_head_rows(
        _git(
            project_root,
            "ls-tree",
            "-z",
            "--full-tree",
            "HEAD",
            "--",
            relative,
        ).stdout
    )
    if set(rows) != {relative}:
        raise ValueError(f"verified source is not one exact HEAD blob: {relative}")
    mode, expected_object = rows[relative]
    if mode not in {"100644", "100755"}:
        raise ValueError(f"verified source is not a regular HEAD file: {relative}")
    object_format = _git(
        project_root, "rev-parse", "--show-object-format"
    ).stdout.strip()
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("verified source Git object format is unsupported")
    payload = path.read_bytes()
    digest = hashlib.new(object_format)
    digest.update(f"blob {len(payload)}\0".encode("ascii"))
    digest.update(payload)
    if digest.hexdigest() != expected_object:
        raise ValueError(f"verified source bytes differ from HEAD: {relative}")
    return path, payload


def _load_verified_runtime_api(project_root: Path):
    path, payload = _verified_head_payload(project_root, "src/fidb_poc/bsim_runtime.py")
    name = "_fidb_verified_bsim_runtime_materializer_api"
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = "fidb_poc"
    sys.modules[name] = module
    try:
        exec(compile(payload, str(path), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _install_runtime_api(module: object) -> None:
    names = (
        "JAVA_HOME_MANIFEST_SCHEMA",
        "JAVA_HOME_MANIFEST_EXCLUDED_PATHS",
        "JAVA_HOME_MANIFEST_SYMLINK_POLICY",
        "HOST_OS_TCB_RESIDUAL",
        "GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY",
        "NATIVE_RUNTIME_LIBRARY_PATHS",
        "PYTHON_PROJECT_SOURCE_EXCLUDED_DIRECTORY_NAMES",
        "PYTHON_PROJECT_SOURCE_MANIFEST_SCHEMA",
        "PYTHON_PROJECT_SOURCE_MANIFEST_SYMLINK_POLICY",
        "PYTHON_PYCACHE_PREFIX",
        "PYTHON_SITE_PACKAGES_MANIFEST_SCHEMA",
        "PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY",
        "PYTHON_STDLIB_MANIFEST_EXCLUDED_PATHS",
        "PYTHON_STDLIB_MANIFEST_SCHEMA",
        "PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY",
        "PYTHON_STDLIB_REQUIRED_ABSENT_PATHS",
        "RUNTIME_MANIFEST_ALGORITHM",
        "RUNTIME_MANIFEST_PATH_SPELLING",
        "RUNTIME_MANIFEST_SCHEMA",
        "RUNTIME_MANIFEST_STATE",
        "SEALED_TOOL_EXECUTABLE_PATHS",
        "_java_runtime_version",
        "regular_tree_manifest_payload",
        "zstd_version",
    )
    for name in names:
        value = getattr(module, name, None)
        if value is None:
            raise ValueError(f"verified runtime API lacks {name}")
        globals()[name] = value


def source_git_revision(project_root: Path) -> dict[str, str]:
    """Return the exact committed revision and committed ``src`` tree OID."""

    project_root = project_root.resolve()
    commit = _git(project_root, "rev-parse", "--verify", "HEAD^{commit}").stdout.strip()
    tree = _git(project_root, "rev-parse", "--verify", "HEAD:src").stdout.strip()
    for label, value in (("commit", commit), ("src tree", tree)):
        if len(value) not in {40, 64} or any(
            character not in "0123456789abcdef" for character in value
        ):
            raise ValueError(f"source Git {label} is not a canonical object ID")
    return {"source_git_commit": commit, "source_git_tree": tree}


def _authoritative_paths(project_root: Path, intent_path: Path) -> tuple[str, ...]:
    try:
        intent_relative = (
            intent_path.resolve().relative_to(project_root.resolve()).as_posix()
        )
    except ValueError as error:
        raise ValueError("v33 intent escapes the source repository") from error
    return (*AUTHORITATIVE_GIT_PATHS, intent_relative)


def _parse_index_rows(payload: str) -> dict[str, tuple[str, str, str]]:
    result: dict[str, tuple[str, str, str]] = {}
    for row in payload.split("\0"):
        if not row:
            continue
        metadata, separator, spelling = row.partition("\t")
        fields = metadata.split()
        if not separator or len(fields) != 3 or spelling in result:
            raise ValueError("authoritative Git index output is malformed")
        mode, object_id, stage = fields
        result[spelling] = (mode, object_id, stage)
    return result


def _parse_head_rows(payload: str) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    for row in payload.split("\0"):
        if not row:
            continue
        metadata, separator, spelling = row.partition("\t")
        fields = metadata.split()
        if (
            not separator
            or len(fields) != 3
            or fields[1] != "blob"
            or spelling in result
        ):
            raise ValueError("authoritative HEAD tree output is malformed")
        mode, _kind, object_id = fields
        result[spelling] = (mode, object_id)
    return result


def authoritative_index_head_issues(
    project_root: Path, *, intent_path: Path
) -> tuple[str, ...]:
    """Prove normal index flags and exact working bytes against ``HEAD``.

    Git porcelain status intentionally honors assume-unchanged and
    skip-worktree.  This independent comparison prevents either index flag
    from hiding modified or missing execution-authority bytes.
    """

    project_root = project_root.resolve()
    paths = _authoritative_paths(project_root, intent_path)
    flag_rows: dict[str, str] = {}
    for row in _git(project_root, "ls-files", "-v", "-z", "--", *paths).stdout.split(
        "\0"
    ):
        if not row:
            continue
        if len(row) < 3 or row[1] != " " or row[2:] in flag_rows:
            raise ValueError("authoritative Git index flags are malformed")
        flag_rows[row[2:]] = row[0]
    index_rows = _parse_index_rows(
        _git(project_root, "ls-files", "--stage", "-z", "--", *paths).stdout
    )
    head_rows = _parse_head_rows(
        _git(
            project_root,
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            "HEAD",
            "--",
            *paths,
        ).stdout
    )
    issues: list[str] = []
    if set(flag_rows) != set(index_rows):
        issues.append("authoritative index flag/path sets differ")
    for spelling, flag in sorted(flag_rows.items()):
        if flag != "H":
            issues.append(f"{spelling}: abnormal index flag {flag}")
    if set(index_rows) != set(head_rows):
        for spelling in sorted(set(index_rows) - set(head_rows)):
            issues.append(f"{spelling}: index entry is absent from HEAD")
        for spelling in sorted(set(head_rows) - set(index_rows)):
            issues.append(f"{spelling}: HEAD entry is absent from the index")
    object_format = _git(
        project_root, "rev-parse", "--show-object-format"
    ).stdout.strip()
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("authoritative Git object format is unsupported")
    for spelling, (head_mode, head_object) in sorted(head_rows.items()):
        index = index_rows.get(spelling)
        if index is None:
            continue
        index_mode, index_object, stage = index
        if stage != "0" or (index_mode, index_object) != (head_mode, head_object):
            issues.append(f"{spelling}: index entry differs from HEAD")
        if head_mode not in {"100644", "100755"}:
            issues.append(f"{spelling}: HEAD entry is not a regular file")
            continue
        relative = PurePosixPath(spelling)
        if relative.is_absolute() or any(
            part in {"", ".", ".."} for part in relative.parts
        ):
            raise ValueError("authoritative Git path is unsafe")
        candidate = project_root
        unsafe = False
        for part in relative.parts:
            candidate /= part
            if candidate.is_symlink():
                unsafe = True
                break
        if unsafe or not candidate.is_file():
            issues.append(f"{spelling}: working regular file is unavailable")
            continue
        payload = candidate.read_bytes()
        digest = hashlib.new(object_format)
        digest.update(f"blob {len(payload)}\0".encode("ascii"))
        digest.update(payload)
        if digest.hexdigest() != head_object:
            issues.append(f"{spelling}: working bytes differ from HEAD")
        executable = bool(candidate.stat().st_mode & 0o111)
        if executable != (head_mode == "100755"):
            issues.append(f"{spelling}: working executable mode differs from HEAD")
    for spelling in SCRIPT_NAMESPACE_REQUIRED_ABSENT_PATHS:
        candidate = project_root / spelling
        if candidate.exists() or candidate.is_symlink():
            issues.append(f"{spelling}: scripts namespace anchor must be absent")
    return tuple(issues)


def authoritative_path_dirt(
    project_root: Path, *, intent_path: Path
) -> tuple[str, ...]:
    """Return staged, unstaged, and untracked authoritative-path status rows."""

    project_root = project_root.resolve()
    intent_path = intent_path.resolve()
    paths = _authoritative_paths(project_root, intent_path)
    result = _git(
        project_root,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=none",
        "--",
        *paths,
    )
    rows = [line for line in result.stdout.splitlines() if line]
    rows.extend(
        f"!! {issue}"
        for issue in authoritative_index_head_issues(
            project_root, intent_path=intent_path
        )
    )
    return tuple(rows)


def untracked_authoritative_files(
    project_root: Path, *, intent_path: Path
) -> tuple[str, ...]:
    """Return manifest-included bytes absent from Git's committed file set.

    ``git status`` intentionally honors ignore rules, so it cannot alone prove
    that every byte entering the source manifest is committed.
    """

    project_root = project_root.resolve()
    intent_path = intent_path.resolve()
    paths = _authoritative_paths(project_root, intent_path)
    tracked = {
        value
        for value in _git(
            project_root, "ls-files", "--cached", "-z", "--", *paths
        ).stdout.split("\0")
        if value
    }
    included: set[str] = set()
    for spelling in paths:
        candidate = project_root / spelling
        if candidate.is_dir() and spelling == "src":
            for directory, names, filenames in os.walk(candidate, topdown=True):
                names[:] = sorted(name for name in names if name != "__pycache__")
                for name in sorted(filenames):
                    path = Path(directory) / name
                    included.add(path.relative_to(project_root).as_posix())
        elif candidate.exists() or candidate.is_symlink():
            included.add(candidate.relative_to(project_root).as_posix())
    return tuple(sorted(included - tracked))


def require_clean_source_authority(
    project_root: Path,
    *,
    intent_path: Path,
    runtime: Mapping[str, object] | None = None,
) -> dict[str, str]:
    """Gate production materialization on one clean committed source state."""

    if runtime is not None and (
        runtime.get("source_revision_executable") != "/usr/bin/git"
        or runtime.get("source_revision_executable_sha256") != REVIEWED_GIT_SHA256
    ):
        raise ValueError("runtime source-revision executable is not pre-reviewed")
    untracked = untracked_authoritative_files(project_root, intent_path=intent_path)
    if untracked:
        raise ValueError(
            "authoritative source files are not committed: " + ", ".join(untracked)
        )
    dirt = authoritative_path_dirt(project_root, intent_path=intent_path)
    if dirt:
        raise ValueError("authoritative source paths are dirty: " + "; ".join(dirt))
    revision = source_git_revision(project_root)
    if runtime is not None:
        if "source_git_commit" in runtime:
            raise ValueError(
                "runtime intent must not pin the self-referential source_git_commit"
            )
        if runtime.get("source_git_tree") != revision["source_git_tree"]:
            raise ValueError(
                "runtime.source_git_tree does not match the clean committed source"
            )
    return revision


def _store_object(
    project_root: Path, payload: bytes, *, write: bool
) -> tuple[str, str]:
    digest = hashlib.sha256(payload).hexdigest()
    relative = Path(f"artifacts/bsim/profiles/sha256/{digest[:2]}/{digest}.manifest")
    target = project_root / relative
    if target.exists():
        if (
            target.is_symlink()
            or not target.is_file()
            or target.read_bytes() != payload
        ):
            raise ValueError(f"runtime manifest CAS object conflicts: {target}")
    elif write:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            prefix=f".{digest}.", suffix=".tmp", dir=target.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
                try:
                    os.link(temporary, target)
                except FileExistsError:
                    if target.is_symlink() or target.read_bytes() != payload:
                        raise ValueError(
                            f"runtime manifest CAS object conflicts: {target}"
                        )
            finally:
                temporary.unlink(missing_ok=True)
    return digest, relative.as_posix()


def _fields(
    *,
    project_root: Path,
    root: Path,
    prefix: str,
    schema: str,
    symlink_policy: str,
    excluded_relative_paths: tuple[str, ...] = (),
    excluded_directory_names: tuple[str, ...] = (),
    write: bool,
) -> list[str]:
    payload, files = regular_tree_manifest_payload(
        root,
        symlink_policy=symlink_policy,
        excluded_relative_paths=excluded_relative_paths,
        excluded_directory_names=excluded_directory_names,
    )
    digest, object_key = _store_object(project_root, payload, write=write)
    result = [
        f"# {prefix}: {files} regular files",
        f'{prefix}_schema = "{schema}"',
        f'{prefix}_algorithm = "{RUNTIME_MANIFEST_ALGORITHM}"',
        f'{prefix}_path_spelling = "{RUNTIME_MANIFEST_PATH_SPELLING}"',
        f'{prefix}_symlink_policy = "{symlink_policy}"',
    ]
    if excluded_relative_paths:
        rendered = ", ".join(f'"{value}"' for value in excluded_relative_paths)
        result.append(f"{prefix}_excluded_paths = [{rendered}]")
    if excluded_directory_names:
        rendered = ", ".join(f'"{value}"' for value in excluded_directory_names)
        result.append(f"{prefix}_excluded_directory_names = [{rendered}]")
    result.extend(
        [
            f'{prefix}_sha256 = "{digest}"',
            f'{prefix}_object_key = "{object_key}"',
            f'{prefix}_state = "{RUNTIME_MANIFEST_STATE}"',
        ]
    )
    return result


def _native_runtime_libraries_line(
    native_libraries: list[dict[str, str]],
) -> str:
    """Render the one supported ordered array-of-inline-tables authority."""

    required = {"role", "path", "sha256"}
    if any(set(row) != required for row in native_libraries):
        raise ValueError("native runtime-library row has unexpected fields")
    return (
        "native_runtime_libraries = ["
        + ", ".join(
            "{ "
            f"role = {json.dumps(row['role'])}, "
            f"path = {json.dumps(row['path'])}, "
            f"sha256 = {json.dumps(row['sha256'])}"
            " }"
            for row in native_libraries
        )
        + "]"
    )


def _update_intent(
    project_root: Path, groups: tuple[tuple[str, list[str]], ...]
) -> None:
    intent = project_root / "bsim/backfill-c10-fresh-v47.intent.toml"
    original = intent.read_text(encoding="utf-8")
    lines = original.splitlines()
    try:
        start = lines.index("[runtime]") + 1
        end = next(
            index for index in range(start, len(lines)) if lines[index].startswith("[")
        )
    except (ValueError, StopIteration) as error:
        raise ValueError("v47 intent lacks a bounded [runtime] section") from error

    generated_keys = {
        line.split("=", 1)[0].strip()
        for _anchor, group in groups
        for line in group
        if "=" in line and not line.lstrip().startswith("#")
    }
    generated_comment_prefixes = tuple(
        line.split(":", 1)[0] + ":"
        for _anchor, group in groups
        for line in group
        if line.startswith("# ") and ":" in line
    )
    retained = []
    for line in lines[start:end]:
        key = line.split("=", 1)[0].strip() if "=" in line else ""
        if key in generated_keys or line.startswith(generated_comment_prefixes):
            continue
        retained.append(line)

    rendered: list[str] = []
    pending = dict(groups)
    for line in retained:
        rendered.append(line)
        key = line.split("=", 1)[0].strip() if "=" in line else ""
        if key in pending:
            rendered.extend(pending.pop(key))
    if pending:
        raise ValueError(
            "v47 intent lacks runtime insertion anchors: " + ", ".join(sorted(pending))
        )
    replacement = [*lines[:start], *rendered, *lines[end:]]
    updated = "\n".join(replacement) + "\n"
    if updated == original:
        return
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix=f".{intent.name}.",
        suffix=".tmp",
        dir=intent.parent,
        delete=False,
    ) as stream:
        temporary = Path(stream.name)
        try:
            os.chmod(temporary, intent.stat().st_mode & 0o777)
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, intent)
        finally:
            temporary.unlink(missing_ok=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description=(
            "Compute v47 Ghidra, Java, Python, package, and source-tree authority"
        )
    )
    result.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    result.add_argument(
        "--write",
        action="store_true",
        help="materialize CAS objects; default is a read-only digest preview",
    )
    result.add_argument(
        "--update-intent",
        action="store_true",
        help=(
            "replace only generated runtime fields in the v47 intent; requires --write"
        ),
    )
    return result


def main(argv: list[str] | None = None) -> int:
    _require_isolated_entry()
    arguments = parser().parse_args(argv)
    project_root = arguments.project_root.expanduser().resolve()
    if project_root != PROJECT_ROOT:
        raise ValueError(
            "runtime manifest materialization must run for this exact checkout"
        )
    if arguments.update_intent and not arguments.write:
        raise ValueError("--update-intent requires --write")
    intent_path = project_root / "bsim/backfill-c10-fresh-v47.intent.toml"
    try:
        revision = require_clean_source_authority(
            project_root,
            intent_path=intent_path,
        )
    except ValueError as error:
        if arguments.write:
            raise
        print(
            f"read-only preview blocked by source authority: {error}", file=sys.stderr
        )
        return 2
    _install_runtime_api(_load_verified_runtime_api(project_root))
    intent = tomllib.loads(intent_path.read_text(encoding="utf-8"))
    runtime = intent.get("runtime")
    if not isinstance(runtime, dict):
        raise ValueError("v47 intent lacks its runtime authority")
    ghidra_execution_root = Path(str(runtime["ghidra_execution_root"]))
    ghidra_runtime_root = Path(str(runtime["ghidra_runtime_root"]))
    java_home = Path(str(runtime["java_home"]))
    java_executable = java_home / "bin/java"
    python_executable = project_root / ".venv/bin/python"
    python_resolved_executable = python_executable.resolve()
    python_stdlib = Path("/usr/lib/python3.14")
    project_source = project_root / "src"
    python_venv_config = project_root / ".venv/pyvenv.cfg"
    site_packages = project_root / ".venv/lib/python3.14/site-packages"
    zstd_executable = Path("/usr/bin/zstd")
    zstd_shared_library_soname = Path("/usr/lib/libzstd.so.1")
    native_libraries = []
    for role, spelling in NATIVE_RUNTIME_LIBRARY_PATHS:
        path = Path(spelling)
        native_libraries.append(
            {
                "role": role,
                "path": spelling,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    ghidra_execution_fields = _fields(
        project_root=project_root,
        root=ghidra_execution_root,
        prefix="ghidra_execution_manifest",
        schema=RUNTIME_MANIFEST_SCHEMA,
        symlink_policy=GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
        write=arguments.write,
    )
    ghidra_runtime_fields = _fields(
        project_root=project_root,
        root=ghidra_runtime_root,
        prefix="ghidra_runtime_manifest",
        schema=RUNTIME_MANIFEST_SCHEMA,
        symlink_policy=GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
        write=arguments.write,
    )
    ghidra_identity_fields = []
    for digest_key, path_key in (
        ("ghidra_application_properties_sha256", "ghidra_application_properties"),
        ("bsim_jar_sha256", "bsim_jar"),
        ("generic_jar_sha256", "generic_jar"),
        ("decompiler_jar_sha256", "decompiler_jar"),
        ("software_modeling_jar_sha256", "software_modeling_jar"),
        ("base_jar_sha256", "base_jar"),
        ("native_decompiler_sha256", "native_decompiler"),
        ("configuration_sha256", "configuration_path"),
        ("weights_sha256", "weights_path"),
        ("exporter_sha256", "bsim_jar"),
    ):
        path = Path(str(runtime[path_key]))
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Ghidra runtime file is unavailable: {path}")
        ghidra_identity_fields.append(
            f'{digest_key} = "{hashlib.sha256(path.read_bytes()).hexdigest()}"'
        )
    java_fields = _fields(
        project_root=project_root,
        root=java_home,
        prefix="java_home_manifest",
        schema=JAVA_HOME_MANIFEST_SCHEMA,
        symlink_policy=JAVA_HOME_MANIFEST_SYMLINK_POLICY,
        excluded_relative_paths=JAVA_HOME_MANIFEST_EXCLUDED_PATHS,
        write=arguments.write,
    )
    java_identity_fields = [
        "java_executable_sha256 = "
        f'"{hashlib.sha256(java_executable.read_bytes()).hexdigest()}"',
        f'java_runtime_version = "{_java_runtime_version(java_executable)}"',
    ]
    stdlib_fields = _fields(
        project_root=project_root,
        root=python_stdlib,
        prefix="python_stdlib_manifest",
        schema=PYTHON_STDLIB_MANIFEST_SCHEMA,
        symlink_policy=PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY,
        excluded_relative_paths=PYTHON_STDLIB_MANIFEST_EXCLUDED_PATHS,
        write=arguments.write,
    )
    native_fields = [
        f'python_resolved_executable = "{python_resolved_executable}"',
        "python_executable_sha256 = "
        f'"{hashlib.sha256(python_resolved_executable.read_bytes()).hexdigest()}"',
        f'python_stdlib_root = "{python_stdlib}"',
        "python_stdlib_required_absent_paths = ["
        + ", ".join(f'"{value}"' for value in PYTHON_STDLIB_REQUIRED_ABSENT_PATHS)
        + "]",
        f'python_pycache_prefix = "{PYTHON_PYCACHE_PREFIX}"',
        _native_runtime_libraries_line(native_libraries),
    ]
    tool_fields: list[str] = []
    for role, spelling in SEALED_TOOL_EXECUTABLE_PATHS:
        executable = Path(spelling)
        if executable.is_symlink() or not executable.is_file():
            raise ValueError(f"sealed {role} executable is unavailable: {executable}")
        tool_fields.extend(
            (
                f'{role}_executable = "{executable}"',
                f'{role}_executable_sha256 = "{hashlib.sha256(executable.read_bytes()).hexdigest()}"',
            )
        )
    source_fields = [
        f'source_git_tree = "{revision["source_git_tree"]}"',
        f'python_project_source = "{project_source.relative_to(project_root).as_posix()}"',
        *_fields(
            project_root=project_root,
            root=project_source,
            prefix="python_project_source_manifest",
            schema=PYTHON_PROJECT_SOURCE_MANIFEST_SCHEMA,
            symlink_policy=PYTHON_PROJECT_SOURCE_MANIFEST_SYMLINK_POLICY,
            excluded_directory_names=(PYTHON_PROJECT_SOURCE_EXCLUDED_DIRECTORY_NAMES),
            write=arguments.write,
        ),
    ]
    site_fields = _fields(
        project_root=project_root,
        root=site_packages,
        prefix="python_site_packages_manifest",
        schema=PYTHON_SITE_PACKAGES_MANIFEST_SCHEMA,
        symlink_policy=PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY,
        write=arguments.write,
    )
    venv_fields = [
        "python_venv_config_sha256 = "
        f'"{hashlib.sha256(python_venv_config.read_bytes()).hexdigest()}"'
    ]
    zstd_fields = [
        "zstd_executable_sha256 = "
        f'"{hashlib.sha256(zstd_executable.read_bytes()).hexdigest()}"',
        f'zstd_version = "{zstd_version(zstd_executable)}"',
        f'zstd_shared_library_soname = "{zstd_shared_library_soname}"',
        "host_os_tcb_residual = ["
        + ", ".join(f'"{value}"' for value in HOST_OS_TCB_RESIDUAL)
        + "]",
    ]
    groups = (
        ("ghidra_execution_root", ghidra_execution_fields),
        (
            "ghidra_runtime_root",
            [*ghidra_runtime_fields, *ghidra_identity_fields],
        ),
        ("java_home", java_fields),
        ("java_executable", java_identity_fields),
        (
            "python_executable",
            [*stdlib_fields, *native_fields, *tool_fields, *source_fields],
        ),
        ("python_venv_config", venv_fields),
        ("python_site_packages", site_fields),
        ("zstd_executable", zstd_fields),
    )
    lines = []
    for ordinal, (_anchor, group) in enumerate(groups):
        if ordinal:
            lines.append("")
        lines.extend(group)
    if arguments.update_intent:
        _update_intent(project_root, groups)
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
