#!/usr/bin/env python3
"""Exercise the v30 qualification boundary in a disposable transient service.

This is a pre-seal host integration probe.  It never opens a campaign ledger and
its distinct evidence schemas are not production, typed-canary, qualification,
or prearm authority.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
from types import ModuleType
from typing import Any, Callable, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
PROBE_PARENT_RELATIVE = Path("var/fidb-bsim/preseal-v30-qualification")
TOKEN_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
INVOCATION_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
PROBE_UNIT_PREFIX = "fidb-bsim-qualification-v30-preseal-"

AUTHORITY_SCHEMA = "fidb-bsim-qualification-host-probe-authority/v1"
WORKER_RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
SANDBOX_SCHEMA = "fidb-bsim-qualification-host-probe-systemd-sandbox/v1"
DESCENDANTS_SCHEMA = "fidb-bsim-qualification-host-probe-descendants/v1"
DUMMY_CAPTURE_SCHEMA = "fidb-bsim-qualification-host-probe-dummy-capture/v1"
TERMINAL_SCHEMA = "fidb-bsim-qualification-host-probe-terminal/v1"
LAUNCHER_SCHEMA = "fidb-bsim-qualification-host-probe-launcher/v1"
VERIFICATION_SCHEMA = "fidb-bsim-qualification-host-probe-verification/v1"
QUALIFICATION_MOUNT_SCHEMA = "fidb-bsim-qualification-mount-sandbox/v1"
SOURCE_GIT_SCHEMA = "fidb-bsim-qualification-host-probe-source-git/v1"
REVIEWED_GIT_SHA256 = "6ecf9d07e5243c833b603e1d4c9684b7f337b0db314c4ca5833db2dfea29e7a8"
RUNTIME_MAX_SECONDS = 300
SYSTEMD_RUN_TIMEOUT_SECONDS = 510
SYSTEMD_PROPERTY_NAMES = (
    "Transient",
    "FragmentPath",
    "DropInPaths",
    "Type",
    "ExecStart",
    "ExecStartPost",
    "ExecStopPost",
    "Environment",
    "UnsetEnvironment",
    "WorkingDirectory",
    "ControlGroup",
    "MainPID",
    "InvocationID",
    "ActiveState",
    "SubState",
    "CPUQuotaPerSecUSec",
    "MemoryHigh",
    "MemoryMax",
    "TasksMax",
    "Restart",
    "RuntimeMaxUSec",
    "TimeoutStopUSec",
    "KillMode",
    "ProtectSystem",
    "ProtectHome",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "ProtectKernelTunables",
    "NoNewPrivileges",
    "SystemCallFilter",
    "RestrictNamespaces",
    "LimitCORE",
    "CollectMode",
    "StandardOutput",
    "StandardError",
)
EXPECTED_MOUNT_SYSTEM_CALL_FILTER = (
    "~chroot fsconfig fsmount fsopen fspick mount mount_setattr "
    "move_mount pivot_root umount umount2"
)
MOUNT_TARGET_NAMES = {
    "runtime_root",
    "report_root",
    "materialized_manifest",
    "typed_canary_root",
    "project_root",
    "home",
    "tmp",
    "var_tmp",
    "dev_shm",
    "cgroup",
}

PROBE_SCRIPT = Path("scripts/probe_bsim_qualification_v30.py")
V30_RUNNER = Path("scripts/bsim_c10_work_v30.py")
V30_TERMINAL_RECORDER = Path("scripts/record_bsim_qualification_terminal_v30.py")
RUNTIME_MODULE = Path("src/fidb_poc/bsim_runtime.py")
SOURCE_GIT_PATHS = (
    PROBE_SCRIPT.as_posix(),
    V30_RUNNER.as_posix(),
    V30_TERMINAL_RECORDER.as_posix(),
    "src/fidb_poc/__init__.py",
    RUNTIME_MODULE.as_posix(),
)

OUTER_UNSET_ENVIRONMENT = {
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTHONWARNINGS",
    "PYTHONHASHSEED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "PYTHONSAFEPATH",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "CLASSPATH",
}

DENIED_WRITE_ERRNOS = {errno.EACCES, errno.EPERM, errno.EROFS}


class QualificationHostProbeError(ValueError):
    """The opt-in v30 host probe left its scratch-only boundary."""


@dataclass(frozen=True)
class ProbePaths:
    """All probe paths, derived from one unambiguous scratch token."""

    root: Path
    token: str
    base: Path
    runtime: Path
    report: Path
    manifest: Path
    typed_root: Path
    typed_sentinel: Path
    project_sentinel: Path
    authority: Path
    runtime_evidence: Path
    descendants: Path
    grandchild: Path
    dummy_capture: Path
    runtime_write: Path
    report_write: Path
    typed_decoy: Path
    production_decoy: Path
    terminal: Path
    launcher: Path
    journal: Path
    unit: str

    @classmethod
    def for_token(cls, project_root: Path, token: str) -> "ProbePaths":
        root = Path(project_root)
        if not root.is_absolute() or root != PROJECT_ROOT:
            raise QualificationHostProbeError(
                "probe project root differs from this reviewed checkout"
            )
        _reject_symlink_components(root, "probe project root")
        if not root.is_dir() or root.is_symlink():
            raise QualificationHostProbeError("probe project root is unavailable")
        if TOKEN_PATTERN.fullmatch(token) is None:
            raise QualificationHostProbeError(
                "probe token must be exactly 32 lowercase hexadecimal characters"
            )
        parent = root / PROBE_PARENT_RELATIVE
        base = parent / token
        runtime = base / "runtime"
        report = base / "report"
        unit = f"{PROBE_UNIT_PREFIX}{token}.service"
        paths = cls(
            root=root,
            token=token,
            base=base,
            runtime=runtime,
            report=report,
            manifest=runtime / "materialized-plan.json",
            typed_root=runtime / "typed-canary",
            typed_sentinel=runtime / "typed-canary/probe-sentinel.json",
            project_sentinel=base / "project-readonly-sentinel.json",
            authority=base / "probe-authority.json",
            runtime_evidence=(
                runtime / "qualification-worker-runtime/runtime-evidence.json"
            ),
            descendants=runtime / "probe-descendants.json",
            grandchild=runtime / "probe-grandchild.json",
            dummy_capture=runtime / "probe-dummy-capture.json",
            runtime_write=runtime / "probe-runtime-write.json",
            report_write=report / "probe-report-write.json",
            typed_decoy=runtime / "probe-decoys/typed-runtime.json",
            production_decoy=runtime / "probe-decoys/production-runtime.json",
            terminal=report / "terminal-evidence.json",
            launcher=report / "launcher-result.json",
            journal=report / "journal.jsonl",
            unit=unit,
        )
        _assert_scratch_only(paths)
        return paths


def _canonical_sha256(value: object) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _reject_symlink_components(path: Path, label: str) -> None:
    if not path.is_absolute():
        raise QualificationHostProbeError(f"{label} is not absolute")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise QualificationHostProbeError(f"{label} traverses a symlink: {current}")


def _assert_scratch_only(paths: ProbePaths) -> None:
    expected_parent = paths.root / PROBE_PARENT_RELATIVE
    if paths.base.parent != expected_parent or paths.base.name != paths.token:
        raise QualificationHostProbeError("probe root is not the fixed scratch root")
    canonical = (
        paths.root / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v17",
        paths.root / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v19",
        paths.root / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v30",
        paths.root / "var/fidb-bsim/scheduled-c10-20261023-v17",
        paths.root / "var/fidb-bsim/scheduled-c10-20261023-v19",
        paths.root / "var/fidb-bsim/scheduled-c10-20261110-v30",
    )
    owned = (
        paths.base,
        paths.runtime,
        paths.report,
        paths.manifest,
        paths.typed_root,
        paths.typed_sentinel,
        paths.project_sentinel,
        paths.authority,
        paths.runtime_evidence,
        paths.descendants,
        paths.grandchild,
        paths.dummy_capture,
        paths.runtime_write,
        paths.report_write,
        paths.typed_decoy,
        paths.production_decoy,
        paths.terminal,
        paths.launcher,
        paths.journal,
    )
    if any(
        candidate == forbidden or candidate.is_relative_to(forbidden)
        for candidate in owned
        for forbidden in canonical
    ):
        raise QualificationHostProbeError("probe aliases canonical campaign state")
    for candidate in owned:
        if candidate != paths.base and not candidate.is_relative_to(paths.base):
            raise QualificationHostProbeError("probe path escapes its token root")
        _reject_symlink_components(candidate, "probe path")


def _read_regular_file_once(path: Path, label: str) -> bytes:
    _reject_symlink_components(path, label)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise QualificationHostProbeError(f"{label} is unreadable") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise QualificationHostProbeError(f"{label} is not a regular file")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise QualificationHostProbeError(f"{label} changed while read") from error
    identity = lambda value: (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise QualificationHostProbeError(f"{label} changed while read")
    return b"".join(chunks)


def _stable_reference(path: Path, *, relative_to: Path | None) -> dict[str, object]:
    payload = _read_regular_file_once(path, f"probe evidence file {path}")
    resolved = path.resolve()
    spelling = str(resolved)
    if relative_to is not None:
        try:
            spelling = resolved.relative_to(relative_to.resolve()).as_posix()
        except ValueError as error:
            raise QualificationHostProbeError(
                f"probe evidence file escapes the project: {path}"
            ) from error
    return {
        "path": spelling,
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def _git(
    project_root: Path,
    *arguments: str,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    executable = Path("/usr/bin/git")
    if (
        not executable.is_file()
        or executable.is_symlink()
        or hashlib.sha256(
            _read_regular_file_once(executable, "reviewed Git tool")
        ).hexdigest()
        != REVIEWED_GIT_SHA256
    ):
        raise QualificationHostProbeError(
            "exact reviewed /usr/bin/git authority tool is unavailable"
        )
    execute = subprocess.run if run_command is None else run_command
    try:
        result = execute(
            [
                str(executable),
                "-c",
                "core.excludesFile=/dev/null",
                *arguments,
            ],
            cwd=project_root,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env={
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "HOME": "/dev/null",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
                "TZ": "UTC",
            },
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise QualificationHostProbeError(
            "could not inspect probe source Git authority"
        ) from error
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "git failed"
        raise QualificationHostProbeError(
            f"could not inspect probe source Git authority: {detail}"
        )
    return result


def _source_git_ancestor(
    paths: ProbePaths,
    ancestor: str,
    descendant: str,
    *,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool:
    result = _git(
        paths.root,
        "merge-base",
        "--is-ancestor",
        ancestor,
        descendant,
        run_command=run_command,
        check=False,
    )
    if result.returncode not in {0, 1}:
        detail = result.stderr.strip() or result.stdout.strip() or "git failed"
        raise QualificationHostProbeError(
            f"could not verify probe Git ancestry: {detail}"
        )
    return result.returncode == 0


def _parse_index_rows(payload: str) -> dict[str, tuple[str, str, str]]:
    result: dict[str, tuple[str, str, str]] = {}
    for row in payload.split("\0"):
        if not row:
            continue
        metadata, separator, spelling = row.partition("\t")
        fields = metadata.split()
        if not separator or len(fields) != 3 or spelling in result:
            raise QualificationHostProbeError("probe Git index output is malformed")
        result[spelling] = (fields[0], fields[1], fields[2])
    return result


def _parse_tree_rows(payload: str) -> dict[str, tuple[str, str]]:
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
            raise QualificationHostProbeError("probe Git tree output is malformed")
        result[spelling] = (fields[0], fields[2])
    return result


def _source_git_authority(
    paths: ProbePaths,
    revision: str = "HEAD",
    *,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Prove all probe execution sources are normal-index, exact-commit blobs."""

    object_format = _git(
        paths.root,
        "rev-parse",
        "--show-object-format",
        run_command=run_command,
    ).stdout.strip()
    if object_format not in {"sha1", "sha256"}:
        raise QualificationHostProbeError("probe Git object format is unsupported")
    object_length = 40 if object_format == "sha1" else 64
    commit = _git(
        paths.root,
        "rev-parse",
        "--verify",
        f"{revision}^{{commit}}",
        run_command=run_command,
    ).stdout.strip()
    if len(commit) != object_length or any(
        character not in "0123456789abcdef" for character in commit
    ):
        raise QualificationHostProbeError("probe Git commit is not canonical")
    flag_rows: dict[str, str] = {}
    flag_output = _git(
        paths.root,
        "ls-files",
        "-v",
        "-z",
        "--",
        *SOURCE_GIT_PATHS,
        run_command=run_command,
    ).stdout
    for row in flag_output.split("\0"):
        if not row:
            continue
        if len(row) < 3 or row[1] != " " or row[2:] in flag_rows:
            raise QualificationHostProbeError("probe Git index flags are malformed")
        flag_rows[row[2:]] = row[0]
    index_rows = _parse_index_rows(
        _git(
            paths.root,
            "ls-files",
            "--stage",
            "-z",
            "--",
            *SOURCE_GIT_PATHS,
            run_command=run_command,
        ).stdout
    )
    tree_rows = _parse_tree_rows(
        _git(
            paths.root,
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            commit,
            "--",
            *SOURCE_GIT_PATHS,
            run_command=run_command,
        ).stdout
    )
    expected_paths = set(SOURCE_GIT_PATHS)
    if (
        set(flag_rows) != expected_paths
        or set(index_rows) != expected_paths
        or set(tree_rows) != expected_paths
    ):
        raise QualificationHostProbeError(
            "probe source is not one exact tracked Git path set"
        )
    files: dict[str, object] = {}
    for spelling in SOURCE_GIT_PATHS:
        if flag_rows[spelling] != "H":
            raise QualificationHostProbeError(
                f"probe source has an abnormal Git index flag: {spelling}"
            )
        mode, object_id = tree_rows[spelling]
        index_mode, index_object, stage = index_rows[spelling]
        if (
            mode not in {"100644", "100755"}
            or stage != "0"
            or (index_mode, index_object) != (mode, object_id)
            or len(object_id) != object_length
            or any(character not in "0123456789abcdef" for character in object_id)
        ):
            raise QualificationHostProbeError(
                f"probe source index differs from the selected commit: {spelling}"
            )
        path = paths.root / spelling
        payload = _read_regular_file_once(path, f"probe source {spelling}")
        digest = hashlib.new(object_format)
        digest.update(f"blob {len(payload)}\0".encode("ascii"))
        digest.update(payload)
        executable = bool(path.stat(follow_symlinks=False).st_mode & 0o111)
        if digest.hexdigest() != object_id or executable != (mode == "100755"):
            raise QualificationHostProbeError(
                f"probe source working bytes differ from the selected commit: {spelling}"
            )
        files[spelling] = {
            "mode": mode,
            "blob": object_id,
            "working": _stable_reference(path, relative_to=paths.root),
        }
    return {
        "schema_version": SOURCE_GIT_SCHEMA,
        "status": "exact-head",
        "object_format": object_format,
        "commit": commit,
        "tool": _stable_reference(Path("/usr/bin/git"), relative_to=None),
        "files": files,
    }


GitInspector = Callable[[ProbePaths, str], Mapping[str, object]]
GitRelationChecker = Callable[[ProbePaths, str, str], bool]


def _inspect_source_git(
    paths: ProbePaths, revision: str, inspector: GitInspector | None
) -> dict[str, object]:
    value = (
        _source_git_authority(paths, revision)
        if inspector is None
        else inspector(paths, revision)
    )
    if not isinstance(value, Mapping):
        raise QualificationHostProbeError("probe Git inspector returned no authority")
    return dict(value)


def _validate_source_git_authority(
    paths: ProbePaths,
    recorded: object,
    *,
    inspector: GitInspector | None,
    relation_checker: GitRelationChecker | None = None,
) -> dict[str, object]:
    value = _require_exact_keys(
        recorded,
        {"schema_version", "status", "object_format", "commit", "tool", "files"},
        "probe source Git authority",
    )
    commit = value.get("commit")
    if (
        value.get("schema_version") != SOURCE_GIT_SCHEMA
        or value.get("status") != "exact-head"
        or value.get("object_format") not in {"sha1", "sha256"}
        or not isinstance(commit, str)
    ):
        raise QualificationHostProbeError("probe source Git authority is invalid")
    commit_length = 40 if value.get("object_format") == "sha1" else 64
    if len(commit) != commit_length or any(
        character not in "0123456789abcdef" for character in commit
    ):
        raise QualificationHostProbeError("probe source Git commit is invalid")
    original = _inspect_source_git(paths, commit, inspector)
    if original != dict(value):
        raise QualificationHostProbeError(
            "probe source no longer matches its recorded Git commit"
        )
    current = _inspect_source_git(paths, "HEAD", inspector)
    current_commit = current.get("commit")
    if not isinstance(current_commit, str):
        raise QualificationHostProbeError("current probe Git commit is invalid")
    if current_commit != commit:
        is_ancestor = (
            _source_git_ancestor(paths, commit, current_commit)
            if relation_checker is None
            else relation_checker(paths, commit, current_commit)
        )
        if is_ancestor is not True:
            raise QualificationHostProbeError(
                "current HEAD does not descend from the tested probe commit"
            )
    for key in ("schema_version", "status", "object_format", "tool", "files"):
        if current.get(key) != value.get(key):
            raise QualificationHostProbeError(
                "probe source identity changed at current HEAD"
            )
    return dict(value)


def _optional_reference(
    path: Path, *, relative_to: Path | None
) -> dict[str, object] | None:
    try:
        return _stable_reference(path, relative_to=relative_to)
    except (OSError, QualificationHostProbeError):
        return None


def _write_bytes_create_only(path: Path, payload: bytes) -> None:
    _reject_symlink_components(path, "probe create-only output")
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise QualificationHostProbeError("probe output directory is unavailable")
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
    except FileExistsError as error:
        raise QualificationHostProbeError(
            f"refusing to replace probe evidence: {path}"
        ) from error
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _write_json_create_only(path: Path, document: Mapping[str, object]) -> None:
    body = (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    _write_bytes_create_only(path, body)


def _load_json(path: Path, label: str) -> dict[str, Any]:
    payload = _read_regular_file_once(path, label)
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise QualificationHostProbeError(f"{label} is invalid JSON") from error
    if not isinstance(value, dict):
        raise QualificationHostProbeError(f"{label} is not an object")
    return value


def _load_file_module(path: Path, name: str) -> ModuleType:
    _read_regular_file_once(path, f"probe module {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise QualificationHostProbeError(f"could not load probe module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_runner(root: Path) -> ModuleType:
    return _load_file_module(root / V30_RUNNER, "_fidb_v30_host_probe_runner")


def _load_recorder(root: Path) -> ModuleType:
    return _load_file_module(
        root / V30_TERMINAL_RECORDER, "_fidb_v30_host_probe_recorder"
    )


def _load_runtime_module(root: Path) -> ModuleType:
    source_root = str(root / "src")
    if source_root not in sys.path:
        sys.path.append(source_root)
    return importlib.import_module("fidb_poc.bsim_runtime")


def _isolated_command(
    paths: ProbePaths, subcommand: str, *arguments: object
) -> list[str]:
    return [
        str(paths.root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYCACHE_PREFIX}",
        str(paths.root / PROBE_SCRIPT),
        "--project-root",
        str(paths.root),
        "--token",
        paths.token,
        subcommand,
        *(str(value) for value in arguments),
    ]


def _terminal_command(paths: ProbePaths) -> list[str]:
    return _isolated_command(paths, "record-terminal")


def _expected_environment(paths: ProbePaths) -> dict[str, str]:
    private = paths.runtime / ".qualification-runtime"
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(private / "tmp"),
        "TMP": str(private / "tmp"),
        "TEMP": str(private / "tmp"),
        "HOME": str(private / "home"),
    }


def build_systemd_run_argv(paths: ProbePaths) -> list[str]:
    """Return the exact, shell-free transient service launch."""

    _assert_scratch_only(paths)
    environment = _expected_environment(paths)
    read_only = " ".join(
        str(path)
        for path in (
            paths.manifest,
            paths.typed_root,
            Path("/tmp"),
            Path("/var/tmp"),
            Path("/dev/shm"),
            Path("/sys/fs/cgroup"),
        )
    )
    properties = [
        "Type=exec",
        "Restart=no",
        f"RuntimeMaxSec={RUNTIME_MAX_SECONDS}",
        "TimeoutStopSec=180",
        "KillMode=control-group",
        "CPUQuota=400%",
        "MemoryHigh=6G",
        "MemoryMax=8G",
        "TasksMax=2048",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        f"ReadWritePaths={paths.runtime} {paths.report}",
        f"ReadOnlyPaths={read_only}",
        "PrivateTmp=no",
        "PrivateDevices=yes",
        "PrivateUsers=yes",
        "ProtectKernelTunables=yes",
        "NoNewPrivileges=yes",
        "SystemCallFilter=~@mount",
        "RestrictNamespaces=yes",
        "LimitCORE=0",
        "StandardOutput=journal",
        "StandardError=journal",
        "UnsetEnvironment=" + " ".join(sorted(OUTER_UNSET_ENVIRONMENT)),
        "ExecStopPost=" + " ".join(_terminal_command(paths)),
    ]
    command = [
        "/usr/bin/systemd-run",
        "--user",
        "--wait",
        "--collect",
        "--no-pager",
        "--expand-environment=no",
        f"--unit={paths.unit}",
        "--description=FIDB v30 pre-seal qualification host probe",
        f"--working-directory={paths.root}",
        *[f"--setenv={name}={value}" for name, value in environment.items()],
        *[f"--property={value}" for value in properties],
        "--",
        *_isolated_command(paths, "inside"),
    ]
    forbidden = (
        "c10-bsim-fresh-sealed-generation-v17",
        "c10-bsim-fresh-sealed-generation-v19",
        "c10-bsim-fresh-sealed-generation-v30",
        "scheduled-c10-20261023-v17",
        "scheduled-c10-20261023-v19",
        "scheduled-c10-20261110-v30",
        "coordinator.sqlite3",
        "qualification-ledger.sqlite3",
    )
    rendered = "\0".join(command)
    if any(value in rendered for value in forbidden):
        raise QualificationHostProbeError(
            "transient probe command references canonical campaign state"
        )
    return command


def _domain_document(domain: str, core: Mapping[str, object]) -> dict[str, object]:
    return {
        **core,
        "evidence_id": _canonical_sha256({"domain": domain, "evidence": core}),
    }


def _prepared_document(
    paths: ProbePaths, source_git: Mapping[str, object]
) -> dict[str, object]:
    files = {
        "probe": _stable_reference(paths.root / PROBE_SCRIPT, relative_to=paths.root),
        "v30_runner": _stable_reference(
            paths.root / V30_RUNNER, relative_to=paths.root
        ),
        "v30_terminal_recorder": _stable_reference(
            paths.root / V30_TERMINAL_RECORDER, relative_to=paths.root
        ),
        "runtime_module": _stable_reference(
            paths.root / RUNTIME_MODULE, relative_to=paths.root
        ),
        "manifest": _stable_reference(paths.manifest, relative_to=paths.root),
        "typed_sentinel": _stable_reference(
            paths.typed_sentinel, relative_to=paths.root
        ),
        "project_sentinel": _stable_reference(
            paths.project_sentinel, relative_to=paths.root
        ),
        "typed_decoy": _stable_reference(paths.typed_decoy, relative_to=paths.root),
        "production_decoy": _stable_reference(
            paths.production_decoy, relative_to=paths.root
        ),
    }
    core: dict[str, object] = {
        "schema_version": AUTHORITY_SCHEMA,
        "status": "prepared",
        "admission_effect": "none",
        "token": paths.token,
        "unit": paths.unit,
        "probe_root": paths.base.relative_to(paths.root).as_posix(),
        "runtime_root": paths.runtime.relative_to(paths.root).as_posix(),
        "report_root": paths.report.relative_to(paths.root).as_posix(),
        "source_git": dict(source_git),
        "files": files,
        "systemd_run_argv": build_systemd_run_argv(paths),
    }
    return _domain_document("fidb-bsim-qualification-host-probe-authority-v1", core)


def prepare_probe(
    paths: ProbePaths, *, git_inspector: GitInspector | None = None
) -> dict[str, object]:
    """Create one fresh scratch root; existing tokens are terminal."""

    _assert_scratch_only(paths)
    if paths.base.exists() or paths.base.is_symlink():
        raise QualificationHostProbeError("probe token root already exists")
    source_git = _inspect_source_git(paths, "HEAD", git_inspector)
    _validate_source_git_authority(paths, source_git, inspector=git_inspector)
    paths.base.mkdir(mode=0o700, parents=True, exist_ok=False)
    for directory in (
        paths.runtime,
        paths.report,
        paths.runtime / ".qualification-runtime/tmp",
        paths.runtime / ".qualification-runtime/home",
        paths.runtime / "qualification-worker-runtime",
        paths.runtime / "probe-decoys",
        paths.typed_root,
    ):
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    _assert_scratch_only(paths)
    manifest = _domain_document(
        "fidb-bsim-qualification-host-probe-manifest-v1",
        {
            "schema_version": "fidb-bsim-qualification-host-probe-manifest/v1",
            "status": "synthetic",
            "admission_effect": "none",
            "token": paths.token,
            "unit": paths.unit,
        },
    )
    sentinel = {
        "schema_version": "fidb-bsim-qualification-host-probe-sentinel/v1",
        "token": paths.token,
        "must_remain_read_only": True,
    }
    _write_json_create_only(paths.manifest, manifest)
    _write_json_create_only(paths.typed_sentinel, sentinel)
    _write_json_create_only(paths.project_sentinel, sentinel)
    for path, schema in (
        (paths.typed_decoy, "fidb-bsim-typed-canary-systemd-sandbox/v1"),
        (paths.production_decoy, "fidb-bsim-production-systemd-sandbox/v1"),
    ):
        _write_json_create_only(
            path,
            {
                "schema_version": WORKER_RUNTIME_SCHEMA,
                "status": "pass",
                "sandbox": {"schema_version": schema, "status": "pass"},
            },
        )
    authority = _prepared_document(paths, source_git)
    _write_json_create_only(paths.authority, authority)
    return authority


def _verify_reference(
    reference: object, path: Path, *, relative_to: Path | None, label: str
) -> dict[str, object]:
    expected = _stable_reference(path, relative_to=relative_to)
    if not isinstance(reference, Mapping) or dict(reference) != expected:
        raise QualificationHostProbeError(f"{label} differs from probe authority")
    return expected


def load_probe_authority(
    paths: ProbePaths, *, git_inspector: GitInspector | None = None
) -> dict[str, Any]:
    _assert_scratch_only(paths)
    document = _load_json(paths.authority, "probe authority")
    evidence_id = document.get("evidence_id")
    core = {key: value for key, value in document.items() if key != "evidence_id"}
    if (
        set(document)
        != {
            "schema_version",
            "status",
            "admission_effect",
            "token",
            "unit",
            "probe_root",
            "runtime_root",
            "report_root",
            "source_git",
            "files",
            "systemd_run_argv",
            "evidence_id",
        }
        or document.get("schema_version") != AUTHORITY_SCHEMA
        or document.get("status") != "prepared"
        or document.get("admission_effect") != "none"
        or document.get("token") != paths.token
        or document.get("unit") != paths.unit
        or document.get("probe_root") != paths.base.relative_to(paths.root).as_posix()
        or document.get("runtime_root")
        != paths.runtime.relative_to(paths.root).as_posix()
        or document.get("report_root")
        != paths.report.relative_to(paths.root).as_posix()
        or document.get("systemd_run_argv") != build_systemd_run_argv(paths)
        or evidence_id
        != _canonical_sha256(
            {
                "domain": "fidb-bsim-qualification-host-probe-authority-v1",
                "evidence": core,
            }
        )
    ):
        raise QualificationHostProbeError("probe authority is invalid")
    _validate_source_git_authority(
        paths, document.get("source_git"), inspector=git_inspector
    )
    files = document.get("files")
    if not isinstance(files, Mapping) or set(files) != {
        "probe",
        "v30_runner",
        "v30_terminal_recorder",
        "runtime_module",
        "manifest",
        "typed_sentinel",
        "project_sentinel",
        "typed_decoy",
        "production_decoy",
    }:
        raise QualificationHostProbeError("probe authority file set is invalid")
    for key, path in (
        ("probe", paths.root / PROBE_SCRIPT),
        ("v30_runner", paths.root / V30_RUNNER),
        ("v30_terminal_recorder", paths.root / V30_TERMINAL_RECORDER),
        ("runtime_module", paths.root / RUNTIME_MODULE),
        ("manifest", paths.manifest),
        ("typed_sentinel", paths.typed_sentinel),
        ("project_sentinel", paths.project_sentinel),
        ("typed_decoy", paths.typed_decoy),
        ("production_decoy", paths.production_decoy),
    ):
        _verify_reference(files.get(key), path, relative_to=paths.root, label=key)
    return document


def _require_isolated_python() -> None:
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        raise QualificationHostProbeError(
            "probe service child is not using the isolated Python boundary"
        )


def _invocation_id(environment: Mapping[str, str] | None = None) -> str:
    source = os.environ if environment is None else environment
    value = source.get("INVOCATION_ID", "")
    if INVOCATION_PATTERN.fullmatch(value) is None:
        raise QualificationHostProbeError(
            "probe service lacks one current lowercase systemd invocation ID"
        )
    return value


def _cgroup_path(paths: ProbePaths, source: Path = Path("/proc/self/cgroup")) -> str:
    try:
        rows = [
            row
            for row in source.read_text(encoding="utf-8").splitlines()
            if row.startswith("0::")
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise QualificationHostProbeError(
            "probe cgroup identity is unreadable"
        ) from error
    if len(rows) != 1:
        raise QualificationHostProbeError(
            "probe process is not in exactly one cgroup-v2 hierarchy"
        )
    value = rows[0][3:]
    if (
        not value.startswith("/")
        or ".." in Path(value).parts
        or Path(value).name != paths.unit
    ):
        raise QualificationHostProbeError(
            "probe process is outside the unique transient service cgroup"
        )
    return value


def _cgroup_limits(
    paths: ProbePaths,
    cgroup_path: str,
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> dict[str, object]:
    directory = cgroup_root / cgroup_path.lstrip("/")
    _reject_symlink_components(directory, "probe cgroup")
    try:
        directory.relative_to(cgroup_root)
    except ValueError as error:
        raise QualificationHostProbeError("probe cgroup escapes cgroup-v2") from error

    def read(name: str) -> str:
        try:
            value = (directory / name).read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as error:
            raise QualificationHostProbeError(f"probe cgroup lacks {name}") from error
        if not value:
            raise QualificationHostProbeError(f"probe cgroup {name} is empty")
        return value

    cpu_max = read("cpu.max")
    cpu = cpu_max.split()
    try:
        if len(cpu) != 2 or "max" in cpu:
            raise ValueError
        quota, period = (int(value) for value in cpu)
        memory_high = int(read("memory.high"))
        memory_max = int(read("memory.max"))
        pids_max = int(read("pids.max"))
    except ValueError as error:
        raise QualificationHostProbeError(
            "probe cgroup limits are not finite integers"
        ) from error
    if quota != period * 4 or period < 1:
        raise QualificationHostProbeError("probe cgroup is not exactly four CPUs")
    if memory_high != 6 * 1024**3 or memory_max != 8 * 1024**3:
        raise QualificationHostProbeError("probe cgroup memory differs from 6G/8G")
    if pids_max != 2048:
        raise QualificationHostProbeError("probe cgroup task limit is not 2048")
    return {
        "cpu_max": cpu_max,
        "cpu_quota_ratio": 4,
        "memory_high": memory_high,
        "memory_max": memory_max,
        "pids_max": pids_max,
    }


_TIMESPAN_PART = re.compile(r"([0-9]+(?:\.[0-9]+)?)(us|ms|s|min|h)")


def _systemd_timespan_usec(value: str, label: str) -> int:
    units = {
        "us": 1,
        "ms": 1_000,
        "s": 1_000_000,
        "min": 60_000_000,
        "h": 3_600_000_000,
    }
    compact = value.replace(" ", "")
    position = 0
    total = 0.0
    for match in _TIMESPAN_PART.finditer(compact):
        if match.start() != position:
            raise QualificationHostProbeError(f"{label} is malformed")
        total += float(match.group(1)) * units[match.group(2)]
        position = match.end()
    if position != len(compact) or position == 0 or not total.is_integer():
        raise QualificationHostProbeError(f"{label} is malformed")
    return int(total)


def _systemctl_environment(runner: ModuleType) -> dict[str, str]:
    value = runner._systemctl_probe_environment()
    if not isinstance(value, dict):
        raise QualificationHostProbeError("v30 systemctl environment is invalid")
    return value


def _effective_systemd_sandbox(
    paths: ProbePaths,
    *,
    runner: ModuleType,
    invocation_id: str,
    cgroup_path: str,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    proc_root: Path = Path("/proc"),
    transient_root: Path | None = None,
) -> dict[str, object]:
    properties = SYSTEMD_PROPERTY_NAMES
    command = [
        "/usr/bin/systemctl",
        "--user",
        "show",
        paths.unit,
        "--no-pager",
        *[f"--property={name}" for name in properties],
    ]
    execute = subprocess.run if run_command is None else run_command
    try:
        completed = execute(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=_systemctl_environment(runner),
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise QualificationHostProbeError(
            "could not inspect the transient probe service"
        ) from error
    if completed.returncode != 0:
        raise QualificationHostProbeError("transient probe service inspection failed")
    try:
        observed = runner._parse_systemctl_show_properties(completed.stdout, properties)
    except (ValueError, getattr(runner, "V30RunnerError", ValueError)) as error:
        raise QualificationHostProbeError(str(error)) from error

    try:
        main_pid = int(observed["MainPID"])
        memory_high = int(observed["MemoryHigh"])
        memory_max = int(observed["MemoryMax"])
        tasks_max = int(observed["TasksMax"])
    except (KeyError, ValueError) as error:
        raise QualificationHostProbeError(
            "transient probe numeric properties are invalid"
        ) from error
    exact = {
        "Transient": "yes",
        "DropInPaths": "",
        "Type": "exec",
        "WorkingDirectory": str(paths.root),
        "ControlGroup": cgroup_path,
        "InvocationID": invocation_id,
        "ActiveState": "active",
        "SubState": "running",
        "Restart": "no",
        "KillMode": "control-group",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": f"{paths.runtime} {paths.report}",
        "ReadOnlyPaths": (
            f"{paths.manifest} {paths.typed_root} "
            "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
        ),
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
        "CollectMode": "inactive-or-failed",
        "StandardOutput": "journal",
        "StandardError": "journal",
    }
    if any(observed.get(name) != value for name, value in exact.items()):
        raise QualificationHostProbeError(
            "transient probe properties differ from the host-shaped boundary"
        )
    if (
        main_pid != os.getpid()
        or memory_high != 6 * 1024**3
        or memory_max != 8 * 1024**3
        or tasks_max != 2048
        or _systemd_timespan_usec(
            observed["CPUQuotaPerSecUSec"], "probe CPUQuota property"
        )
        != 4_000_000
        or _systemd_timespan_usec(
            observed["RuntimeMaxUSec"], "probe RuntimeMaxSec property"
        )
        != RUNTIME_MAX_SECONDS * 1_000_000
        or _systemd_timespan_usec(
            observed["TimeoutStopUSec"], "probe TimeoutStopSec property"
        )
        != 180_000_000
    ):
        raise QualificationHostProbeError(
            "transient probe resource properties differ from 4CPU/6G/8G/2048"
        )
    try:
        effective_environment = dict(
            entry.split("=", 1) for entry in shlex.split(observed["Environment"])
        )
    except (KeyError, ValueError) as error:
        raise QualificationHostProbeError(
            "transient probe Environment property is malformed"
        ) from error
    if effective_environment != _expected_environment(paths):
        raise QualificationHostProbeError(
            "transient probe environment differs from the reviewed minimum"
        )
    if set(shlex.split(observed["UnsetEnvironment"])) != OUTER_UNSET_ENVIRONMENT:
        raise QualificationHostProbeError(
            "transient probe unset environment differs from the reviewed set"
        )
    expected_start = " ".join(_isolated_command(paths, "inside"))
    expected_stop = " ".join(_terminal_command(paths))
    if runner._command_argv(observed["ExecStart"]) != [expected_start]:
        raise QualificationHostProbeError("transient probe ExecStart differs")
    if runner._command_argv(observed["ExecStartPost"]):
        raise QualificationHostProbeError("transient probe has an ExecStartPost")
    if runner._command_argv(observed["ExecStopPost"]) != [expected_stop]:
        raise QualificationHostProbeError("transient probe ExecStopPost differs")
    if observed["SystemCallFilter"] != EXPECTED_MOUNT_SYSTEM_CALL_FILTER:
        raise QualificationHostProbeError(
            "transient probe mount syscall filter differs from this host boundary"
        )
    expected_transient_root = (
        Path(f"/run/user/{os.getuid()}/systemd/transient")
        if transient_root is None
        else transient_root
    )
    fragment = expected_transient_root / paths.unit
    if Path(observed["FragmentPath"]) != fragment:
        raise QualificationHostProbeError(
            "transient probe fragment is outside the user-manager transient root"
        )
    fragment_reference = _stable_reference(fragment, relative_to=None)
    try:
        process_cgroup = (proc_root / str(main_pid) / "cgroup").read_text(
            encoding="utf-8"
        )
        process_argv = [
            value.decode("utf-8")
            for value in (proc_root / str(main_pid) / "cmdline")
            .read_bytes()
            .split(b"\0")
            if value
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise QualificationHostProbeError(
            "transient probe main process is unreadable"
        ) from error
    if [row for row in process_cgroup.splitlines() if row.startswith("0::")] != [
        f"0::{cgroup_path}"
    ]:
        raise QualificationHostProbeError("transient probe main process left cgroup")
    if process_argv != _isolated_command(paths, "inside"):
        raise QualificationHostProbeError("transient probe process argv differs")
    return {
        "properties": observed,
        "fragment": fragment_reference,
        "process_argv": process_argv,
    }


def _minimal_child_environment(paths: ProbePaths, invocation_id: str) -> dict[str, str]:
    return {**_expected_environment(paths), "INVOCATION_ID": invocation_id}


def _process_identity(
    paths: ProbePaths,
    *,
    role: str,
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> dict[str, object]:
    invocation_id = _invocation_id()
    cgroup_path = _cgroup_path(paths, proc_cgroup)
    try:
        argv = [
            value.decode("utf-8")
            for value in Path("/proc/self/cmdline").read_bytes().split(b"\0")
            if value
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise QualificationHostProbeError("probe process argv is unreadable") from error
    return {
        "role": role,
        "pid": os.getpid(),
        "parent_pid": os.getppid(),
        "invocation_id": invocation_id,
        "cgroup_path": cgroup_path,
        "argv": argv,
    }


def run_descendant_probe(
    paths: ProbePaths,
    *,
    role: str,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Record child and grandchild propagation inside the same leaf cgroup."""

    _require_isolated_python()
    load_probe_authority(paths)
    runner = _load_runner(paths.root)
    identity = _process_identity(paths, role=role)
    if role == "grandchild":
        document = _domain_document(
            "fidb-bsim-qualification-host-probe-grandchild-v1",
            {
                "schema_version": "fidb-bsim-qualification-host-probe-process/v1",
                "status": "pass",
                **identity,
            },
        )
        runner._write_or_reuse_create_only(paths.grandchild, document)
        return document
    if role != "child":
        raise QualificationHostProbeError("probe descendant role is invalid")
    invocation_id = str(identity["invocation_id"])
    command = _isolated_command(paths, "descendant", "--role", "grandchild")
    execute = subprocess.run if run_command is None else run_command
    completed = execute(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=_minimal_child_environment(paths, invocation_id),
    )
    if completed.returncode != 0:
        raise QualificationHostProbeError(
            "probe grandchild failed: " + completed.stderr.strip()
        )
    grandchild = _load_json(paths.grandchild, "probe grandchild evidence")
    if (
        grandchild.get("status") != "pass"
        or grandchild.get("role") != "grandchild"
        or grandchild.get("parent_pid") != identity["pid"]
        or grandchild.get("invocation_id") != invocation_id
        or grandchild.get("cgroup_path") != identity["cgroup_path"]
    ):
        raise QualificationHostProbeError(
            "probe grandchild left its invocation or leaf cgroup"
        )
    document = _domain_document(
        "fidb-bsim-qualification-host-probe-descendants-v1",
        {
            "schema_version": DESCENDANTS_SCHEMA,
            "status": "pass",
            "unit": paths.unit,
            "invocation_id": invocation_id,
            "cgroup_path": identity["cgroup_path"],
            "child": identity,
            "grandchild": grandchild,
        },
    )
    runner._write_or_reuse_create_only(paths.descendants, document)
    return document


def _denied_write(path: Path, *, create: bool) -> dict[str, object]:
    flags = os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    else:
        flags |= os.O_APPEND
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        if error.errno not in DENIED_WRITE_ERRNOS:
            raise QualificationHostProbeError(
                f"protected probe write failed for an unexpected reason: {path}"
            ) from error
        return {
            "path": str(path),
            "operation": "create" if create else "append",
            "denied": True,
            "errno": error.errno,
        }
    else:
        os.close(descriptor)
        raise QualificationHostProbeError(
            f"probe sandbox unexpectedly allowed a protected write: {path}"
        )


def _write_barrier_evidence(
    paths: ProbePaths,
    *,
    cgroup_path: str,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> dict[str, object]:
    runtime_document = {
        "schema_version": "fidb-bsim-qualification-host-probe-write/v1",
        "token": paths.token,
        "target": "runtime",
    }
    report_document = {
        "schema_version": "fidb-bsim-qualification-host-probe-write/v1",
        "token": paths.token,
        "target": "report",
    }
    _write_json_create_only(paths.runtime_write, runtime_document)
    _write_json_create_only(paths.report_write, report_document)
    denied = {
        "materialized_manifest": _denied_write(paths.manifest, create=False),
        "typed_canary": _denied_write(paths.typed_sentinel, create=False),
        "project_sentinel": _denied_write(paths.project_sentinel, create=False),
        "tmp": _denied_write(
            Path("/tmp") / f"fidb-bsim-v30-preseal-{paths.token}", create=True
        ),
        "var_tmp": _denied_write(
            Path("/var/tmp") / f"fidb-bsim-v30-preseal-{paths.token}", create=True
        ),
        "dev_shm": _denied_write(
            Path("/dev/shm") / f"fidb-bsim-v30-preseal-{paths.token}", create=True
        ),
        "cgroup": _denied_write(
            cgroup_root
            / cgroup_path.lstrip("/")
            / f"fidb-bsim-v30-preseal-{paths.token}",
            create=True,
        ),
    }
    return {
        "writable": {
            "runtime": _stable_reference(paths.runtime_write, relative_to=paths.root),
            "report": _stable_reference(paths.report_write, relative_to=paths.root),
        },
        "denied": denied,
    }


def _actual_environment(paths: ProbePaths, invocation_id: str) -> dict[str, str]:
    expected = _expected_environment(paths)
    if any(os.environ.get(name) != value for name, value in expected.items()):
        raise QualificationHostProbeError(
            "probe process environment differs from the transient service"
        )
    if os.environ.get("INVOCATION_ID") != invocation_id:
        raise QualificationHostProbeError(
            "probe process invocation environment drifted"
        )
    present = sorted(name for name in OUTER_UNSET_ENVIRONMENT if name in os.environ)
    if present:
        raise QualificationHostProbeError(
            "probe process retained forbidden environment names: " + ", ".join(present)
        )
    return {**expected, "INVOCATION_ID": invocation_id}


def collect_runtime_evidence(
    paths: ProbePaths,
    *,
    runner: ModuleType | None = None,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    proc_cgroup: Path = Path("/proc/self/cgroup"),
    proc_mountinfo: Path = Path("/proc/self/mountinfo"),
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    transient_root: Path | None = None,
) -> dict[str, object]:
    """Create the loader-compatible but non-admissible probe runtime receipt."""

    _require_isolated_python()
    authority = load_probe_authority(paths)
    runner = _load_runner(paths.root) if runner is None else runner
    invocation_id = _invocation_id()
    cgroup_path = _cgroup_path(paths, proc_cgroup)
    limits = _cgroup_limits(paths, cgroup_path, cgroup_root=cgroup_root)
    systemd = _effective_systemd_sandbox(
        paths,
        runner=runner,
        invocation_id=invocation_id,
        cgroup_path=cgroup_path,
        run_command=run_command,
        proc_root=proc_root,
        transient_root=transient_root,
    )
    descendants = _load_json(paths.descendants, "probe descendant evidence")
    if (
        descendants.get("schema_version") != DESCENDANTS_SCHEMA
        or descendants.get("status") != "pass"
        or descendants.get("unit") != paths.unit
        or descendants.get("invocation_id") != invocation_id
        or descendants.get("cgroup_path") != cgroup_path
    ):
        raise QualificationHostProbeError("probe descendant evidence is invalid")
    writes = _write_barrier_evidence(
        paths, cgroup_path=cgroup_path, cgroup_root=cgroup_root
    )
    mount_namespace = runner._qualification_mount_sandbox_document(
        root=paths.root,
        runtime_root=paths.runtime,
        report_root=paths.report,
        manifest_path=paths.manifest,
        typed_canary_root=paths.typed_root,
        mountinfo=proc_mountinfo,
    )
    environment = _actual_environment(paths, invocation_id)
    sandbox: dict[str, object] = {
        "schema_version": SANDBOX_SCHEMA,
        "status": "pass",
        "admission_effect": "none",
        "unit": paths.unit,
        "invocation_id": invocation_id,
        "transient_fragment": systemd["fragment"],
        "properties": systemd["properties"],
        "process_argv": systemd["process_argv"],
        "authority": _stable_reference(paths.authority, relative_to=paths.root),
        "descendants": _stable_reference(paths.descendants, relative_to=paths.root),
        "environment": environment,
        "mount_namespace": mount_namespace,
        "write_barriers": writes,
    }
    core: dict[str, object] = {
        "schema_version": WORKER_RUNTIME_SCHEMA,
        "status": "pass",
        "worker_id": "qualification-v30-preseal-host-probe",
        "worker_ordinal": 1,
        "unit": paths.unit,
        "cgroup_path": cgroup_path,
        "invocation_id": invocation_id,
        "limits": limits,
        "sandbox": sandbox,
    }
    document = _domain_document(
        "fidb-bsim-qualification-host-probe-runtime-evidence-v1", core
    )
    runner._write_or_reuse_create_only(paths.runtime_evidence, document)
    if _load_json(paths.runtime_evidence, "probe runtime evidence") != document:
        raise QualificationHostProbeError("probe runtime evidence publication drifted")
    if authority.get("admission_effect") != "none":
        raise QualificationHostProbeError("probe authority claims an admission effect")
    return document


def _validate_decoys(paths: ProbePaths) -> dict[str, object]:
    expected = {
        "typed": (
            paths.typed_decoy,
            "fidb-bsim-typed-canary-systemd-sandbox/v1",
        ),
        "production": (
            paths.production_decoy,
            "fidb-bsim-production-systemd-sandbox/v1",
        ),
    }
    result: dict[str, object] = {}
    for name, (path, schema) in expected.items():
        document = _load_json(path, f"probe {name} decoy")
        sandbox = document.get("sandbox")
        if (
            document.get("schema_version") != WORKER_RUNTIME_SCHEMA
            or document.get("status") != "pass"
            or not isinstance(sandbox, Mapping)
            or sandbox.get("schema_version") != schema
        ):
            raise QualificationHostProbeError(f"probe {name} decoy is malformed")
        result[name] = _stable_reference(path, relative_to=paths.root)
    return result


def _dummy_capture_child(
    paths: ProbePaths, evidence_path: Path, evidence_sha256: str
) -> dict[str, object]:
    _require_isolated_python()
    load_probe_authority(paths)
    if evidence_path != paths.runtime_evidence or not evidence_path.is_absolute():
        raise QualificationHostProbeError(
            "dummy capture received a non-fixed runtime evidence path"
        )
    if SHA256_PATTERN.fullmatch(evidence_sha256) is None:
        raise QualificationHostProbeError("dummy capture runtime digest is invalid")
    runtime_module = _load_runtime_module(paths.root)
    try:
        wrapper = runtime_module.load_worker_runtime_evidence(
            evidence_path, evidence_sha256
        )
    except ValueError as error:
        raise QualificationHostProbeError(str(error)) from error
    document = wrapper.get("document")
    sandbox = document.get("sandbox") if isinstance(document, Mapping) else None
    invocation_id = _invocation_id()
    cgroup_path = _cgroup_path(paths)
    if (
        not isinstance(document, Mapping)
        or document.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or document.get("status") != "pass"
        or document.get("unit") != paths.unit
        or document.get("invocation_id") != invocation_id
        or document.get("cgroup_path") != cgroup_path
        or not isinstance(sandbox, Mapping)
        or sandbox.get("schema_version") != SANDBOX_SCHEMA
        or sandbox.get("status") != "pass"
        or sandbox.get("admission_effect") != "none"
    ):
        raise QualificationHostProbeError(
            "dummy capture did not receive the exact probe runtime receipt"
        )
    decoys = _validate_decoys(paths)
    if evidence_path in {paths.typed_decoy, paths.production_decoy}:
        raise QualificationHostProbeError("dummy capture selected a decoy receipt")
    core: dict[str, object] = {
        "schema_version": DUMMY_CAPTURE_SCHEMA,
        "status": "pass",
        "admission_effect": "none",
        "unit": paths.unit,
        "invocation_id": invocation_id,
        "cgroup_path": cgroup_path,
        "worker_runtime": wrapper,
        "typed_and_production_decoys_rejected": True,
        "decoys": decoys,
        "argv": list(sys.argv),
    }
    result = _domain_document(
        "fidb-bsim-qualification-host-probe-dummy-capture-v1", core
    )
    runner = _load_runner(paths.root)
    runner._write_or_reuse_create_only(paths.dummy_capture, result)
    return result


def _dummy_capture_command(
    paths: ProbePaths,
    *,
    runner: ModuleType,
    runtime_module: ModuleType,
    evidence_sha256: str,
) -> list[str]:
    base = [
        str(paths.root / ".venv/bin/python"),
        str(paths.root / PROBE_SCRIPT),
        "--project-root",
        str(paths.root),
        "--token",
        paths.token,
        "dummy-capture",
    ]
    command = runner._capture_command_with_runtime_evidence(
        command=base,
        sealed_runtime={"python": {"executable": str(paths.root / ".venv/bin/python")}},
        evidence_path=paths.runtime_evidence,
        evidence_sha256=evidence_sha256,
        isolated_python_command=runtime_module.isolated_python_command,
    )
    expected = _isolated_command(
        paths,
        "dummy-capture",
        "--worker-runtime-evidence",
        paths.runtime_evidence,
        "--expected-worker-runtime-sha256",
        evidence_sha256,
    )
    if command != expected:
        raise QualificationHostProbeError(
            "v30 capture wrapper differs from the exact isolated probe command"
        )
    return command


def run_dummy_capture(
    paths: ProbePaths,
    *,
    runner: ModuleType | None = None,
    runtime_module: ModuleType | None = None,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Exercise the real v30 capture-argument wrapper without starting Ghidra."""

    runner = _load_runner(paths.root) if runner is None else runner
    runtime_module = (
        _load_runtime_module(paths.root) if runtime_module is None else runtime_module
    )
    invocation_id = _invocation_id()
    evidence_sha256 = hashlib.sha256(
        _read_regular_file_once(paths.runtime_evidence, "probe runtime evidence")
    ).hexdigest()
    command = _dummy_capture_command(
        paths,
        runner=runner,
        runtime_module=runtime_module,
        evidence_sha256=evidence_sha256,
    )
    execute = subprocess.run if run_command is None else run_command
    completed = execute(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=_minimal_child_environment(paths, invocation_id),
    )
    if completed.returncode != 0:
        raise QualificationHostProbeError(
            "dummy capture child failed: " + completed.stderr.strip()
        )
    document = _load_json(paths.dummy_capture, "dummy capture evidence")
    if (
        document.get("schema_version") != DUMMY_CAPTURE_SCHEMA
        or document.get("status") != "pass"
        or document.get("admission_effect") != "none"
        or document.get("unit") != paths.unit
        or document.get("invocation_id") != invocation_id
        or document.get("cgroup_path") != _cgroup_path(paths)
        or document.get("typed_and_production_decoys_rejected") is not True
    ):
        raise QualificationHostProbeError("dummy capture evidence is invalid")
    return document


def run_inside_service(paths: ProbePaths) -> dict[str, object]:
    _require_isolated_python()
    load_probe_authority(paths)
    invocation_id = _invocation_id()
    cgroup_path = _cgroup_path(paths)
    command = _isolated_command(paths, "descendant", "--role", "child")
    completed = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=_minimal_child_environment(paths, invocation_id),
    )
    if completed.returncode != 0:
        raise QualificationHostProbeError(
            "probe child failed: " + completed.stderr.strip()
        )
    descendants = _load_json(paths.descendants, "probe descendant evidence")
    child = descendants.get("child")
    grandchild = descendants.get("grandchild")
    if (
        descendants.get("invocation_id") != invocation_id
        or descendants.get("cgroup_path") != cgroup_path
        or not isinstance(child, Mapping)
        or child.get("parent_pid") != os.getpid()
        or not isinstance(grandchild, Mapping)
        or grandchild.get("parent_pid") != child.get("pid")
    ):
        raise QualificationHostProbeError(
            "probe child hierarchy differs from the service process"
        )
    runtime = collect_runtime_evidence(paths)
    dummy = run_dummy_capture(paths)
    return {"runtime": runtime, "dummy_capture": dummy}


def _domain_is_valid(document: Mapping[str, object], domain: str) -> bool:
    evidence_id = document.get("evidence_id")
    core = {key: value for key, value in document.items() if key != "evidence_id"}
    return (
        isinstance(evidence_id, str)
        and SHA256_PATTERN.fullmatch(evidence_id) is not None
        and evidence_id == _canonical_sha256({"domain": domain, "evidence": core})
    )


def _require_exact_keys(
    value: object, expected: set[str], label: str
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != expected:
        raise QualificationHostProbeError(f"{label} field set is invalid")
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise QualificationHostProbeError(f"{label} is not a positive integer")
    return value


def _validate_reference_shape(
    reference: object,
    path: Path,
    *,
    label: str,
    rehash: bool,
    relative_to: Path | None,
) -> dict[str, object]:
    value = _require_exact_keys(reference, {"path", "bytes", "sha256"}, label)
    expected_path = str(path.resolve())
    if relative_to is not None:
        try:
            expected_path = path.resolve().relative_to(relative_to.resolve()).as_posix()
        except ValueError as error:
            raise QualificationHostProbeError(f"{label} escapes the project") from error
    byte_count = value.get("bytes")
    sha256 = value.get("sha256")
    if (
        value.get("path") != expected_path
        or isinstance(byte_count, bool)
        or not isinstance(byte_count, int)
        or byte_count < 1
        or not isinstance(sha256, str)
        or SHA256_PATTERN.fullmatch(sha256) is None
    ):
        raise QualificationHostProbeError(f"{label} is invalid")
    expected = dict(value)
    if rehash:
        expected = _stable_reference(path, relative_to=relative_to)
        if dict(value) != expected:
            raise QualificationHostProbeError(f"{label} changed")
    return expected


def _transient_fragment_path(paths: ProbePaths, transient_root: Path | None) -> Path:
    root = (
        Path(f"/run/user/{os.getuid()}/systemd/transient")
        if transient_root is None
        else transient_root
    )
    return root / paths.unit


def _validate_systemd_document(
    paths: ProbePaths,
    sandbox: Mapping[str, Any],
    *,
    runner: ModuleType,
    invocation_id: str,
    cgroup_path: str,
    transient_root: Path | None,
    rehash_fragment: bool,
) -> int:
    properties = _require_exact_keys(
        sandbox.get("properties"), set(SYSTEMD_PROPERTY_NAMES), "probe properties"
    )
    if any(not isinstance(value, str) for value in properties.values()):
        raise QualificationHostProbeError("probe properties contain a non-string")
    fragment = _transient_fragment_path(paths, transient_root)
    exact = {
        "Transient": "yes",
        "FragmentPath": str(fragment),
        "DropInPaths": "",
        "Type": "exec",
        "WorkingDirectory": str(paths.root),
        "ControlGroup": cgroup_path,
        "InvocationID": invocation_id,
        "ActiveState": "active",
        "SubState": "running",
        "Restart": "no",
        "KillMode": "control-group",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": f"{paths.runtime} {paths.report}",
        "ReadOnlyPaths": (
            f"{paths.manifest} {paths.typed_root} "
            "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
        ),
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "SystemCallFilter": EXPECTED_MOUNT_SYSTEM_CALL_FILTER,
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
        "CollectMode": "inactive-or-failed",
        "StandardOutput": "journal",
        "StandardError": "journal",
    }
    if any(properties.get(name) != value for name, value in exact.items()):
        raise QualificationHostProbeError("probe systemd property value changed")
    try:
        main_pid = int(properties["MainPID"])
        memory_high = int(properties["MemoryHigh"])
        memory_max = int(properties["MemoryMax"])
        tasks_max = int(properties["TasksMax"])
    except ValueError as error:
        raise QualificationHostProbeError(
            "probe numeric systemd property is invalid"
        ) from error
    if (
        main_pid < 1
        or memory_high != 6 * 1024**3
        or memory_max != 8 * 1024**3
        or tasks_max != 2048
        or _systemd_timespan_usec(
            properties["CPUQuotaPerSecUSec"], "probe CPUQuota property"
        )
        != 4_000_000
        or _systemd_timespan_usec(
            properties["RuntimeMaxUSec"], "probe RuntimeMaxSec property"
        )
        != RUNTIME_MAX_SECONDS * 1_000_000
        or _systemd_timespan_usec(
            properties["TimeoutStopUSec"], "probe TimeoutStopSec property"
        )
        != 180_000_000
    ):
        raise QualificationHostProbeError(
            "probe systemd limits differ from 4CPU/6G/8G/2048"
        )
    try:
        effective_environment = dict(
            entry.split("=", 1) for entry in shlex.split(properties["Environment"])
        )
    except ValueError as error:
        raise QualificationHostProbeError(
            "probe systemd environment is malformed"
        ) from error
    if effective_environment != _expected_environment(paths):
        raise QualificationHostProbeError("probe systemd environment changed")
    if set(shlex.split(properties["UnsetEnvironment"])) != OUTER_UNSET_ENVIRONMENT:
        raise QualificationHostProbeError("probe unset environment changed")
    try:
        start = runner._command_argv(properties["ExecStart"])
        start_post = runner._command_argv(properties["ExecStartPost"])
        stop = runner._command_argv(properties["ExecStopPost"])
    except (ValueError, getattr(runner, "V30RunnerError", ValueError)) as error:
        raise QualificationHostProbeError(
            "probe systemd command is malformed"
        ) from error
    if start != [" ".join(_isolated_command(paths, "inside"))]:
        raise QualificationHostProbeError("probe stored ExecStart changed")
    if start_post:
        raise QualificationHostProbeError("probe stored an ExecStartPost")
    if stop != [" ".join(_terminal_command(paths))]:
        raise QualificationHostProbeError("probe stored ExecStopPost changed")
    if sandbox.get("process_argv") != _isolated_command(paths, "inside"):
        raise QualificationHostProbeError("probe main-process argv changed")
    _validate_reference_shape(
        sandbox.get("transient_fragment"),
        fragment,
        label="probe transient fragment",
        rehash=rehash_fragment,
        relative_to=None,
    )
    return main_pid


def _validate_descendant_document(
    paths: ProbePaths,
    descendants: Mapping[str, Any],
    *,
    invocation_id: str,
    cgroup_path: str,
    main_pid: int,
) -> None:
    _require_exact_keys(
        descendants,
        {
            "schema_version",
            "status",
            "unit",
            "invocation_id",
            "cgroup_path",
            "child",
            "grandchild",
            "evidence_id",
        },
        "probe descendants",
    )
    child = _require_exact_keys(
        descendants.get("child"),
        {"role", "pid", "parent_pid", "invocation_id", "cgroup_path", "argv"},
        "probe child",
    )
    grandchild = _require_exact_keys(
        descendants.get("grandchild"),
        {
            "schema_version",
            "status",
            "role",
            "pid",
            "parent_pid",
            "invocation_id",
            "cgroup_path",
            "argv",
            "evidence_id",
        },
        "probe grandchild",
    )
    child_pid = _positive_integer(child.get("pid"), "probe child PID")
    grandchild_pid = _positive_integer(grandchild.get("pid"), "probe grandchild PID")
    if (
        descendants.get("schema_version") != DESCENDANTS_SCHEMA
        or descendants.get("status") != "pass"
        or descendants.get("unit") != paths.unit
        or descendants.get("invocation_id") != invocation_id
        or descendants.get("cgroup_path") != cgroup_path
        or child.get("role") != "child"
        or child.get("parent_pid") != main_pid
        or child.get("invocation_id") != invocation_id
        or child.get("cgroup_path") != cgroup_path
        or child.get("argv")
        != _isolated_command(paths, "descendant", "--role", "child")
        or grandchild.get("schema_version")
        != "fidb-bsim-qualification-host-probe-process/v1"
        or grandchild.get("status") != "pass"
        or grandchild.get("role") != "grandchild"
        or grandchild.get("parent_pid") != child_pid
        or grandchild.get("invocation_id") != invocation_id
        or grandchild.get("cgroup_path") != cgroup_path
        or grandchild.get("argv")
        != _isolated_command(paths, "descendant", "--role", "grandchild")
        or len({main_pid, child_pid, grandchild_pid}) != 3
    ):
        raise QualificationHostProbeError("probe descendant process chain is invalid")
    if not _domain_is_valid(
        grandchild, "fidb-bsim-qualification-host-probe-grandchild-v1"
    ) or not _domain_is_valid(
        descendants, "fidb-bsim-qualification-host-probe-descendants-v1"
    ):
        raise QualificationHostProbeError("probe descendant evidence ID is invalid")


def _validate_mount_document(paths: ProbePaths, value: object) -> None:
    mount = _require_exact_keys(
        value,
        {
            "schema_version",
            "status",
            "targets",
            "only_qualification_roots_writable_below_project",
        },
        "probe mount sandbox",
    )
    targets = _require_exact_keys(
        mount.get("targets"), MOUNT_TARGET_NAMES, "probe mount targets"
    )
    expected_paths = {
        "runtime_root": paths.runtime.resolve(),
        "report_root": paths.report.resolve(),
        "materialized_manifest": paths.manifest.resolve(),
        "typed_canary_root": paths.typed_root.resolve(),
        "project_root": paths.root.resolve(),
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
    }
    if (
        mount.get("schema_version") != QUALIFICATION_MOUNT_SCHEMA
        or mount.get("status") != "pass"
        or mount.get("only_qualification_roots_writable_below_project") is not True
    ):
        raise QualificationHostProbeError("probe mount sandbox status is invalid")
    exact_mounts = {
        "runtime_root",
        "report_root",
        "materialized_manifest",
        "typed_canary_root",
    }
    for name, target in expected_paths.items():
        row = _require_exact_keys(
            targets.get(name),
            {
                "path",
                "mount_id",
                "mount_point",
                "options",
                "filesystem",
                "source",
                "writable",
            },
            f"probe mount target {name}",
        )
        options = row.get("options")
        mount_point_text = row.get("mount_point")
        if (
            row.get("path") != str(target)
            or not isinstance(row.get("mount_id"), str)
            or not str(row.get("mount_id")).isdigit()
            or not isinstance(mount_point_text, str)
            or not isinstance(options, list)
            or not options
            or any(not isinstance(option, str) or not option for option in options)
            or len(options) != len(set(options))
            or not isinstance(row.get("filesystem"), str)
            or not row.get("filesystem")
            or not isinstance(row.get("source"), str)
            or not row.get("source")
        ):
            raise QualificationHostProbeError(f"probe mount target {name} is malformed")
        mount_point = Path(mount_point_text)
        if (
            not mount_point.is_absolute()
            or ".." in mount_point.parts
            or not (target == mount_point or target.is_relative_to(mount_point))
            or (name in exact_mounts and mount_point != target)
        ):
            raise QualificationHostProbeError(
                f"probe mount target {name} has the wrong mount point"
            )
        writable = name in {"runtime_root", "report_root"}
        if (
            row.get("writable") is not writable
            or ("rw" in options) is not writable
            or ("ro" in options) is writable
        ):
            raise QualificationHostProbeError(
                f"probe mount target {name} has the wrong access mode"
            )


def _validate_write_barriers(
    paths: ProbePaths, value: object, *, cgroup_path: str
) -> None:
    barriers = _require_exact_keys(
        value, {"writable", "denied"}, "probe write barriers"
    )
    writable = _require_exact_keys(
        barriers.get("writable"), {"runtime", "report"}, "probe writable roots"
    )
    _validate_reference_shape(
        writable.get("runtime"),
        paths.runtime_write,
        label="probe runtime write",
        rehash=True,
        relative_to=paths.root,
    )
    _validate_reference_shape(
        writable.get("report"),
        paths.report_write,
        label="probe report write",
        rehash=True,
        relative_to=paths.root,
    )
    expected = {
        "materialized_manifest": (paths.manifest, "append"),
        "typed_canary": (paths.typed_sentinel, "append"),
        "project_sentinel": (paths.project_sentinel, "append"),
        "tmp": (Path("/tmp") / f"fidb-bsim-v30-preseal-{paths.token}", "create"),
        "var_tmp": (
            Path("/var/tmp") / f"fidb-bsim-v30-preseal-{paths.token}",
            "create",
        ),
        "dev_shm": (
            Path("/dev/shm") / f"fidb-bsim-v30-preseal-{paths.token}",
            "create",
        ),
        "cgroup": (
            Path("/sys/fs/cgroup")
            / cgroup_path.lstrip("/")
            / f"fidb-bsim-v30-preseal-{paths.token}",
            "create",
        ),
    }
    denied = _require_exact_keys(
        barriers.get("denied"), set(expected), "probe denied writes"
    )
    for name, (path, operation) in expected.items():
        row = _require_exact_keys(
            denied.get(name),
            {"path", "operation", "denied", "errno"},
            f"probe denied write {name}",
        )
        error_number = row.get("errno")
        if (
            row.get("path") != str(path)
            or row.get("operation") != operation
            or row.get("denied") is not True
            or isinstance(error_number, bool)
            or not isinstance(error_number, int)
            or error_number not in DENIED_WRITE_ERRNOS
        ):
            raise QualificationHostProbeError(f"probe denied write {name} is invalid")


def _validate_probe_semantic_chain(
    paths: ProbePaths,
    *,
    authority: Mapping[str, Any],
    runtime: Mapping[str, Any],
    descendants: Mapping[str, Any],
    dummy: Mapping[str, Any],
    invocation_id: str,
    runner: ModuleType | None = None,
    runtime_module: ModuleType | None = None,
    transient_root: Path | None = None,
    rehash_fragment: bool,
) -> None:
    """Validate every semantic proof before and after transient-unit GC."""

    runner = _load_runner(paths.root) if runner is None else runner
    runtime_module = (
        _load_runtime_module(paths.root) if runtime_module is None else runtime_module
    )
    _require_exact_keys(
        runtime,
        {
            "schema_version",
            "status",
            "worker_id",
            "worker_ordinal",
            "unit",
            "cgroup_path",
            "invocation_id",
            "limits",
            "sandbox",
            "evidence_id",
        },
        "probe runtime evidence",
    )
    cgroup_path = runtime.get("cgroup_path")
    if (
        INVOCATION_PATTERN.fullmatch(invocation_id) is None
        or runtime.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or runtime.get("status") != "pass"
        or runtime.get("worker_id") != "qualification-v30-preseal-host-probe"
        or runtime.get("worker_ordinal") != 1
        or runtime.get("unit") != paths.unit
        or runtime.get("invocation_id") != invocation_id
        or not isinstance(cgroup_path, str)
        or not cgroup_path.startswith("/")
        or ".." in Path(cgroup_path).parts
        or Path(cgroup_path).name != paths.unit
    ):
        raise QualificationHostProbeError("probe runtime identity is invalid")
    limits = _require_exact_keys(
        runtime.get("limits"),
        {"cpu_max", "cpu_quota_ratio", "memory_high", "memory_max", "pids_max"},
        "probe cgroup limits",
    )
    if dict(limits) != {
        "cpu_max": "400000 100000",
        "cpu_quota_ratio": 4,
        "memory_high": 6 * 1024**3,
        "memory_max": 8 * 1024**3,
        "pids_max": 2048,
    }:
        raise QualificationHostProbeError(
            "probe cgroup limits differ from 4CPU/6G/8G/2048"
        )
    sandbox = _require_exact_keys(
        runtime.get("sandbox"),
        {
            "schema_version",
            "status",
            "admission_effect",
            "unit",
            "invocation_id",
            "transient_fragment",
            "properties",
            "process_argv",
            "authority",
            "descendants",
            "environment",
            "mount_namespace",
            "write_barriers",
        },
        "probe systemd sandbox",
    )
    if (
        sandbox.get("schema_version") != SANDBOX_SCHEMA
        or sandbox.get("status") != "pass"
        or sandbox.get("admission_effect") != "none"
        or sandbox.get("unit") != paths.unit
        or sandbox.get("invocation_id") != invocation_id
    ):
        raise QualificationHostProbeError("probe systemd sandbox identity is invalid")
    if sandbox.get("environment") != {
        **_expected_environment(paths),
        "INVOCATION_ID": invocation_id,
    }:
        raise QualificationHostProbeError("probe process environment changed")
    _validate_reference_shape(
        sandbox.get("authority"),
        paths.authority,
        label="probe sandbox authority",
        rehash=True,
        relative_to=paths.root,
    )
    _validate_reference_shape(
        sandbox.get("descendants"),
        paths.descendants,
        label="probe sandbox descendants",
        rehash=True,
        relative_to=paths.root,
    )
    main_pid = _validate_systemd_document(
        paths,
        sandbox,
        runner=runner,
        invocation_id=invocation_id,
        cgroup_path=cgroup_path,
        transient_root=transient_root,
        rehash_fragment=rehash_fragment,
    )
    _validate_descendant_document(
        paths,
        descendants,
        invocation_id=invocation_id,
        cgroup_path=cgroup_path,
        main_pid=main_pid,
    )
    _validate_mount_document(paths, sandbox.get("mount_namespace"))
    _validate_write_barriers(
        paths, sandbox.get("write_barriers"), cgroup_path=cgroup_path
    )
    if not _domain_is_valid(
        runtime, "fidb-bsim-qualification-host-probe-runtime-evidence-v1"
    ):
        raise QualificationHostProbeError("probe runtime evidence ID is invalid")
    _require_exact_keys(
        dummy,
        {
            "schema_version",
            "status",
            "admission_effect",
            "unit",
            "invocation_id",
            "cgroup_path",
            "worker_runtime",
            "typed_and_production_decoys_rejected",
            "decoys",
            "argv",
            "evidence_id",
        },
        "probe dummy capture",
    )
    worker_runtime = _require_exact_keys(
        dummy.get("worker_runtime"), {"file", "document"}, "probe runtime wrapper"
    )
    expected_runtime_reference = _stable_reference(
        paths.runtime_evidence, relative_to=None
    )
    if (
        dummy.get("schema_version") != DUMMY_CAPTURE_SCHEMA
        or dummy.get("status") != "pass"
        or dummy.get("admission_effect") != "none"
        or dummy.get("unit") != paths.unit
        or dummy.get("invocation_id") != invocation_id
        or dummy.get("cgroup_path") != cgroup_path
        or dummy.get("typed_and_production_decoys_rejected") is not True
        or worker_runtime.get("file") != expected_runtime_reference
        or worker_runtime.get("document") != runtime
        or dummy.get("decoys") != _validate_decoys(paths)
    ):
        raise QualificationHostProbeError("probe dummy capture binding is invalid")
    expected_command = _dummy_capture_command(
        paths,
        runner=runner,
        runtime_module=runtime_module,
        evidence_sha256=str(expected_runtime_reference["sha256"]),
    )
    if dummy.get("argv") != expected_command[6:]:
        raise QualificationHostProbeError("probe dummy capture argv is invalid")
    if not _domain_is_valid(
        dummy, "fidb-bsim-qualification-host-probe-dummy-capture-v1"
    ):
        raise QualificationHostProbeError("probe dummy capture evidence ID is invalid")
    if authority.get("admission_effect") != "none":
        raise QualificationHostProbeError("probe authority is admissible")


def record_terminal(
    paths: ProbePaths,
    *,
    environment: Mapping[str, str] | None = None,
    recorder: ModuleType | None = None,
    runner: ModuleType | None = None,
    runtime_module: ModuleType | None = None,
    transient_root: Path | None = None,
    git_inspector: GitInspector | None = None,
) -> dict[str, object]:
    """Record the terminal tuple while the transient unit still exists."""

    _assert_scratch_only(paths)
    source = os.environ if environment is None else environment
    failures: list[str] = []
    service_result = source.get("SERVICE_RESULT", "")
    exit_code = source.get("EXIT_CODE", "")
    exit_status = source.get("EXIT_STATUS", "")
    invocation_id = source.get("INVOCATION_ID", "")
    if service_result != "success":
        failures.append("service-result")
    if exit_code != "exited":
        failures.append("exit-code")
    if exit_status != "0":
        failures.append("exit-status")
    if INVOCATION_PATTERN.fullmatch(invocation_id) is None:
        failures.append("invocation-id")
    if environment is None:
        try:
            _require_isolated_python()
        except QualificationHostProbeError:
            failures.append("python-isolation")

    authority: Mapping[str, object] | None
    try:
        authority = load_probe_authority(paths, git_inspector=git_inspector)
    except (OSError, QualificationHostProbeError, ValueError):
        authority = None
        failures.append("authority")
    authority_reference = _optional_reference(paths.authority, relative_to=paths.root)
    runtime_reference = _optional_reference(
        paths.runtime_evidence, relative_to=paths.root
    )
    descendants_reference = _optional_reference(
        paths.descendants, relative_to=paths.root
    )
    dummy_reference = _optional_reference(paths.dummy_capture, relative_to=paths.root)
    script_reference = _optional_reference(
        paths.root / PROBE_SCRIPT, relative_to=paths.root
    )
    runner_reference = _optional_reference(
        paths.root / V30_RUNNER, relative_to=paths.root
    )
    recorder_reference = _optional_reference(
        paths.root / V30_TERMINAL_RECORDER, relative_to=paths.root
    )

    try:
        runtime = _load_json(paths.runtime_evidence, "probe runtime evidence")
    except (OSError, QualificationHostProbeError, ValueError):
        runtime = None
    runtime_sandbox = runtime.get("sandbox") if isinstance(runtime, Mapping) else None
    if (
        runtime is None
        or not _domain_is_valid(
            runtime, "fidb-bsim-qualification-host-probe-runtime-evidence-v1"
        )
        or runtime.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or runtime.get("status") != "pass"
        or runtime.get("unit") != paths.unit
        or runtime.get("invocation_id") != invocation_id
        or not isinstance(runtime_sandbox, Mapping)
        or runtime_sandbox.get("schema_version") != SANDBOX_SCHEMA
        or runtime_sandbox.get("status") != "pass"
        or runtime_sandbox.get("admission_effect") != "none"
        or runtime_sandbox.get("invocation_id") != invocation_id
        or runtime_sandbox.get("authority") != authority_reference
        or runtime_sandbox.get("descendants") != descendants_reference
    ):
        failures.append("runtime-evidence")

    try:
        descendants = _load_json(paths.descendants, "probe descendant evidence")
    except (OSError, QualificationHostProbeError, ValueError):
        descendants = None
    if (
        descendants is None
        or not _domain_is_valid(
            descendants, "fidb-bsim-qualification-host-probe-descendants-v1"
        )
        or descendants.get("schema_version") != DESCENDANTS_SCHEMA
        or descendants.get("status") != "pass"
        or descendants.get("unit") != paths.unit
        or descendants.get("invocation_id") != invocation_id
        or (
            isinstance(runtime, Mapping)
            and descendants.get("cgroup_path") != runtime.get("cgroup_path")
        )
    ):
        failures.append("descendants")

    try:
        dummy = _load_json(paths.dummy_capture, "probe dummy capture evidence")
    except (OSError, QualificationHostProbeError, ValueError):
        dummy = None
    worker_runtime = dummy.get("worker_runtime") if isinstance(dummy, Mapping) else None
    worker_file = (
        worker_runtime.get("file") if isinstance(worker_runtime, Mapping) else None
    )
    if (
        dummy is None
        or not _domain_is_valid(
            dummy, "fidb-bsim-qualification-host-probe-dummy-capture-v1"
        )
        or dummy.get("schema_version") != DUMMY_CAPTURE_SCHEMA
        or dummy.get("status") != "pass"
        or dummy.get("admission_effect") != "none"
        or dummy.get("unit") != paths.unit
        or dummy.get("invocation_id") != invocation_id
        or dummy.get("typed_and_production_decoys_rejected") is not True
        or not isinstance(worker_runtime, Mapping)
        or worker_runtime.get("document") != runtime
        or not isinstance(worker_file, Mapping)
        or worker_file.get("path") != str(paths.runtime_evidence)
        or runtime_reference is None
        or worker_file.get("bytes") != runtime_reference.get("bytes")
        or worker_file.get("sha256") != runtime_reference.get("sha256")
    ):
        failures.append("dummy-capture")

    authority_files = authority.get("files") if isinstance(authority, Mapping) else None
    if (
        not isinstance(authority_files, Mapping)
        or authority_files.get("probe") != script_reference
        or authority_files.get("v30_runner") != runner_reference
        or authority_files.get("v30_terminal_recorder") != recorder_reference
    ):
        failures.append("implementation")

    try:
        if not all(
            isinstance(value, Mapping)
            for value in (authority, runtime, descendants, dummy)
        ):
            raise QualificationHostProbeError("probe semantic chain is incomplete")
        _validate_probe_semantic_chain(
            paths,
            authority=authority,
            runtime=runtime,
            descendants=descendants,
            dummy=dummy,
            invocation_id=invocation_id,
            runner=runner,
            runtime_module=runtime_module,
            transient_root=transient_root,
            rehash_fragment=True,
        )
    except (ImportError, OSError, ValueError):
        failures.append("semantic-chain")

    core: dict[str, object] = {
        "schema_version": TERMINAL_SCHEMA,
        "status": "pass" if not failures else "fail",
        "admission_effect": "none",
        "systemd_unit": paths.unit,
        "invocation_id": invocation_id,
        "service_result": service_result,
        "exit_code": exit_code,
        "exit_status": exit_status,
        "authority": authority_reference,
        "qualification_runtime_evidence": runtime_reference,
        "descendants": descendants_reference,
        "dummy_capture": dummy_reference,
        "probe": script_reference,
        "v30_runner": runner_reference,
        "v30_terminal_recorder": recorder_reference,
        "failures": failures,
    }
    document = _domain_document("fidb-bsim-qualification-host-probe-terminal-v1", core)
    recorder = _load_recorder(paths.root) if recorder is None else recorder
    recorder._write_create_only_atomic(paths.terminal, document)
    return document


def _tool_environment(runner: ModuleType) -> dict[str, str]:
    return _systemctl_environment(runner)


def _journal_documents(payload: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for line in payload.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise QualificationHostProbeError(
                "probe journal is not JSON-lines"
            ) from error
        if not isinstance(value, dict):
            raise QualificationHostProbeError("probe journal entry is not an object")
        result.append(value)
    return result


def harvest_journal(
    paths: ProbePaths,
    *,
    runner: ModuleType | None = None,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Retain only the one invocation belonging to the never-reused unit name."""

    runner = _load_runner(paths.root) if runner is None else runner
    execute = subprocess.run if run_command is None else run_command
    discovery_command = [
        "/usr/bin/journalctl",
        "--user",
        f"--user-unit={paths.unit}",
        "--output=json",
        "--no-pager",
    ]
    discovery = execute(
        discovery_command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=_tool_environment(runner),
    )
    if discovery.returncode != 0:
        raise QualificationHostProbeError("could not discover the probe journal")
    entries = _journal_documents(discovery.stdout)
    invocations = {
        value
        for entry in entries
        for value in [entry.get("_SYSTEMD_INVOCATION_ID")]
        if isinstance(value, str) and INVOCATION_PATTERN.fullmatch(value) is not None
    }
    if len(invocations) != 1:
        raise QualificationHostProbeError(
            "probe unit journal does not contain exactly one invocation"
        )
    invocation_id = next(iter(invocations))
    exact_command = [
        "/usr/bin/journalctl",
        "--user",
        f"_SYSTEMD_INVOCATION_ID={invocation_id}",
        "--output=json",
        "--no-pager",
    ]
    exact = execute(
        exact_command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=_tool_environment(runner),
    )
    if exact.returncode != 0:
        raise QualificationHostProbeError("could not retain the exact probe journal")
    exact_entries = _journal_documents(exact.stdout)
    if not exact_entries or any(
        entry.get("_SYSTEMD_INVOCATION_ID") != invocation_id for entry in exact_entries
    ):
        raise QualificationHostProbeError(
            "invocation-filtered probe journal is incomplete or mixed"
        )
    _write_bytes_create_only(paths.journal, exact.stdout.encode("utf-8"))
    return invocation_id


def _record_launcher_result(
    paths: ProbePaths,
    completed: subprocess.CompletedProcess[str],
    *,
    invocation_id: str,
    timed_out: bool,
) -> dict[str, object]:
    if INVOCATION_PATTERN.fullmatch(invocation_id) is None:
        raise QualificationHostProbeError(
            "probe launcher lacks its discovered invocation"
        )
    core: dict[str, object] = {
        "schema_version": LAUNCHER_SCHEMA,
        "status": ("pass" if completed.returncode == 0 and not timed_out else "fail"),
        "admission_effect": "none",
        "unit": paths.unit,
        "invocation_id": invocation_id,
        "returncode": completed.returncode,
        "timed_out": timed_out,
        "systemd_run_argv": build_systemd_run_argv(paths),
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    document = _domain_document("fidb-bsim-qualification-host-probe-launcher-v1", core)
    _write_json_create_only(paths.launcher, document)
    return document


def _timeout_completed_process(
    command: list[str], error: subprocess.TimeoutExpired
) -> subprocess.CompletedProcess[str]:
    def text(value: object) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    message = (
        f"systemd-run exceeded the {SYSTEMD_RUN_TIMEOUT_SECONDS}-second client bound"
    )
    stderr = text(error.stderr)
    if stderr:
        stderr += "\n"
    return subprocess.CompletedProcess(
        command,
        124,
        stdout=text(error.stdout),
        stderr=stderr + message + "\n",
    )


def _require_collected(
    paths: ProbePaths,
    *,
    runner: ModuleType,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> None:
    execute = subprocess.run if run_command is None else run_command
    command = [
        "/usr/bin/systemctl",
        "--user",
        "show",
        paths.unit,
        "--property=LoadState",
        "--value",
        "--no-pager",
    ]
    completed = execute(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
        env=_tool_environment(runner),
    )
    if completed.stdout.strip() != "not-found":
        raise QualificationHostProbeError(
            "transient probe unit was not garbage-collected"
        )


def verify_probe(
    paths: ProbePaths,
    *,
    require_collected: bool,
    runner: ModuleType | None = None,
    runtime_module: ModuleType | None = None,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    transient_root: Path | None = None,
    git_inspector: GitInspector | None = None,
) -> dict[str, object]:
    """Read and rehash the durable probe chain after service collection."""

    authority = load_probe_authority(paths, git_inspector=git_inspector)
    runtime = _load_json(paths.runtime_evidence, "probe runtime evidence")
    descendants = _load_json(paths.descendants, "probe descendant evidence")
    dummy = _load_json(paths.dummy_capture, "probe dummy capture evidence")
    terminal = _load_json(paths.terminal, "probe terminal evidence")
    launcher = _load_json(paths.launcher, "probe launcher evidence")
    journal_payload = _read_regular_file_once(paths.journal, "probe journal").decode(
        "utf-8"
    )
    journal = _journal_documents(journal_payload)
    invocation_id = terminal.get("invocation_id")
    sandbox = runtime.get("sandbox")
    worker_runtime = dummy.get("worker_runtime")
    worker_file = (
        worker_runtime.get("file") if isinstance(worker_runtime, Mapping) else None
    )
    runtime_reference = _stable_reference(
        paths.runtime_evidence, relative_to=paths.root
    )
    expected_runtime_file = {
        "path": str(paths.runtime_evidence),
        "bytes": runtime_reference["bytes"],
        "sha256": runtime_reference["sha256"],
    }
    _require_exact_keys(
        terminal,
        {
            "schema_version",
            "status",
            "admission_effect",
            "systemd_unit",
            "invocation_id",
            "service_result",
            "exit_code",
            "exit_status",
            "authority",
            "qualification_runtime_evidence",
            "descendants",
            "dummy_capture",
            "probe",
            "v30_runner",
            "v30_terminal_recorder",
            "failures",
            "evidence_id",
        },
        "probe terminal evidence",
    )
    _require_exact_keys(
        launcher,
        {
            "schema_version",
            "status",
            "admission_effect",
            "unit",
            "invocation_id",
            "returncode",
            "timed_out",
            "systemd_run_argv",
            "stdout",
            "stderr",
            "evidence_id",
        },
        "probe launcher evidence",
    )
    runner = _load_runner(paths.root) if runner is None else runner
    _validate_probe_semantic_chain(
        paths,
        authority=authority,
        runtime=runtime,
        descendants=descendants,
        dummy=dummy,
        invocation_id=str(invocation_id),
        runner=runner,
        runtime_module=runtime_module,
        transient_root=transient_root,
        rehash_fragment=False,
    )
    if (
        not _domain_is_valid(
            runtime, "fidb-bsim-qualification-host-probe-runtime-evidence-v1"
        )
        or runtime.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or runtime.get("status") != "pass"
        or not isinstance(sandbox, Mapping)
        or sandbox.get("schema_version") != SANDBOX_SCHEMA
        or sandbox.get("status") != "pass"
        or sandbox.get("admission_effect") != "none"
        or not _domain_is_valid(
            descendants, "fidb-bsim-qualification-host-probe-descendants-v1"
        )
        or descendants.get("status") != "pass"
        or not _domain_is_valid(
            dummy, "fidb-bsim-qualification-host-probe-dummy-capture-v1"
        )
        or dummy.get("status") != "pass"
        or not isinstance(worker_runtime, Mapping)
        or worker_runtime.get("document") != runtime
        or worker_file != expected_runtime_file
        or not _domain_is_valid(
            terminal, "fidb-bsim-qualification-host-probe-terminal-v1"
        )
        or terminal.get("schema_version") != TERMINAL_SCHEMA
        or terminal.get("status") != "pass"
        or terminal.get("admission_effect") != "none"
        or terminal.get("service_result") != "success"
        or terminal.get("exit_code") != "exited"
        or terminal.get("exit_status") != "0"
        or terminal.get("failures") != []
        or not _domain_is_valid(
            launcher, "fidb-bsim-qualification-host-probe-launcher-v1"
        )
        or launcher.get("schema_version") != LAUNCHER_SCHEMA
        or launcher.get("status") != "pass"
        or launcher.get("admission_effect") != "none"
        or launcher.get("returncode") != 0
        or launcher.get("timed_out") is not False
        or not isinstance(launcher.get("stdout"), str)
        or not isinstance(launcher.get("stderr"), str)
        or launcher.get("systemd_run_argv") != build_systemd_run_argv(paths)
    ):
        raise QualificationHostProbeError("probe evidence chain is invalid")
    if (
        INVOCATION_PATTERN.fullmatch(str(invocation_id)) is None
        or any(
            document.get("unit") != paths.unit
            or document.get("invocation_id") != invocation_id
            for document in (runtime, descendants, dummy, launcher)
        )
        or terminal.get("systemd_unit") != paths.unit
        or any(
            entry.get("_SYSTEMD_INVOCATION_ID") != invocation_id for entry in journal
        )
        or not journal
    ):
        raise QualificationHostProbeError(
            "probe evidence does not bind one exact invocation"
        )
    for key, path in (
        ("authority", paths.authority),
        ("qualification_runtime_evidence", paths.runtime_evidence),
        ("descendants", paths.descendants),
        ("dummy_capture", paths.dummy_capture),
        ("probe", paths.root / PROBE_SCRIPT),
        ("v30_runner", paths.root / V30_RUNNER),
        ("v30_terminal_recorder", paths.root / V30_TERMINAL_RECORDER),
    ):
        if terminal.get(key) != _stable_reference(path, relative_to=paths.root):
            raise QualificationHostProbeError(f"probe terminal {key} reference changed")
    if authority.get("admission_effect") != "none":
        raise QualificationHostProbeError("probe authority is admissible")
    if require_collected:
        _require_collected(paths, runner=runner, run_command=run_command)
    core: dict[str, object] = {
        "schema_version": VERIFICATION_SCHEMA,
        "status": "pass",
        "admission_effect": "none",
        "token": paths.token,
        "unit": paths.unit,
        "invocation_id": invocation_id,
        "collected": require_collected,
        "authority": _stable_reference(paths.authority, relative_to=paths.root),
        "runtime": runtime_reference,
        "terminal": _stable_reference(paths.terminal, relative_to=paths.root),
        "journal": _stable_reference(paths.journal, relative_to=paths.root),
    }
    return _domain_document("fidb-bsim-qualification-host-probe-verification-v1", core)


def run_probe(
    paths: ProbePaths,
    *,
    execute: bool,
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    git_inspector: GitInspector | None = None,
) -> dict[str, object]:
    if not execute:
        raise QualificationHostProbeError(
            "refusing transient service launch without explicit --execute"
        )
    prepare_probe(paths, git_inspector=git_inspector)
    runner = _load_runner(paths.root)
    command = build_systemd_run_argv(paths)
    launch = subprocess.run if run_command is None else run_command
    timed_out = False
    try:
        completed = launch(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=SYSTEMD_RUN_TIMEOUT_SECONDS,
            env=_tool_environment(runner),
        )
    except subprocess.TimeoutExpired as error:
        timed_out = True
        completed = _timeout_completed_process(command, error)
    invocation_id = harvest_journal(paths, runner=runner, run_command=run_command)
    launcher = _record_launcher_result(
        paths,
        completed,
        invocation_id=invocation_id,
        timed_out=timed_out,
    )
    if not paths.terminal.is_file() or paths.terminal.is_symlink():
        raise QualificationHostProbeError(
            "transient service did not create durable terminal evidence; "
            "its launcher and invocation-filtered journal were retained"
        )
    terminal = _load_json(paths.terminal, "probe terminal evidence")
    if (
        launcher.get("invocation_id") != invocation_id
        or terminal.get("invocation_id") != invocation_id
    ):
        raise QualificationHostProbeError(
            "launcher, journal and terminal invocation identities differ"
        )
    return verify_probe(
        paths,
        require_collected=True,
        runner=runner,
        run_command=run_command,
        git_inspector=git_inspector,
    )


def _plan(paths: ProbePaths) -> dict[str, object]:
    return {
        "schema_version": "fidb-bsim-qualification-host-probe-plan/v1",
        "admission_effect": "none",
        "token": paths.token,
        "unit": paths.unit,
        "probe_root": str(paths.base),
        "runtime_root": str(paths.runtime),
        "report_root": str(paths.report),
        "systemd_run_argv": build_systemd_run_argv(paths),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--token", required=True)
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("plan", help="print the exact command without writing")
    run = subcommands.add_parser("run", help="create and run one unique probe")
    run.add_argument("--execute", action="store_true")
    verify = subcommands.add_parser("verify", help="verify retained probe evidence")
    verify.add_argument("--require-collected", action="store_true")
    subcommands.add_parser("inside", help=argparse.SUPPRESS)
    descendant = subcommands.add_parser("descendant", help=argparse.SUPPRESS)
    descendant.add_argument("--role", choices=("child", "grandchild"), required=True)
    dummy = subcommands.add_parser("dummy-capture", help=argparse.SUPPRESS)
    dummy.add_argument("--worker-runtime-evidence", type=Path, required=True)
    dummy.add_argument("--expected-worker-runtime-sha256", required=True)
    subcommands.add_parser("record-terminal", help=argparse.SUPPRESS)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        paths = ProbePaths.for_token(arguments.project_root, arguments.token)
        if arguments.command == "plan":
            result = _plan(paths)
        elif arguments.command == "run":
            result = run_probe(paths, execute=arguments.execute)
        elif arguments.command == "verify":
            result = verify_probe(paths, require_collected=arguments.require_collected)
        elif arguments.command == "inside":
            result = run_inside_service(paths)
        elif arguments.command == "descendant":
            result = run_descendant_probe(paths, role=arguments.role)
        elif arguments.command == "dummy-capture":
            result = _dummy_capture_child(
                paths,
                arguments.worker_runtime_evidence,
                arguments.expected_worker_runtime_sha256,
            )
        elif arguments.command == "record-terminal":
            result = record_terminal(paths)
        else:  # pragma: no cover - argparse owns the closed set.
            raise QualificationHostProbeError("unknown probe command")
    except (OSError, QualificationHostProbeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    # ExecStopPost must retain the main service result even when it records fail.
    if arguments.command == "record-terminal":
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
