#!/usr/bin/env python3
"""Run v19 C10 qualification while preserving the historical runner bytes."""

from __future__ import annotations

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
import tempfile
import tomllib
from typing import Any, Callable, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
CAMPAIGN_ID = "c10-bsim-fresh-sealed-generation-v19"
QUALIFICATION_UNIT = "fidb-bsim-qualification-v19.service"
QUALIFICATION_SERVICE = "operations/fidb-bsim-qualification-v19.service"
QUALIFICATION_RECORDER = "scripts/record_bsim_qualification_terminal_v19.py"
RUNTIME_RELATIVE = Path("var/fidb-bsim/c10-bsim-fresh-sealed-generation-v19")
REPORT_RELATIVE = Path("var/fidb-bsim/scheduled-c10-20261015-v19")
RUNTIME_EVIDENCE_RELATIVE = (
    RUNTIME_RELATIVE / "qualification-worker-runtime/runtime-evidence.json"
)
INSTALLED_UNIT = Path(
    "/home/grayadmin/.config/systemd/user/fidb-bsim-qualification-v19.service"
)
WORKER_RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
QUALIFICATION_SANDBOX_SCHEMA = "fidb-bsim-qualification-systemd-sandbox/v1"
QUALIFICATION_MOUNT_SCHEMA = "fidb-bsim-qualification-mount-sandbox/v1"
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}\Z")
_OUTER_UNSET_ENVIRONMENT = {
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


class V19RunnerError(ValueError):
    """The v19 qualification runner differs from sealed authority."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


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
        raise V19RunnerError(f"{label} is not an absolute path")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise V19RunnerError(f"{label} traverses a symlink: {current}")


def _stable_reference(path: Path, *, relative_to: Path | None) -> dict[str, object]:
    """Return one stable regular-file identity without following its final link."""

    _reject_symlink_components(path, f"evidence file {path}")
    payload = _read_regular_file_once(path, f"evidence file {path}")
    resolved = path.resolve()
    spelling = str(resolved)
    if relative_to is not None:
        try:
            spelling = resolved.relative_to(relative_to.resolve()).as_posix()
        except ValueError as error:
            raise V19RunnerError(
                f"evidence file escapes the project: {path}"
            ) from error
    return {
        "path": spelling,
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def _write_or_reuse_create_only(path: Path, document: Mapping[str, object]) -> None:
    """Publish deterministic qualification evidence once, without replacement."""

    _reject_symlink_components(path, "qualification worker-runtime evidence")
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise V19RunnerError(
            "qualification worker-runtime evidence directory is unavailable"
        )
    body = (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != body:
            raise V19RunnerError(
                "qualification worker-runtime evidence conflicts with this invocation"
            )
        return
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".runtime-evidence.", suffix=".part", dir=parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or path.read_bytes() != body:
                raise V19RunnerError(
                    "qualification worker-runtime publication raced another invocation"
                )
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def _systemctl_probe_environment() -> dict[str, str]:
    uid = os.getuid()
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise V19RunnerError("could not derive the user-manager UID")
    runtime = f"/run/user/{uid}"
    return {
        "HOME": "/home/grayadmin",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "TZ": "UTC",
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
    }


def _parse_systemctl_show_properties(
    output: str, properties: Sequence[str]
) -> dict[str, str]:
    requested = tuple(properties)
    if len(set(requested)) != len(requested):
        raise V19RunnerError("qualification systemd property request is ambiguous")
    command_lists = {"ExecStartPre", "ExecStart", "ExecStartPost", "ExecStopPost"}
    values: dict[str, list[str]] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in requested:
            values.setdefault(key, []).append(value)
    if "ExecStartPost" in requested:
        values.setdefault("ExecStartPost", [])
    if set(values) != set(requested):
        raise V19RunnerError(
            "qualification systemd unit lacks required effective properties"
        )
    if any(
        len(entries) != 1 for key, entries in values.items() if key not in command_lists
    ):
        raise V19RunnerError(
            "qualification systemd unit repeats scalar effective properties"
        )
    return {key: "\n".join(values[key]) for key in requested}


def _command_argv(value: str) -> list[str]:
    return [part.split(" ;", 1)[0] for part in value.split("argv[]=")[1:]]


def _mountinfo_path(value: str) -> Path:
    for encoded, decoded in (
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ):
        value = value.replace(encoded, decoded)
    return Path(value).resolve()


def _qualification_mount_sandbox_document(
    *,
    root: Path,
    runtime_root: Path,
    report_root: Path,
    manifest_path: Path,
    typed_canary_root: Path,
    mountinfo: Path = Path("/proc/self/mountinfo"),
) -> dict[str, object]:
    try:
        lines = mountinfo.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise V19RunnerError("qualification mount namespace is unreadable") from error
    mounts: list[dict[str, object]] = []
    for index, line in enumerate(lines):
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError as error:
            raise V19RunnerError("qualification mountinfo is malformed") from error
        if separator < 6 or len(fields) < separator + 4:
            raise V19RunnerError("qualification mountinfo is malformed")
        mounts.append(
            {
                "index": index,
                "mount_id": fields[0],
                "mount_point": _mountinfo_path(fields[4]),
                "options": fields[5].split(","),
                "filesystem": fields[separator + 1],
                "source": fields[separator + 2],
            }
        )
    if not mounts:
        raise V19RunnerError("qualification mount namespace is empty")

    def effective(path: Path) -> Mapping[str, object]:
        target = path.resolve()
        candidates = [
            row
            for row in mounts
            if target == row["mount_point"] or target.is_relative_to(row["mount_point"])
        ]
        if not candidates:
            raise V19RunnerError(
                f"qualification mount namespace does not cover {target}"
            )
        return max(
            candidates,
            key=lambda row: (
                len(row["mount_point"].parts),
                int(row["index"]),
            ),
        )

    targets = {
        "runtime_root": runtime_root,
        "report_root": report_root,
        "materialized_manifest": manifest_path,
        "typed_canary_root": typed_canary_root,
        "project_root": root,
        "home": Path("/home/grayadmin"),
        "tmp": Path("/tmp"),
        "var_tmp": Path("/var/tmp"),
        "dev_shm": Path("/dev/shm"),
        "cgroup": Path("/sys/fs/cgroup"),
    }
    evidence: dict[str, object] = {}
    for name, path in targets.items():
        row = effective(path)
        options = set(row["options"])
        writable = "rw" in options and "ro" not in options
        if name in {"runtime_root", "report_root"}:
            if row["mount_point"] != path.resolve() or not writable:
                raise V19RunnerError(
                    f"qualification {name} is not its exact writable sandbox mount"
                )
        elif name in {"materialized_manifest", "typed_canary_root"}:
            if row["mount_point"] != path.resolve() or writable:
                raise V19RunnerError(
                    f"qualification {name} is not its exact read-only sandbox mount"
                )
        elif writable:
            raise V19RunnerError(f"qualification sandbox leaves {name} writable")
        evidence[name] = {
            "path": str(path.resolve()),
            "mount_id": row["mount_id"],
            "mount_point": str(row["mount_point"]),
            "options": list(row["options"]),
            "filesystem": row["filesystem"],
            "source": row["source"],
            "writable": writable,
        }
    allowed = {runtime_root.resolve(), report_root.resolve()}
    protected = {manifest_path.resolve(), typed_canary_root.resolve()}
    for row in mounts:
        mount_point = row["mount_point"]
        if not (
            mount_point == root.resolve() or mount_point.is_relative_to(root.resolve())
        ):
            continue
        options = set(row["options"])
        writable = "rw" in options and "ro" not in options
        if writable and any(
            mount_point == base or mount_point.is_relative_to(base)
            for base in protected
        ):
            raise V19RunnerError(
                "qualification sandbox has a writable protected-evidence mount"
            )
        if writable and not any(
            mount_point == base or mount_point.is_relative_to(base) for base in allowed
        ):
            raise V19RunnerError(
                "qualification sandbox has an unexpected writable project mount"
            )
    return {
        "schema_version": QUALIFICATION_MOUNT_SCHEMA,
        "status": "pass",
        "targets": evidence,
        "only_qualification_roots_writable_below_project": True,
    }


def _supervisor_command(root: Path, plan_path: Path, manifest_path: Path) -> list[str]:
    return [
        str(root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYCACHE_PREFIX}",
        str(root / "scripts/supervise_bsim_c10_v19.py"),
        "--project-root",
        str(root),
        "--plan",
        str(plan_path),
        "--manifest",
        str(manifest_path),
        "canaries",
        "--execute",
    ]


def _terminal_recorder_command(
    root: Path,
    plan_path: Path,
    manifest_path: Path,
    runtime_root: Path,
    report_root: Path,
    installed_unit: Path,
) -> list[str]:
    return [
        str(root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYCACHE_PREFIX}",
        str(root / QUALIFICATION_RECORDER),
        "--project-root",
        str(root),
        "--plan",
        str(plan_path),
        "--manifest",
        str(manifest_path),
        "--progress-root",
        str(report_root / "supervisor-progress"),
        "--runtime-evidence",
        str(runtime_root / "qualification-worker-runtime/runtime-evidence.json"),
        "--output",
        str(runtime_root / "qualification-terminal-evidence.json"),
        "--unit",
        QUALIFICATION_UNIT,
        "--unit-fragment",
        str(installed_unit),
    ]


def _qualification_runtime_document(
    *,
    root: Path,
    plan_path: Path,
    manifest_path: Path,
    plan: Mapping[str, object],
    qualification: Mapping[str, object],
    installed_unit: Path = INSTALLED_UNIT,
    proc_cgroup: Path = Path("/proc/self/cgroup"),
    proc_mountinfo: Path = Path("/proc/self/mountinfo"),
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    run_command: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Bind this runner to the reviewed v19 qualification service invocation."""

    outputs = plan.get("outputs")
    if not isinstance(outputs, Mapping):
        raise V19RunnerError("generated v19 plan lacks output authority")
    if outputs.get("runtime_root") != RUNTIME_RELATIVE.as_posix():
        raise V19RunnerError("qualification runtime root differs from v19 authority")
    if outputs.get("report_root") != REPORT_RELATIVE.as_posix():
        raise V19RunnerError("qualification report root differs from v19 authority")
    runtime_root = root / RUNTIME_RELATIVE
    report_root = root / REPORT_RELATIVE
    typed_canary_root = runtime_root / "typed-canary"
    for path, label in (
        (runtime_root, "qualification runtime root"),
        (report_root, "qualification report root"),
        (manifest_path, "qualification materialized manifest"),
        (typed_canary_root, "typed-canary evidence root"),
    ):
        _reject_symlink_components(path, label)
    if qualification.get("qualification_systemd_unit") != QUALIFICATION_UNIT:
        raise V19RunnerError("qualification systemd unit differs from v19 authority")
    reviewed_unit = _sealed_file(
        root,
        qualification,
        "qualification_service_template",
        QUALIFICATION_SERVICE,
    )
    _sealed_file(
        root,
        qualification,
        "qualification_terminal_recorder",
        QUALIFICATION_RECORDER,
    )
    invocation_id = os.environ.get("INVOCATION_ID", "")
    if _INVOCATION_ID.fullmatch(invocation_id) is None:
        raise V19RunnerError(
            "qualification runner lacks the current systemd invocation ID"
        )

    try:
        rows = [
            row
            for row in proc_cgroup.read_text(encoding="utf-8").splitlines()
            if row.startswith("0::")
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise V19RunnerError("qualification cgroup identity is unreadable") from error
    if len(rows) != 1:
        raise V19RunnerError("qualification runner is not in one cgroup-v2 hierarchy")
    cgroup_path = rows[0][3:]
    if (
        not cgroup_path.startswith("/")
        or ".." in Path(cgroup_path).parts
        or Path(cgroup_path).name != QUALIFICATION_UNIT
    ):
        raise V19RunnerError(
            "qualification runner is outside the reviewed systemd unit"
        )
    cgroup_directory = cgroup_root / cgroup_path.lstrip("/")
    _reject_symlink_components(cgroup_directory, "qualification cgroup")
    try:
        cgroup_directory.relative_to(cgroup_root)
    except ValueError as error:
        raise V19RunnerError("qualification cgroup escapes cgroup-v2") from error

    def read_limit(name: str) -> str:
        try:
            value = (cgroup_directory / name).read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as error:
            raise V19RunnerError(f"qualification cgroup lacks {name}") from error
        if not value:
            raise V19RunnerError(f"qualification cgroup {name} is empty")
        return value

    cpu_max = read_limit("cpu.max")
    cpu_parts = cpu_max.split()
    if len(cpu_parts) != 2 or "max" in cpu_parts:
        raise V19RunnerError("qualification cgroup CPU quota is not exact")
    try:
        quota, period = (int(value) for value in cpu_parts)
        memory_high = int(read_limit("memory.high"))
        memory_max = int(read_limit("memory.max"))
        pids_max = int(read_limit("pids.max"))
    except ValueError as error:
        raise V19RunnerError("qualification cgroup limits are not integers") from error
    if quota != period * 4 or period < 1:
        raise V19RunnerError("qualification cgroup is not exactly four CPUs")
    if memory_high != 6 * 1024**3 or memory_max != 8 * 1024**3:
        raise V19RunnerError("qualification cgroup memory differs from 6G/8G")
    if pids_max != 2048:
        raise V19RunnerError("qualification cgroup task limit is not 2048")

    properties = (
        "FragmentPath",
        "DropInPaths",
        "ExecStartPre",
        "ExecStart",
        "ExecStartPost",
        "ExecStopPost",
        "Environment",
        "UnsetEnvironment",
        "ControlGroup",
        "MainPID",
        "InvocationID",
        "ActiveState",
        "SubState",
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
    )
    command = [
        "/usr/bin/systemctl",
        "--user",
        "show",
        QUALIFICATION_UNIT,
        "--no-pager",
        *[f"--property={name}" for name in properties],
    ]
    runner = subprocess.run if run_command is None else run_command
    try:
        result = runner(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=_systemctl_probe_environment(),
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise V19RunnerError(
            "could not inspect the qualification systemd unit"
        ) from error
    if result.returncode != 0:
        raise V19RunnerError("qualification systemd unit inspection failed")
    observed = _parse_systemctl_show_properties(result.stdout, properties)
    raw_fragment = Path(observed["FragmentPath"])
    _reject_symlink_components(raw_fragment, "qualification installed unit")
    fragment = raw_fragment.resolve()
    reviewed_sha256 = str(
        qualification.get("qualification_service_template_sha256", "")
    )
    if (
        raw_fragment != installed_unit
        or raw_fragment.is_symlink()
        or fragment != installed_unit.resolve()
        or not fragment.is_file()
        or _sha256_file(fragment) != reviewed_sha256
        or _sha256_file(reviewed_unit) != reviewed_sha256
        or fragment.read_bytes() != reviewed_unit.read_bytes()
    ):
        raise V19RunnerError(
            "qualification installed unit differs from reviewed authority"
        )
    try:
        main_pid = int(observed["MainPID"])
    except ValueError as error:
        raise V19RunnerError("qualification systemd MainPID is invalid") from error
    if main_pid < 1:
        raise V19RunnerError("qualification systemd MainPID is not live")
    expected_properties = {
        "DropInPaths": "",
        "ControlGroup": cgroup_path,
        "InvocationID": invocation_id,
        "ActiveState": "active",
        "SubState": "running",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
        "ReadWritePaths": f"{runtime_root} {report_root}",
        "ReadOnlyPaths": (
            f"{manifest_path} {typed_canary_root} "
            "/tmp /var/tmp /dev/shm /sys/fs/cgroup"
        ),
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "PrivateUsers": "yes",
        "ProtectKernelTunables": "yes",
        "NoNewPrivileges": "yes",
        "RestrictNamespaces": "yes",
        "LimitCORE": "0",
    }
    if any(observed.get(key) != value for key, value in expected_properties.items()):
        raise V19RunnerError(
            "qualification systemd properties differ from reviewed isolation"
        )
    runtime_private = runtime_root / ".qualification-runtime"
    expected_environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(runtime_private / "tmp"),
        "TMP": str(runtime_private / "tmp"),
        "TEMP": str(runtime_private / "tmp"),
        "HOME": str(runtime_private / "home"),
    }
    try:
        effective_environment = dict(
            entry.split("=", 1) for entry in shlex.split(observed["Environment"])
        )
    except ValueError as error:
        raise V19RunnerError(
            "qualification systemd environment is malformed"
        ) from error
    if effective_environment != expected_environment:
        raise V19RunnerError(
            "qualification systemd environment differs from reviewed isolation"
        )
    if set(shlex.split(observed["UnsetEnvironment"])) != _OUTER_UNSET_ENVIRONMENT:
        raise V19RunnerError(
            "qualification unset environment differs from reviewed isolation"
        )
    expected_pre = [
        f"/usr/bin/install -d -m 0700 {runtime_private / 'tmp'}",
        f"/usr/bin/install -d -m 0700 {runtime_private / 'home'}",
        (
            "/usr/bin/install -d -m 0700 "
            f"{runtime_root / 'qualification-worker-runtime'}"
        ),
    ]
    if _command_argv(observed["ExecStartPre"]) != expected_pre:
        raise V19RunnerError(
            "qualification ExecStartPre differs from reviewed authority"
        )
    expected_start = " ".join(_supervisor_command(root, plan_path, manifest_path))
    if _command_argv(observed["ExecStart"]) != [expected_start]:
        raise V19RunnerError("qualification ExecStart differs from reviewed authority")
    if _command_argv(observed["ExecStartPost"]):
        raise V19RunnerError("qualification unit has an ExecStartPost")
    expected_stop = " ".join(
        _terminal_recorder_command(
            root,
            plan_path,
            manifest_path,
            runtime_root,
            report_root,
            installed_unit,
        )
    )
    if _command_argv(observed["ExecStopPost"]) != [expected_stop]:
        raise V19RunnerError(
            "qualification ExecStopPost differs from reviewed authority"
        )
    if not observed["SystemCallFilter"] or "mount" not in observed["SystemCallFilter"]:
        raise V19RunnerError("qualification unit lacks its mount syscall filter")
    try:
        main_cgroup = (proc_root / str(main_pid) / "cgroup").read_text(encoding="utf-8")
        main_argv = [
            value.decode("utf-8")
            for value in (proc_root / str(main_pid) / "cmdline")
            .read_bytes()
            .split(b"\0")
            if value
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise V19RunnerError(
            "qualification supervisor process identity is unreadable"
        ) from error
    if [row for row in main_cgroup.splitlines() if row.startswith("0::")] != [
        f"0::{cgroup_path}"
    ]:
        raise V19RunnerError("qualification supervisor left the reviewed cgroup")
    expected_process_argv = _supervisor_command(root, plan_path, manifest_path)
    if main_argv != expected_process_argv:
        raise V19RunnerError(
            "qualification supervisor process argv differs from authority"
        )
    plan_reference = _stable_reference(plan_path, relative_to=root)
    manifest_reference = _stable_reference(manifest_path, relative_to=root)
    sandbox = {
        "schema_version": QUALIFICATION_SANDBOX_SCHEMA,
        "status": "pass",
        "unit": QUALIFICATION_UNIT,
        "invocation_id": invocation_id,
        "fragment": _stable_reference(fragment, relative_to=None),
        "reviewed_fragment": _stable_reference(reviewed_unit, relative_to=root),
        "properties": observed,
        "process_argv": main_argv,
        "plan": plan_reference,
        "manifest": manifest_reference,
        "mount_namespace": _qualification_mount_sandbox_document(
            root=root,
            runtime_root=runtime_root,
            report_root=report_root,
            manifest_path=manifest_path,
            typed_canary_root=typed_canary_root,
            mountinfo=proc_mountinfo,
        ),
    }
    core: dict[str, object] = {
        "schema_version": WORKER_RUNTIME_SCHEMA,
        "status": "pass",
        "worker_id": "qualification-v19",
        "worker_ordinal": 1,
        "unit": QUALIFICATION_UNIT,
        "cgroup_path": cgroup_path,
        "invocation_id": invocation_id,
        "limits": {
            "cpu_max": cpu_max,
            "cpu_quota_ratio": 4,
            "memory_high": memory_high,
            "memory_max": memory_max,
            "pids_max": pids_max,
        },
        "sandbox": sandbox,
    }
    return {
        **core,
        "evidence_id": _canonical_sha256(
            {"domain": "fidb-bsim-qualification-runtime-evidence-v1", "evidence": core}
        ),
    }


def _qualification_runtime_evidence(
    *,
    root: Path,
    plan_path: Path,
    manifest_path: Path,
    plan: Mapping[str, object],
    qualification: Mapping[str, object],
) -> tuple[Path, str, dict[str, object]]:
    document = _qualification_runtime_document(
        root=root,
        plan_path=plan_path,
        manifest_path=manifest_path,
        plan=plan,
        qualification=qualification,
    )
    path = root / RUNTIME_EVIDENCE_RELATIVE
    _write_or_reuse_create_only(path, document)
    return path, _sha256_file(path), document


def _capture_command_with_runtime_evidence(
    *,
    command: list[str],
    sealed_runtime: Mapping[str, object],
    evidence_path: Path,
    evidence_sha256: str,
    isolated_python_command: Callable[..., list[str]],
) -> list[str]:
    if len(command) < 2:
        raise ValueError("v19 runner lacks sealed capture runtime")
    if (
        not evidence_path.is_absolute()
        or re.fullmatch(r"[0-9a-f]{64}", evidence_sha256) is None
    ):
        raise ValueError("v19 runner lacks qualification cgroup evidence")
    augmented = [
        *command,
        "--worker-runtime-evidence",
        str(evidence_path),
        "--expected-worker-runtime-sha256",
        evidence_sha256,
    ]
    return isolated_python_command(sealed_runtime, Path(augmented[1]), *augmented[2:])


def _read_regular_file_once(path: Path, label: str) -> bytes:
    """Read one stable regular-file identity without following its final link."""

    _reject_symlink_components(path, label)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise V19RunnerError(f"{label} is unreadable") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise V19RunnerError(f"{label} is not a regular file")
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
        raise V19RunnerError(f"{label} changed while it was read") from error
    identity = lambda value: (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise V19RunnerError(f"{label} changed while it was read")
    return b"".join(chunks)


def _option(argv: Sequence[str], name: str) -> str:
    indexes = [index for index, value in enumerate(argv) if value == name]
    if len(indexes) != 1 or indexes[0] + 1 >= len(argv):
        raise V19RunnerError(f"v19 runner requires one {name}")
    value = argv[indexes[0] + 1]
    if not value or value.startswith("-"):
        raise V19RunnerError(f"v19 runner has an invalid {name}")
    return value


def _project_file(root: Path, spelling: object, label: str) -> Path:
    if not isinstance(spelling, str) or not spelling:
        raise V19RunnerError(f"{label} has no path")
    candidate = Path(spelling)
    path = candidate if candidate.is_absolute() else root / candidate
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise V19RunnerError(f"{label} escapes the project") from error
    current = root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            raise V19RunnerError(f"{label} traverses a symlink")
    if not path.is_file():
        raise V19RunnerError(f"{label} is unavailable: {path}")
    return path.resolve()


def _authenticate(root: Path, plan: Path, manifest: Path) -> dict[str, object]:
    if plan != (root / "bsim/backfill-c10-fresh-v19.toml").resolve():
        raise V19RunnerError("v19 runner uses another generated plan")
    expected_manifest = (
        root / f"var/fidb-bsim/{CAMPAIGN_ID}/materialized-plan.json"
    ).resolve()
    if manifest != expected_manifest:
        raise V19RunnerError("v19 runner uses another materialized manifest")
    manifest_payload = _read_regular_file_once(manifest, "materialized v19 manifest")
    try:
        authority = json.loads(manifest_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise V19RunnerError("materialized v19 manifest is unreadable") from error
    plan_payload = _read_regular_file_once(plan, "generated v19 plan")
    reference = authority.get("plan") if isinstance(authority, dict) else None
    if (
        not isinstance(authority, dict)
        or authority.get("schema_version") != "fidb-bsim-c10-materialized-work-plan/v1"
        or authority.get("state") != "materialized-disarmed"
        or authority.get("campaign_id") != CAMPAIGN_ID
        or not isinstance(reference, dict)
        or reference.get("path") != "bsim/backfill-c10-fresh-v19.toml"
        or reference.get("sha256") != hashlib.sha256(plan_payload).hexdigest()
    ):
        raise V19RunnerError("materialized manifest does not authenticate the plan")
    try:
        document = tomllib.loads(plan_payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise V19RunnerError("generated v19 plan is unreadable") from error
    if document.get("id") != CAMPAIGN_ID:
        raise V19RunnerError("generated v19 plan has another campaign identity")
    return document


def _sealed_file(
    root: Path, section: Mapping[str, object], key: str, expected: str
) -> Path:
    path = _project_file(root, section.get(key), key)
    digest = section.get(f"{key}_sha256")
    if (
        path != (root / expected).resolve()
        or not isinstance(digest, str)
        or len(digest) != 64
        or _sha256_file(path) != digest
    ):
        raise V19RunnerError(f"{key} differs from generated authority")
    return path


def _require_scripts_namespace_anchor_absent(root: Path) -> None:
    for relative in ("scripts.py", "scripts/__init__.py"):
        candidate = root / relative
        if candidate.exists() or candidate.is_symlink():
            raise V19RunnerError(f"scripts namespace anchor must be absent: {relative}")


def _bootstrap_arguments(argv: Sequence[str]) -> tuple[Path, Path, Path, list[str]]:
    values = list(argv)
    if values[:1] == ["--v19-bootstrap-project-root"]:
        if len(values) < 7:
            raise V19RunnerError("v19 capture launcher bootstrap is incomplete")
        root = Path(values[1])
        if values[2] != "--v19-bootstrap-plan":
            raise V19RunnerError("v19 capture launcher lacks its plan")
        plan = Path(values[3])
        if values[4] != "--v19-bootstrap-manifest":
            raise V19RunnerError("v19 capture launcher lacks its manifest")
        manifest = Path(values[5])
        if values[6] != "--":
            raise V19RunnerError("v19 capture launcher lacks its delimiter")
        forwarded = values[7:]
    else:
        root = Path(_option(values, "--project-root"))
        plan = Path(_option(values, "--plan"))
        manifest = Path(_option(values, "--manifest"))
        forwarded = values
    if root != PROJECT_ROOT or root.is_symlink() or not root.is_dir():
        raise V19RunnerError("v19 runner requires the exact project root")
    for path, label in ((plan, "plan"), (manifest, "manifest")):
        if not path.is_absolute():
            path = root / path
        if label == "plan":
            plan = _project_file(root, str(path), "generated v19 plan")
        else:
            manifest = _project_file(root, str(path), "materialized v19 manifest")
    return root, plan, manifest, forwarded


def _bootstrap(argv: Sequence[str]):
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        raise V19RunnerError(
            "v19 runner requires pinned Python with -I -S -B and pycache seal"
        )
    root, plan_path, manifest_path, forwarded = _bootstrap_arguments(argv)
    if Path(sys.executable) != root / ".venv/bin/python":
        raise V19RunnerError("v19 runner uses another Python interpreter")
    plan = _authenticate(root, plan_path, manifest_path)
    execution = plan.get("execution")
    qualification = plan.get("qualification_execution")
    profile = plan.get("profile")
    if not all(
        isinstance(value, dict) for value in (execution, qualification, profile)
    ):
        raise V19RunnerError("generated v19 plan lacks execution authority")
    assert isinstance(execution, dict)
    assert isinstance(qualification, dict)
    assert isinstance(profile, dict)
    self_path = _sealed_file(
        root, qualification, "work_runner", "scripts/bsim_c10_work_v19.py"
    )
    if self_path != Path(__file__).resolve():
        raise V19RunnerError("running v19 work runner differs from its plan")
    legacy_path = _sealed_file(
        root, qualification, "legacy_work_runner", "scripts/bsim_c10_work.py"
    )
    supervisor_bootstrap = _sealed_file(
        root,
        qualification,
        "campaign_supervisor",
        "scripts/supervise_bsim_c10_v19.py",
    )
    launcher = _sealed_file(
        root, execution, "isolated_cli_launcher", "scripts/bsim_isolated_cli.py"
    )
    if (
        _sealed_file(
            root,
            qualification,
            "campaign_supervisor",
            "scripts/supervise_bsim_c10_v19.py",
        )
        != supervisor_bootstrap
    ):
        raise V19RunnerError("qualification supervisor changed before import")
    specification = importlib.util.spec_from_file_location(
        "_fidb_bsim_supervisor_bootstrap", supervisor_bootstrap
    )
    if specification is None or specification.loader is None:
        raise V19RunnerError("could not load sealed qualification bootstrap")
    bootstrap = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(bootstrap)
    bootstrap._reduce_environment()
    isolated = bootstrap._load_isolated_launcher(launcher)
    source_root = root / "src"
    site_packages = root / ".venv/lib/python3.14/site-packages"
    isolated._seal_import_path(source_root, site_packages)
    roots = {
        "python_stdlib_manifest": Path("/usr/lib/python3.14"),
        "python_project_source_manifest": source_root,
        "python_site_packages_manifest": site_packages,
    }
    for (
        prefix,
        schema,
        _spelling,
        excluded_paths,
        excluded_names,
    ) in isolated._SEALED_TREE_AUTHORITIES:
        isolated._verify_tree_authority(
            project_root=root,
            profile=profile,
            prefix=prefix,
            schema=schema,
            root=roots[prefix],
            excluded_paths=excluded_paths,
            excluded_directory_names=excluded_names,
        )
    isolated._verify_source_revision(root, profile)
    _require_scripts_namespace_anchor_absent(root)
    sys.path.append(str(root))
    return (
        root,
        plan_path,
        manifest_path,
        plan,
        profile,
        qualification,
        legacy_path,
        forwarded,
    )


def _install_adapter(
    *,
    root: Path,
    plan_path: Path,
    manifest_path: Path,
    plan: Mapping[str, object],
    profile: Mapping[str, object],
    qualification: Mapping[str, object],
    legacy_path: Path,
):
    if (
        _sealed_file(
            root,
            qualification,
            "work_runner",
            "scripts/bsim_c10_work_v19.py",
        )
        != Path(__file__).resolve()
        or _sealed_file(
            root,
            qualification,
            "legacy_work_runner",
            "scripts/bsim_c10_work.py",
        )
        != legacy_path
    ):
        raise V19RunnerError("qualification runners changed before import")
    legacy = importlib.import_module("scripts.bsim_c10_work")
    if Path(legacy.__file__).resolve() != legacy_path:
        raise V19RunnerError("historical work runner imported from another path")
    original_load_toml = legacy._load_toml
    original_load_context = legacy.load_context
    original_capture_command = legacy.capture_command
    original_spawn = legacy._spawn_capture
    original_verify = legacy.verify_capture_output

    from fidb_poc.bsim_runtime import (
        BSimRuntimeError,
        isolated_python_command,
        minimal_runtime_environment,
        validate_runtime_identity,
    )

    def compatible_load_toml(path: Path, label: str):
        value = original_load_toml(path, label)
        if path.resolve() == plan_path:
            value = dict(value)
            section = dict(value["qualification_execution"])
            section["work_runner"] = section["legacy_work_runner"]
            section["work_runner_sha256"] = section["legacy_work_runner_sha256"]
            value["qualification_execution"] = section
        return value

    def load_context(**kwargs):
        previous = legacy._load_toml
        legacy._load_toml = compatible_load_toml
        try:
            context = original_load_context(**kwargs)
        finally:
            legacy._load_toml = previous
        try:
            runtime = validate_runtime_identity(root, plan)
        except BSimRuntimeError as error:
            raise ValueError(str(error)) from error
        object.__setattr__(context, "v19_runtime_identity", runtime)
        evidence_path, evidence_sha256, evidence = _qualification_runtime_evidence(
            root=root,
            plan_path=plan_path,
            manifest_path=manifest_path,
            plan=plan,
            qualification=qualification,
        )
        object.__setattr__(
            context, "v19_qualification_runtime_evidence_path", evidence_path
        )
        object.__setattr__(
            context, "v19_qualification_runtime_evidence_sha256", evidence_sha256
        )
        object.__setattr__(context, "v19_qualification_runtime_evidence", evidence)
        return context

    def capture_command(context, item, output):
        command = original_capture_command(context, item, output)
        runtime = getattr(context, "v19_runtime_identity", None)
        sealed = runtime.get("sealed_runtime") if isinstance(runtime, Mapping) else None
        if not isinstance(sealed, Mapping) or len(command) < 2:
            raise ValueError("v19 runner lacks sealed capture runtime")
        evidence_path = getattr(
            context, "v19_qualification_runtime_evidence_path", None
        )
        evidence_sha256 = getattr(
            context, "v19_qualification_runtime_evidence_sha256", ""
        )
        if not isinstance(evidence_path, Path):
            raise ValueError("v19 runner lacks qualification cgroup evidence")
        return _capture_command_with_runtime_evidence(
            command=command,
            sealed_runtime=sealed,
            evidence_path=evidence_path,
            evidence_sha256=evidence_sha256,
            isolated_python_command=isolated_python_command,
        )

    def rehash(context) -> Mapping[str, object]:
        if (
            _sha256_file(context.plan_path) != context.plan_sha256
            or _sha256_file(context.manifest_path) != context.manifest_sha256
            or _sha256_file(context.dispatch_path) != context.dispatch_sha256
        ):
            raise ValueError("v19 qualification authority changed before capture")
        for key in (
            "work_runner",
            "legacy_work_runner",
            "hardware_worker_resolver",
            "capture_driver",
            "capture_support_driver",
            "sealed_import_driver",
            "program_inventory_exporter",
            "qualification_service_template",
            "qualification_terminal_recorder",
        ):
            _sealed_file(root, qualification, key, str(qualification[key]))
        try:
            refreshed = validate_runtime_identity(root, plan)
        except BSimRuntimeError as error:
            raise ValueError(str(error)) from error
        if refreshed != getattr(context, "v19_runtime_identity", None):
            raise ValueError("v19 qualification runtime changed before capture")
        evidence_path = getattr(
            context, "v19_qualification_runtime_evidence_path", None
        )
        evidence_sha256 = getattr(
            context, "v19_qualification_runtime_evidence_sha256", ""
        )
        evidence = getattr(context, "v19_qualification_runtime_evidence", None)
        if (
            not isinstance(evidence_path, Path)
            or evidence_path != root / RUNTIME_EVIDENCE_RELATIVE
            or not evidence_path.is_file()
            or evidence_path.is_symlink()
            or _sha256_file(evidence_path) != evidence_sha256
        ):
            raise ValueError("v19 qualification runtime evidence changed")
        _reject_symlink_components(evidence_path, "v19 qualification runtime evidence")
        try:
            retained = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError(
                "v19 qualification runtime evidence is unreadable"
            ) from error
        invocation_id = os.environ.get("INVOCATION_ID", "")
        if (
            retained != evidence
            or not isinstance(retained, dict)
            or retained.get("schema_version") != WORKER_RUNTIME_SCHEMA
            or retained.get("status") != "pass"
            or retained.get("invocation_id") != invocation_id
            or _INVOCATION_ID.fullmatch(invocation_id) is None
        ):
            raise ValueError(
                "v19 qualification runtime evidence belongs to another invocation"
            )
        return refreshed

    def spawn(context, job, ordinal, **kwargs):
        runtime = rehash(context)
        sealed = runtime.get("sealed_runtime")
        if not isinstance(sealed, Mapping):
            raise ValueError("v19 qualification runtime identity is incomplete")
        private = context.chunk_output / ".capture-runtime" / f"{ordinal:04d}"
        environment = minimal_runtime_environment(
            profile, private / "home", temp_root=private / "tmp"
        )
        invocation_id = os.environ.get("INVOCATION_ID", "")
        if _INVOCATION_ID.fullmatch(invocation_id) is None:
            raise ValueError("v19 capture launcher lost its systemd invocation ID")
        environment["INVOCATION_ID"] = invocation_id
        process_factory = kwargs["process_factory"]

        def isolated_factory(command, **options):
            options["env"] = environment
            if len(command) >= 2 and Path(command[1]).resolve() == legacy_path:
                forwarded = [
                    "--v19-bootstrap-project-root",
                    str(root),
                    "--v19-bootstrap-plan",
                    str(plan_path),
                    "--v19-bootstrap-manifest",
                    str(manifest_path),
                    "--",
                    *command[2:],
                ]
                command = isolated_python_command(
                    sealed, Path(__file__).resolve(), *forwarded
                )
            return process_factory(command, **options)

        kwargs["process_factory"] = isolated_factory
        return original_spawn(context, job, ordinal, **kwargs)

    def verify_capture_output(**kwargs):
        output = Path(kwargs["output"])
        kwargs.setdefault("scratch_root", output / "work/verification-tmp")
        return original_verify(**kwargs)

    legacy.load_context = load_context
    legacy.capture_command = capture_command
    legacy._spawn_capture = spawn
    legacy.verify_capture_output = verify_capture_output
    return legacy


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        (
            root,
            plan_path,
            manifest_path,
            plan,
            profile,
            qualification,
            legacy_path,
            forwarded,
        ) = _bootstrap(arguments)
        legacy = _install_adapter(
            root=root,
            plan_path=plan_path,
            manifest_path=manifest_path,
            plan=plan,
            profile=profile,
            qualification=qualification,
            legacy_path=legacy_path,
        )
        previous = sys.argv
        sys.argv = [str(Path(__file__).resolve()), *forwarded]
        try:
            return legacy.main()
        finally:
            sys.argv = previous
    except (OSError, V19RunnerError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
