#!/usr/bin/env python3
"""Start the BSim queue CLI from an explicit, isolated Python import path.

The systemd worker units invoke this file with the plan-pinned virtualenv
interpreter and ``-I -S -B``.  Keep this module standard-library-only: its job
is to remove ambient process state before any :mod:`fidb_poc` module or
third-party package can be imported.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
from typing import Mapping, Sequence

_FIXED_PATH = "/usr/bin:/bin"
_PYTHON_STDLIB = Path("/usr/lib/python3.14")
_PYTHON_LIB_DYNLOAD = _PYTHON_STDLIB / "lib-dynload"
_PYTHON_REQUIRED_ABSENT_PATH = Path("/usr/lib/python314.zip")
_PYTHON_PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
_MANIFEST_ALGORITHM = (
    "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
)
_MANIFEST_PATH_SPELLING = "dot-slash-prefixed-posix-relative-paths"
_MANIFEST_STATE = "materialized-and-sha256-verified"
_SEALED_TREE_AUTHORITIES = (
    (
        "python_stdlib_manifest",
        "fidb-python-stdlib-regular-file-sha256sum-manifest/v1",
        "/usr/lib/python3.14",
        ("./site-packages",),
        (),
    ),
    (
        "python_project_source_manifest",
        "fidb-python-project-source-regular-file-sha256sum-manifest/v1",
        "src",
        (),
        ("__pycache__",),
    ),
    (
        "python_site_packages_manifest",
        "fidb-python-site-packages-regular-file-sha256sum-manifest/v1",
        ".venv/lib/python3.14/site-packages",
        (),
        (),
    ),
)
_PRESERVED_ENVIRONMENT = frozenset(
    {
        # systemd/journald correlation. User-manager bus variables are
        # reconstructed from the kernel-reported UID below.
        "HOME",
        "INVOCATION_ID",
        "JOURNAL_STREAM",
        "TEMP",
        "TMP",
        "TMPDIR",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "FIDB_BSIM_QUEUE",
        "FIDB_BSIM_STATE",
        "FIDB_BSIM_WORKER_ALLOCATION",
        "FIDB_BSIM_CHUNK_ID",
    }
)
_FIXED_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": _FIXED_PATH,
    "TZ": "UTC",
}
_BSIM_QUEUE_COMMANDS = frozenset(
    {
        "sync",
        "arm",
        "status",
        "events",
        "pause",
        "resume",
        "reconfigure-runtime",
        "disarm-for-recovery",
        "requeue-failed",
        "requeue-interrupted",
        "requeue-interrupted-set",
        "recover-expired",
        "quarantine-pathological",
        "preflight",
        "resolve-preflight",
        "sequence",
        "doctor",
        "start-block",
        "run",
        "typed-canary",
    }
)
_COMMANDS_REQUIRING_QUEUE = frozenset(
    {
        "sync",
        "arm",
        "reconfigure-runtime",
        "disarm-for-recovery",
        "preflight",
        "start-block",
        "sequence",
        "run",
        "typed-canary",
    }
)


class IsolatedLauncherError(ValueError):
    """The outer BSim CLI was not launched through its sealed boundary."""


def _absolute_directory(value: str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise IsolatedLauncherError(f"{label} is unavailable or unsafe: {value}")
    return path.resolve()


def _arguments(
    argv: Sequence[str],
) -> tuple[Path, Path, Path, Path | None, list[str]]:
    values = list(argv)
    expected = ("--project-root", "--source-root", "--site-packages")
    parsed: dict[str, str] = {}
    for option in expected:
        if len(values) < 2 or values[0] != option or not values[1]:
            raise IsolatedLauncherError(
                "usage: bsim_isolated_cli.py --project-root ROOT "
                "--source-root ROOT/src --site-packages ROOT/.venv/... "
                "-- bsim-queue {run,typed-canary} ..."
            )
        parsed[option] = values[1]
        del values[:2]
    authority_queue: Path | None = None
    if values[:1] == ["--authority-queue"]:
        if len(values) < 2 or not values[1]:
            raise IsolatedLauncherError(
                "isolated BSim launcher lacks an authority queue"
            )
        authority_queue = Path(values[1])
        del values[:2]
    if not values or values.pop(0) != "--":
        raise IsolatedLauncherError("isolated BSim launcher lacks '--'")
    if (
        len(values) < 2
        or values[0] != "bsim-queue"
        or values[1] not in _BSIM_QUEUE_COMMANDS
    ):
        raise IsolatedLauncherError(
            "isolated BSim launcher only permits supported bsim-queue commands"
        )

    project_root = _absolute_directory(parsed["--project-root"], "project root")
    source_root = _absolute_directory(parsed["--source-root"], "source root")
    site_packages = _absolute_directory(parsed["--site-packages"], "site-packages root")
    if source_root != (project_root / "src").resolve():
        raise IsolatedLauncherError("source root is not the project's exact src path")
    expected_site = project_root / ".venv/lib/python3.14/site-packages"
    if site_packages != expected_site.resolve():
        raise IsolatedLauncherError(
            "site-packages root is not the project's exact pinned path"
        )
    expected_python = project_root / ".venv/bin/python"
    if Path(sys.executable) != expected_python:
        raise IsolatedLauncherError(
            "isolated BSim launcher is not using the project virtualenv Python"
        )
    if authority_queue is not None:
        if not authority_queue.is_absolute():
            authority_queue = project_root / authority_queue
        authority_queue = authority_queue.resolve()
    return project_root, source_root, site_packages, authority_queue, values


def _trusted_user_bus_environment() -> dict[str, str]:
    """Derive the user-manager bus without trusting an EnvironmentFile."""

    uid = os.getuid()
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise IsolatedLauncherError("could not derive the sealed user-manager UID")
    runtime = f"/run/user/{uid}"
    return {
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
    }


def _seal_process_environment() -> dict[str, str]:
    """Replace the inherited environment with the documented minimal set."""

    retained = {
        name: value
        for name, value in os.environ.items()
        if name in _PRESERVED_ENVIRONMENT and value
    }
    retained.update(_FIXED_ENVIRONMENT)
    retained.update(_trusted_user_bus_environment())
    os.environ.clear()
    os.environ.update(retained)
    return retained


def _service_option(command: Sequence[str], option: str) -> str:
    values = list(command)
    if values.count(option) != 1:
        raise IsolatedLauncherError(f"sealed service command lacks exact {option}")
    index = values.index(option)
    if index + 1 >= len(values) or not values[index + 1]:
        raise IsolatedLauncherError(f"sealed service command lacks {option} value")
    return values[index + 1]


def _validate_service_environment(project_root: Path, command: Sequence[str]) -> None:
    """Reject EnvironmentFile overrides before importing application code."""

    subcommand = command[1]
    service_execution = (subcommand == "run" and "--help" not in command) or (
        subcommand == "typed-canary" and "--execute" in command
    )
    if not service_execution:
        return
    for name, expected in _trusted_user_bus_environment().items():
        if os.environ.get(name) != expected:
            raise IsolatedLauncherError(
                f"sealed service environment overrides fixed {name}"
            )
    for name, expected in _FIXED_ENVIRONMENT.items():
        if os.environ.get(name) != expected:
            raise IsolatedLauncherError(
                f"sealed service environment overrides fixed {name}"
            )
    runtime_root = project_root / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v47"
    if subcommand == "run":
        ordinal = _service_option(command, "--worker-ordinal")
        if not ordinal.isdecimal() or int(ordinal) < 1:
            raise IsolatedLauncherError("sealed worker ordinal is invalid")
        environment_root = runtime_root / "worker-runtime" / f"worker-{ordinal}"
        dynamic = {
            "FIDB_BSIM_QUEUE": _service_option(command, "--queue"),
            "FIDB_BSIM_STATE": _service_option(command, "--state"),
            "FIDB_BSIM_WORKER_ALLOCATION": _service_option(
                command, "--worker-allocation"
            ),
            "FIDB_BSIM_CHUNK_ID": _service_option(command, "--chunk-id"),
        }
        for name, expected in dynamic.items():
            if os.environ.get(name) != expected:
                raise IsolatedLauncherError(
                    f"sealed worker EnvironmentFile binding differs for {name}"
                )
    else:
        environment_root = runtime_root / "typed-canary"
    expected_environment = {
        "TMPDIR": str(environment_root / "tmp"),
        "TMP": str(environment_root / "tmp"),
        "TEMP": str(environment_root / "tmp"),
        "HOME": str(environment_root / "home"),
        "XDG_CACHE_HOME": str(environment_root / "xdg-cache"),
        "XDG_CONFIG_HOME": str(environment_root / "xdg-config"),
        "XDG_DATA_HOME": str(environment_root / "xdg-data"),
    }
    for name, expected in expected_environment.items():
        if os.environ.get(name) != expected:
            raise IsolatedLauncherError(
                f"sealed service environment overrides fixed {name}"
            )


def _seal_import_path(source_root: Path, site_packages: Path) -> None:
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != _PYTHON_PYCACHE_PREFIX
    ):
        raise IsolatedLauncherError(
            "isolated BSim launcher requires -I -S -B and the sealed pycache prefix"
        )
    pycache_prefix = Path(_PYTHON_PYCACHE_PREFIX)
    if pycache_prefix.exists() or pycache_prefix.is_symlink():
        raise IsolatedLauncherError("sealed Python pycache prefix is no longer absent")
    observed = []
    for spelling in sys.path:
        if not spelling:
            raise IsolatedLauncherError(
                "isolated Python retained the current directory"
            )
        path = Path(spelling)
        if not path.is_absolute():
            raise IsolatedLauncherError(
                "isolated Python retained a relative import path"
            )
        observed.append(str(path.resolve()))
    expected_observed = [
        str(_PYTHON_REQUIRED_ABSENT_PATH),
        str(_PYTHON_STDLIB),
        str(_PYTHON_LIB_DYNLOAD),
    ]
    if observed != expected_observed:
        raise IsolatedLauncherError(
            "isolated Python retained an unexpected standard-library path"
        )
    if (
        _PYTHON_REQUIRED_ABSENT_PATH.exists()
        or _PYTHON_REQUIRED_ABSENT_PATH.is_symlink()
    ):
        raise IsolatedLauncherError(
            "the required-absent Python zip import path now exists"
        )
    if any(
        path.is_symlink() or not path.is_dir()
        for path in (_PYTHON_STDLIB, _PYTHON_LIB_DYNLOAD)
    ):
        raise IsolatedLauncherError("Python standard-library path is unsafe")
    # Keep the sealed standard library ahead of application and third-party
    # paths.  Otherwise a later-added ``src/json.py`` or site package could
    # replace a standard-library module after this launcher has returned.
    sys.path[:] = [
        str(_PYTHON_STDLIB),
        str(_PYTHON_LIB_DYNLOAD),
        str(source_root),
        str(site_packages),
    ]


def _sha256_file(path: Path) -> str:
    # Imported only after the inherited environment and import path have been
    # reduced.  ``hashlib`` may load the libcrypto mapping later proven by the
    # complete runtime validator before the worker may claim work.
    import hashlib

    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise IsolatedLauncherError(f"sealed file is unreadable: {path}") from error
    return digest.hexdigest()


def _read_regular_file_once(path: Path, label: str) -> bytes:
    """Read one stable regular-file identity without following its final link."""

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise IsolatedLauncherError(f"{label} is unreadable") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise IsolatedLauncherError(f"{label} is not a regular file")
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
        raise IsolatedLauncherError(f"{label} changed while it was read") from error
    identity = lambda value: (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise IsolatedLauncherError(f"{label} changed while it was read")
    return b"".join(chunks)


def _project_file(project_root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise IsolatedLauncherError(f"{label} is not a safe project path")
    spelling = Path(value)
    path = spelling if spelling.is_absolute() else project_root / spelling
    try:
        relative = path.relative_to(project_root)
    except ValueError as error:
        raise IsolatedLauncherError(f"{label} escapes the project") from error
    current = project_root
    for part in relative.parts:
        if part in {"", ".", ".."}:
            raise IsolatedLauncherError(f"{label} is not a safe project path")
        current /= part
        if current.is_symlink():
            raise IsolatedLauncherError(f"{label} traverses a symlink")
    if not path.is_file():
        raise IsolatedLauncherError(f"{label} is unavailable: {path}")
    return path


def _manifest_payload(
    root: Path,
    *,
    excluded_paths: tuple[str, ...],
    excluded_directory_names: tuple[str, ...],
) -> bytes:
    """Reproduce the v12 reject-all-symlinks tree manifest."""

    if root.is_symlink() or not root.is_dir():
        raise IsolatedLauncherError(f"sealed tree root is unavailable: {root}")
    exclusions = frozenset(excluded_paths)
    excluded_names = frozenset(excluded_directory_names)
    observed_exclusions: set[str] = set()
    rows: list[tuple[bytes, str]] = []

    def visit(directory: Path, prefix: tuple[str, ...]) -> None:
        try:
            entries = sorted(
                os.scandir(directory), key=lambda entry: os.fsencode(entry.name)
            )
        except OSError as error:
            raise IsolatedLauncherError(
                f"sealed tree directory is unreadable: {directory}"
            ) from error
        for entry in entries:
            path = Path(entry.path)
            parts = (*prefix, entry.name)
            logical = "./" + "/".join(parts)
            if entry.name in excluded_names:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    raise IsolatedLauncherError(
                        f"sealed tree named exclusion is unsafe: {path}"
                    )
                continue
            if logical in exclusions:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    raise IsolatedLauncherError(
                        f"sealed tree exclusion is unsafe: {path}"
                    )
                observed_exclusions.add(logical)
                continue
            try:
                if entry.is_symlink():
                    raise IsolatedLauncherError(
                        f"sealed tree contains a symlink: {path}"
                    )
                if entry.is_dir(follow_symlinks=False):
                    visit(path, parts)
                elif entry.is_file(follow_symlinks=False):
                    encoded = logical.encode("utf-8")
                    if b"\n" in encoded or b"\r" in encoded:
                        raise IsolatedLauncherError(
                            "sealed tree path contains a line separator"
                        )
                    rows.append((encoded, _sha256_file(path)))
                else:
                    raise IsolatedLauncherError(
                        f"sealed tree contains a special entry: {path}"
                    )
            except OSError as error:
                raise IsolatedLauncherError(
                    f"sealed tree entry is unreadable: {path}"
                ) from error

    visit(root, ())
    if observed_exclusions != exclusions:
        raise IsolatedLauncherError("sealed tree lacks a required exclusion")
    if not rows:
        raise IsolatedLauncherError("sealed tree has no regular files")
    rows.sort(key=lambda row: row[0])
    return b"".join(
        digest.encode("ascii") + b"  " + relative + b"\n" for relative, digest in rows
    )


def _command_option(command: Sequence[str], name: str) -> str:
    positions = [index for index, value in enumerate(command) if value == name]
    if len(positions) != 1 or positions[0] + 1 >= len(command):
        raise IsolatedLauncherError(f"isolated BSim command requires one {name}")
    value = command[positions[0] + 1]
    if not value or value.startswith("-"):
        raise IsolatedLauncherError(f"isolated BSim command has an invalid {name}")
    return value


def _optional_command_option(command: Sequence[str], name: str) -> str | None:
    positions = [index for index, value in enumerate(command) if value == name]
    if not positions:
        return None
    if len(positions) != 1 or positions[0] + 1 >= len(command):
        raise IsolatedLauncherError(f"isolated BSim command has an invalid {name}")
    value = command[positions[0] + 1]
    if not value or value.startswith("-"):
        raise IsolatedLauncherError(f"isolated BSim command has an invalid {name}")
    return value


def _verify_tree_authority(
    *,
    project_root: Path,
    profile: Mapping[str, object],
    prefix: str,
    schema: str,
    root: Path,
    excluded_paths: tuple[str, ...],
    excluded_directory_names: tuple[str, ...],
) -> None:
    if (
        profile.get(f"{prefix}_schema") != schema
        or profile.get(f"{prefix}_algorithm") != _MANIFEST_ALGORITHM
        or profile.get(f"{prefix}_path_spelling") != _MANIFEST_PATH_SPELLING
        or profile.get(f"{prefix}_symlink_policy")
        != "reject-all-symlinks-and-special-files"
        or profile.get(f"{prefix}_state") != _MANIFEST_STATE
        or (
            excluded_paths
            and profile.get(f"{prefix}_excluded_paths") != list(excluded_paths)
        )
        or (not excluded_paths and f"{prefix}_excluded_paths" in profile)
        or (
            excluded_directory_names
            and profile.get(f"{prefix}_excluded_directory_names")
            != list(excluded_directory_names)
        )
        or (
            not excluded_directory_names
            and f"{prefix}_excluded_directory_names" in profile
        )
    ):
        raise IsolatedLauncherError(f"{prefix} contract differs from v12")
    expected = profile.get(f"{prefix}_sha256")
    if (
        not isinstance(expected, str)
        or len(expected) != 64
        or any(character not in "0123456789abcdef" for character in expected)
    ):
        raise IsolatedLauncherError(f"{prefix} digest is malformed")
    authority = _project_file(
        project_root,
        profile.get(f"{prefix}_object_key"),
        f"{prefix} CAS object",
    )
    payload = _manifest_payload(
        root,
        excluded_paths=excluded_paths,
        excluded_directory_names=excluded_directory_names,
    )
    import hashlib

    try:
        authority_payload = authority.read_bytes()
    except OSError as error:
        raise IsolatedLauncherError(f"{prefix} CAS object is unreadable") from error
    if (
        hashlib.sha256(payload).hexdigest() != expected
        or _sha256_file(authority) != expected
        or authority_payload != payload
    ):
        raise IsolatedLauncherError(f"{prefix} tree or CAS object changed")


def _verify_source_revision(project_root: Path, profile: Mapping[str, object]) -> None:
    executable = Path("/usr/bin/git")
    if (
        profile.get("source_revision_executable") != str(executable)
        or executable.is_symlink()
        or not executable.is_file()
        or _sha256_file(executable) != profile.get("source_revision_executable_sha256")
    ):
        raise IsolatedLauncherError("source-revision executable identity changed")
    environment = {
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "HOME": "/dev/null",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": _FIXED_PATH,
        "TZ": "UTC",
    }

    def revision(specification: str) -> str:
        import subprocess

        try:
            result = subprocess.run(
                [
                    str(executable),
                    "-c",
                    "core.excludesFile=/dev/null",
                    "-C",
                    str(project_root),
                    "rev-parse",
                    "--verify",
                    specification,
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                env=environment,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise IsolatedLauncherError(
                "could not resolve the committed source authority"
            ) from error
        value = result.stdout.strip()
        if len(value) not in {40, 64} or any(
            character not in "0123456789abcdef" for character in value
        ):
            raise IsolatedLauncherError("Git returned a malformed source revision")
        return value

    if revision("HEAD^{commit}") != profile.get("source_git_commit"):
        raise IsolatedLauncherError("generated plan source commit differs from HEAD")
    if revision("HEAD:src") != profile.get("source_git_tree"):
        raise IsolatedLauncherError("generated plan source tree differs from HEAD:src")


def _bootstrap_profile(
    project_root: Path,
    source_root: Path,
    site_packages: Path,
    command: Sequence[str],
    authority_queue: Path | None = None,
) -> Mapping[str, object]:
    """Rehash importable bytes before importing any application module."""

    import json
    import hashlib
    import tomllib

    command_queue_value = _optional_command_option(command, "--queue")
    command_queue = None
    if command_queue_value is not None:
        command_queue = Path(command_queue_value)
        if not command_queue.is_absolute():
            command_queue = project_root / command_queue
        command_queue = command_queue.resolve()
    if command[1] in _COMMANDS_REQUIRING_QUEUE and command_queue is None:
        raise IsolatedLauncherError(
            "isolated BSim command requires an explicit --queue"
        )
    if authority_queue is not None and command_queue is not None:
        if authority_queue.resolve() != command_queue:
            raise IsolatedLauncherError(
                "launcher and BSim command select different authority queues"
            )
    queue_path = command_queue or authority_queue
    if queue_path is None:
        raise IsolatedLauncherError(
            "queue-free BSim commands require --authority-queue before '--'"
        )
    allowed_queues = {
        "disarmed": project_root / "bsim/backfill-c10-fresh-v47.queue.toml",
        "armed": project_root / "bsim/backfill-c10-fresh-v47.armed.queue.toml",
        "typed": project_root / "bsim/backfill-c10-fresh-v47.typed-canary.queue.toml",
    }
    matches = [name for name, path in allowed_queues.items() if queue_path == path]
    if len(matches) != 1 or queue_path.is_symlink():
        raise IsolatedLauncherError("isolated BSim command selects an unreviewed queue")
    queue_kind = matches[0]
    if command[1] == "run" and queue_kind != "armed":
        raise IsolatedLauncherError(
            "worker execution requires the exact armed v47 queue"
        )
    if command[1] == "typed-canary" and queue_kind != "typed":
        raise IsolatedLauncherError("typed canary requires its exact isolated queue")
    if command[1] != "typed-canary" and queue_kind == "typed":
        raise IsolatedLauncherError(
            "typed-canary authority cannot control another command"
        )
    queue_path = _project_file(project_root, str(queue_path), "v47 queue")
    queue_payload = _read_regular_file_once(queue_path, "v47 queue")
    try:
        queue = tomllib.loads(queue_payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise IsolatedLauncherError("v47 queue is unreadable") from error
    batches = queue.get("batch")
    if (
        queue.get("schema_version") != "fidb-queue/v1"
        or not isinstance(batches, list)
        or not batches
    ):
        raise IsolatedLauncherError("v47 queue has an unsupported structure")
    plan_pins: set[tuple[str, str]] = set()
    for batch in batches:
        if not isinstance(batch, dict):
            raise IsolatedLauncherError("v47 queue batch is malformed")
        plan_value = batch.get("plan")
        plan_sha256 = batch.get("plan_sha256")
        if not isinstance(plan_value, str) or not isinstance(plan_sha256, str):
            raise IsolatedLauncherError("v47 queue plan pin is malformed")
        plan_pins.add((plan_value, plan_sha256))
    if len(plan_pins) != 1:
        raise IsolatedLauncherError("v47 queue does not pin one generated plan")
    plan_manifest_value, plan_manifest_sha256 = plan_pins.pop()
    if not isinstance(plan_manifest_sha256, str):
        raise IsolatedLauncherError("v47 queue plan digest is malformed")
    plan_manifest_path = _project_file(
        project_root, plan_manifest_value, "materialized v47 plan"
    )
    plan_manifest_payload = _read_regular_file_once(
        plan_manifest_path, "materialized v47 plan"
    )
    if hashlib.sha256(plan_manifest_payload).hexdigest() != plan_manifest_sha256:
        raise IsolatedLauncherError("materialized v47 plan differs from the queue")
    try:
        plan_manifest = json.loads(plan_manifest_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise IsolatedLauncherError("materialized v47 plan is unreadable") from error
    if (
        not isinstance(plan_manifest, dict)
        or plan_manifest.get("schema_version")
        != "fidb-bsim-c10-materialized-work-plan/v1"
        or not isinstance(plan_manifest.get("plan"), dict)
    ):
        raise IsolatedLauncherError("materialized v47 plan has an unsupported schema")
    generated_reference = plan_manifest["plan"]
    generated_plan = _project_file(
        project_root, generated_reference.get("path"), "generated v47 plan"
    )
    generated_plan_payload = _read_regular_file_once(
        generated_plan, "generated v47 plan"
    )
    if hashlib.sha256(generated_plan_payload).hexdigest() != generated_reference.get(
        "sha256"
    ):
        raise IsolatedLauncherError("generated v47 plan differs from its manifest")
    try:
        plan = tomllib.loads(generated_plan_payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise IsolatedLauncherError("generated v47 plan is unreadable") from error
    profile = plan.get("profile")
    execution = plan.get("execution")
    if (
        plan.get("schema_version") != "fidb-bsim-backfill-plan/v2"
        or not isinstance(profile, dict)
        or not isinstance(execution, dict)
    ):
        raise IsolatedLauncherError("generated v47 plan has an unsupported schema")
    if (
        profile.get("python_stdlib_root") != str(_PYTHON_STDLIB)
        or profile.get("python_project_source") != "src"
        or profile.get("python_site_packages") != ".venv/lib/python3.14/site-packages"
    ):
        raise IsolatedLauncherError("generated plan selects another Python import tree")
    for key in ("source_git_commit", "source_git_tree"):
        value = profile.get(key)
        if (
            not isinstance(value, str)
            or len(value) not in {40, 64}
            or any(character not in "0123456789abcdef" for character in value)
        ):
            raise IsolatedLauncherError(
                "generated plan lacks its committed source revision authority"
            )
    roots = {
        "python_stdlib_manifest": _PYTHON_STDLIB,
        "python_project_source_manifest": source_root,
        "python_site_packages_manifest": site_packages,
    }
    for (
        prefix,
        schema,
        _spelling,
        excluded_paths,
        excluded_names,
    ) in _SEALED_TREE_AUTHORITIES:
        _verify_tree_authority(
            project_root=project_root,
            profile=profile,
            prefix=prefix,
            schema=schema,
            root=roots[prefix],
            excluded_paths=excluded_paths,
            excluded_directory_names=excluded_names,
        )
    _verify_source_revision(project_root, profile)
    launcher_path = _project_file(
        project_root, execution.get("isolated_cli_launcher"), "isolated launcher"
    )
    if launcher_path != Path(__file__).resolve() or _sha256_file(
        launcher_path
    ) != execution.get("isolated_cli_launcher_sha256"):
        raise IsolatedLauncherError("isolated launcher differs from the generated plan")
    return profile


def main(argv: Sequence[str] | None = None) -> int:
    try:
        project_root, source_root, site_packages, authority_queue, command = _arguments(
            sys.argv[1:] if argv is None else argv
        )
        _validate_service_environment(project_root, command)
        _seal_process_environment()
        _seal_import_path(source_root, site_packages)
        _bootstrap_profile(
            project_root,
            source_root,
            site_packages,
            command,
            authority_queue,
        )
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)

        from fidb_poc.bsim_queue_cli import _register_isolated_entry
        from fidb_poc.bsim_queue_cli import main as queue_main

        cli_path = Path(sys.modules["fidb_poc.bsim_queue_cli"].__file__).resolve()
        if cli_path != (source_root / "fidb_poc/bsim_queue_cli.py").resolve():
            raise IsolatedLauncherError(
                "BSim queue CLI was imported outside the explicit source root"
            )
        _register_isolated_entry(project_root, Path(__file__).resolve())
        return queue_main(command[1:])
    except IsolatedLauncherError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
