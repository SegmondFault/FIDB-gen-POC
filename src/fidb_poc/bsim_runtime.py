"""Fail-closed runtime identities for fresh BSim capture.

The v12 capture profile seals the executables and environment that can affect
Ghidra or the content bundle.  This module deliberately has only standard
library imports so it can be loaded by an isolated ``python -I -S -B`` process
before any third-party module is imported.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
from typing import Any, Mapping

SEALED_RUNTIME_SCHEMA = "fidb-bsim-sealed-runtime/v1"
WORKER_RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
RUNTIME_MANIFEST_SCHEMA = "fidb-ghidra-regular-file-sha256sum-manifest/v1"
RUNTIME_MANIFEST_ALGORITHM = (
    "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
)
RUNTIME_MANIFEST_PATH_SPELLING = "dot-slash-prefixed-posix-relative-paths"
RUNTIME_MANIFEST_STATE = "materialized-and-sha256-verified"
GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY = "reject-all-symlinks-and-special-files"
JAVA_HOME_MANIFEST_SCHEMA = "fidb-java-home-regular-file-sha256sum-manifest/v1"
PYTHON_SITE_PACKAGES_MANIFEST_SCHEMA = (
    "fidb-python-site-packages-regular-file-sha256sum-manifest/v1"
)
PYTHON_STDLIB_MANIFEST_SCHEMA = "fidb-python-stdlib-regular-file-sha256sum-manifest/v1"
PYTHON_PROJECT_SOURCE_MANIFEST_SCHEMA = (
    "fidb-python-project-source-regular-file-sha256sum-manifest/v1"
)
JAVA_HOME_MANIFEST_SYMLINK_POLICY = (
    "follow-symlinks-to-regular-files-and-directories-reject-broken-special-and-cycles"
)
JAVA_HOME_MANIFEST_EXCLUDED_PATHS = ("./man",)
PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY = "reject-all-symlinks-and-special-files"
PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY = "reject-all-symlinks-and-special-files"
PYTHON_PROJECT_SOURCE_MANIFEST_SYMLINK_POLICY = "reject-all-symlinks-and-special-files"
PYTHON_PROJECT_SOURCE_EXCLUDED_DIRECTORY_NAMES = ("__pycache__",)
PYTHON_STDLIB_MANIFEST_EXCLUDED_PATHS = ("./site-packages",)
PYTHON_STDLIB_REQUIRED_ABSENT_PATHS = ("/usr/lib/python314.zip",)
PYTHON_PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
NATIVE_RUNTIME_LIBRARY_PATHS = (
    ("libpython", "/usr/lib/libpython3.14.so.1.0"),
    ("libsqlite3", "/usr/lib/libsqlite3.so.3.54.0"),
    ("libcrypto", "/usr/lib/libcrypto.so.3"),
    ("libzstd", "/usr/lib/libzstd.so.1.5.7"),
)
SEALED_TOOL_EXECUTABLE_PATHS = (
    ("source_revision", "/usr/bin/git"),
    ("hardware_sensors", "/usr/bin/sensors"),
    ("systemctl", "/usr/bin/systemctl"),
)
HOST_OS_TCB_RESIDUAL = (
    "linux-kernel",
    "elf-dynamic-loader",
    "glibc",
    "libm",
    "libstdc++",
    "libgcc_s",
    "ghidra-shell-and-coreutils",
    "systemd-manager-and-userland-tools",
    "remaining-distro-shared-library-and-locale-data-closure",
    "zstd-transitive-libraries-libz-liblzma-liblz4",
)
CANONICAL_JAVA_TOOL_OPTIONS = "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4"
EXPECTED_ACTIVE_PROCESSORS = 4
EXPECTED_GHIDRA_THREAD_POOL_SIZE = 5
CANONICAL_GENERATION_JAVA_TOOL_OPTIONS = (
    "-Xms256m -Xmx4g -XX:ActiveProcessorCount=1 -Dcpu.core.override=1"
)
EXPECTED_GENERATION_ACTIVE_PROCESSORS = 1
EXPECTED_GENERATION_THREAD_POOL_SIZE = 1
JAVA_DISABLE_PERF_DATA_OPTION = "-XX:-UsePerfData"
GHIDRA_PATCH_ID = "ghidra-12.2-software-modeling-cache-init-sync-v1"
GHIDRA_PATCH_FILE_SHA256 = (
    "f771f91ac09f879aa7e706c7904511ce86788faff4ffb5a856b2e247495e6ebd"
)
GHIDRA_ORIGINAL_SOFTWARE_MODELING_JAR_SHA256 = (
    "9bf753732d1bee51d0be655cbbfb55095a21b4d4ff9ddc965ee5c4c57faf50df"
)
GHIDRA_PATCHED_SOFTWARE_MODELING_JAR_SHA256 = (
    "537f4e462b524083bba237989ded7a3574aa25184bfc6c0442f7e774161aa132"
)
GHIDRA_PATCHED_SOFTWARE_MODELING_SOURCE_ZIP_SHA256 = (
    "4c678f475978278b0621850693b0503ffc5c0cc226ef2ad44568b0c439149ad0"
)
_GHIDRA_PATCH_KEYS = {
    "ghidra_patch_id",
    "ghidra_patch_file",
    "ghidra_patch_file_sha256",
    "ghidra_original_software_modeling_jar_sha256",
    "ghidra_patched_software_modeling_jar_sha256",
    "ghidra_patched_software_modeling_source_zip_sha256",
}

_LOWER_HEX = frozenset("0123456789abcdef")
_SEALED_PROFILE_KEYS = {
    "ghidra_execution_root",
    "ghidra_execution_manifest_schema",
    "ghidra_execution_manifest_algorithm",
    "ghidra_execution_manifest_path_spelling",
    "ghidra_execution_manifest_symlink_policy",
    "ghidra_execution_manifest_sha256",
    "ghidra_execution_manifest_object_key",
    "ghidra_execution_manifest_state",
    "java_home",
    "java_home_manifest_schema",
    "java_home_manifest_algorithm",
    "java_home_manifest_path_spelling",
    "java_home_manifest_symlink_policy",
    "java_home_manifest_excluded_paths",
    "java_home_manifest_sha256",
    "java_home_manifest_object_key",
    "java_home_manifest_state",
    "java_executable",
    "java_executable_sha256",
    "java_runtime_version",
    "java_tool_options",
    "java_vm_args",
    "java_active_processor_count",
    "python_executable",
    "python_resolved_executable",
    "python_executable_sha256",
    "native_runtime_libraries",
    "python_venv_config",
    "python_venv_config_sha256",
    "python_site_packages",
    "python_site_packages_manifest_schema",
    "python_site_packages_manifest_algorithm",
    "python_site_packages_manifest_path_spelling",
    "python_site_packages_manifest_symlink_policy",
    "python_site_packages_manifest_sha256",
    "python_site_packages_manifest_object_key",
    "python_site_packages_manifest_state",
    "python_project_source",
    "python_project_source_manifest_schema",
    "python_project_source_manifest_algorithm",
    "python_project_source_manifest_path_spelling",
    "python_project_source_manifest_symlink_policy",
    "python_project_source_manifest_excluded_directory_names",
    "python_project_source_manifest_sha256",
    "python_project_source_manifest_object_key",
    "python_project_source_manifest_state",
    "python_stdlib_root",
    "python_stdlib_manifest_schema",
    "python_stdlib_manifest_algorithm",
    "python_stdlib_manifest_path_spelling",
    "python_stdlib_manifest_symlink_policy",
    "python_stdlib_manifest_excluded_paths",
    "python_stdlib_manifest_sha256",
    "python_stdlib_manifest_object_key",
    "python_stdlib_manifest_state",
    "python_stdlib_required_absent_paths",
    "python_pycache_prefix",
    "zstd_executable",
    "zstd_executable_sha256",
    "zstd_shared_library_soname",
    "zstd_version",
    "host_os_tcb_residual",
}
_SEALED_PROFILE_TRIGGER_KEYS = _SEALED_PROFILE_KEYS | {"require_worker_cgroup_evidence"}
FORBIDDEN_SUBPROCESS_ENVIRONMENT = (
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "CLASSPATH",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
)
OUTER_UNSET_ENVIRONMENT = (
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
)


class BSimRuntimeError(ValueError):
    """The process runtime differs from the sealed BSim profile."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _file_identity(path: Path) -> dict[str, object]:
    return {
        "path": str(path),
        "bytes": path.stat().st_size,
        "sha256": _sha256_file(path),
    }


def _runtime_manifest_payload(root: Path) -> tuple[bytes, int]:
    return regular_tree_manifest_payload(
        root,
        symlink_policy=GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
    )


def regular_tree_manifest_payload(
    root: Path,
    *,
    symlink_policy: str,
    excluded_relative_paths: tuple[str, ...] = (),
    excluded_directory_names: tuple[str, ...] = (),
) -> tuple[bytes, int]:
    """Return a deterministic manifest for every logical regular-file path.

    Java installations commonly expose configuration and trust stores through
    symlinks, so their reviewed policy follows links while retaining the
    logical path in the manifest.  Python site-packages has no such need and
    rejects every symlink to avoid an unsealed import target.
    """

    root = root.resolve()
    if not root.is_dir():
        raise BSimRuntimeError(f"manifest root is not a directory: {root}")
    if symlink_policy not in {
        JAVA_HOME_MANIFEST_SYMLINK_POLICY,
        PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY,
        PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY,
    }:
        raise BSimRuntimeError("unsupported regular-tree manifest symlink policy")
    follow_symlinks = symlink_policy == JAVA_HOME_MANIFEST_SYMLINK_POLICY
    rows: list[tuple[bytes, str]] = []
    exclusions = frozenset(excluded_relative_paths)
    excluded_names = frozenset(excluded_directory_names)
    if any(
        not spelling.startswith("./")
        or PurePosixPath(spelling[2:]).is_absolute()
        or any(part in {"", ".", ".."} for part in PurePosixPath(spelling[2:]).parts)
        for spelling in exclusions
    ):
        raise BSimRuntimeError("manifest exclusion is not a safe logical path")
    if any(
        not name or "/" in name or "\\" in name or name in {".", ".."}
        for name in excluded_names
    ):
        raise BSimRuntimeError("manifest excluded directory name is unsafe")
    observed_exclusions: set[str] = set()

    def logical_bytes(parts: tuple[str, ...]) -> bytes:
        spelling = "./" + PurePosixPath(*parts).as_posix()
        if "\n" in spelling or "\r" in spelling:
            raise BSimRuntimeError("manifest path contains a line separator")
        try:
            return spelling.encode("utf-8")
        except UnicodeEncodeError as error:
            raise BSimRuntimeError("manifest path is not valid UTF-8") from error

    def visit(directory: Path, prefix: tuple[str, ...], ancestors: set[Path]) -> None:
        resolved_directory = directory.resolve(strict=True)
        if resolved_directory in ancestors:
            raise BSimRuntimeError(
                f"manifest tree contains a directory-symlink cycle: {directory}"
            )
        active = {*ancestors, resolved_directory}
        try:
            entries = sorted(
                os.scandir(directory), key=lambda entry: os.fsencode(entry.name)
            )
        except OSError as error:
            raise BSimRuntimeError(
                f"manifest directory is unreadable: {directory}"
            ) from error
        for entry in entries:
            path = Path(entry.path)
            parts = (*prefix, entry.name)
            logical = "./" + PurePosixPath(*parts).as_posix()
            if entry.name in excluded_names:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    raise BSimRuntimeError(
                        f"manifest named exclusion is not a real directory: {path}"
                    )
                continue
            if logical in exclusions:
                is_real_directory = entry.is_dir(follow_symlinks=False)
                is_followed_directory_symlink = (
                    follow_symlinks
                    and entry.is_symlink()
                    and entry.is_dir(follow_symlinks=True)
                )
                if not (is_real_directory or is_followed_directory_symlink):
                    raise BSimRuntimeError(
                        f"manifest exclusion is not a traversable directory: {path}"
                    )
                observed_exclusions.add(logical)
                continue
            try:
                is_link = entry.is_symlink()
                if is_link and not follow_symlinks:
                    raise BSimRuntimeError(
                        f"manifest tree contains a forbidden symlink: {path}"
                    )
                if entry.is_dir(follow_symlinks=follow_symlinks):
                    visit(path, parts, active)
                elif entry.is_file(follow_symlinks=follow_symlinks):
                    rows.append((logical_bytes(parts), _sha256_file(path)))
                elif is_link:
                    raise BSimRuntimeError(
                        f"manifest tree contains a broken or special symlink: {path}"
                    )
                else:
                    raise BSimRuntimeError(
                        f"manifest tree contains a special entry: {path}"
                    )
            except OSError as error:
                raise BSimRuntimeError(
                    f"manifest entry is unreadable: {path}"
                ) from error

    visit(root, (), set())
    if observed_exclusions != exclusions:
        raise BSimRuntimeError("manifest tree lacks a required excluded directory")
    if not rows:
        raise BSimRuntimeError("manifest tree has no regular files")
    rows.sort(key=lambda row: row[0])
    return (
        b"".join(
            digest.encode("ascii") + b"  " + relative + b"\n"
            for relative, digest in rows
        ),
        len(rows),
    )


def _lower_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _LOWER_HEX for character in value)
    ):
        raise BSimRuntimeError(f"{label} must be a lowercase SHA-256")
    return value


def _absolute_path(value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise BSimRuntimeError(f"{label} must be an absolute path")
    return Path(value)


def _safe_project_path(project_root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise BSimRuntimeError(f"{label} must be a safe project-relative path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise BSimRuntimeError(f"{label} must be a safe project-relative path")
    current = project_root
    for part in relative.parts:
        current = current / part
    return current


def _reject_project_symlink_traversal(
    project_root: Path,
    path: Path,
    label: str,
    *,
    allow_final_symlink: bool = False,
) -> None:
    """Require a lexically project-relative entry without symlinked parents."""

    relative = path.relative_to(project_root)
    current = project_root
    for ordinal, part in enumerate(relative.parts):
        current = current / part
        final = ordinal == len(relative.parts) - 1
        if current.is_symlink() and not (final and allow_final_symlink):
            raise BSimRuntimeError(f"{label} traverses a symlink: {current}")


def _regular_file(
    path: Path,
    label: str,
    *,
    executable: bool = False,
    allow_symlink: bool = False,
) -> Path:
    if (path.is_symlink() and not allow_symlink) or not path.is_file():
        raise BSimRuntimeError(f"{label} is unavailable or unsafe: {path}")
    if executable and not os.access(path, os.X_OK):
        raise BSimRuntimeError(f"{label} is not executable: {path}")
    return path


def _loaded_shared_objects() -> set[Path]:
    """Return absolute file-backed mappings for this Linux process."""

    try:
        lines = Path("/proc/self/maps").read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BSimRuntimeError(
            "current process shared objects are unreadable"
        ) from error
    result: set[Path] = set()
    for line in lines:
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or not fields[5].startswith("/"):
            continue
        if fields[5].endswith(" (deleted)"):
            raise BSimRuntimeError("current process uses a deleted shared object")
        result.add(Path(fields[5]).resolve())
    return result


def _bootstrap_and_validate_loaded_python_runtime(
    native_by_role: Mapping[str, Mapping[str, object]],
) -> None:
    """Load sealed SQLite bytes, then require each Python-native mapping.

    A fresh isolated capture process has not otherwise imported ``sqlite3``
    when it validates its runtime.  Import it only after the callers have
    checked the pinned native-library bytes and every Python import tree.  The
    subsequent map check remains fail closed: successful import is not enough
    unless the loader selected each exact plan-pinned path.
    """

    try:
        __import__("sqlite3")
    except Exception as error:
        raise BSimRuntimeError(
            "current Python could not bootstrap the plan-pinned libsqlite3"
        ) from error
    loaded = _loaded_shared_objects()
    for role in ("libpython", "libsqlite3", "libcrypto"):
        identity = native_by_role.get(role)
        if not isinstance(identity, Mapping) or not isinstance(
            identity.get("path"), str
        ):
            raise BSimRuntimeError(
                f"native runtime-library identity is unavailable for {role}"
            )
        if Path(identity["path"]).resolve() not in loaded:
            raise BSimRuntimeError(
                f"current Python did not load the plan-pinned {role}"
            )


def sealed_runtime_requested(profile: Mapping[str, Any]) -> bool:
    """Return true when any v12 runtime key is present.

    Partial adoption is intentionally not treated as a legacy profile; the
    validator below reports the missing keys and fails closed.
    """

    return bool(_SEALED_PROFILE_TRIGGER_KEYS.intersection(profile))


def forbidden_environment_snapshot(
    environment: Mapping[str, str] | None = None,
) -> dict[str, str | None]:
    """Expose fixed hidden inputs plus every Python/loader-prefixed variable."""

    source = os.environ if environment is None else environment
    names = set(FORBIDDEN_SUBPROCESS_ENVIRONMENT)
    names.update(name for name in source if name.startswith(("PYTHON", "LD_", "DYLD_")))
    return {name: source.get(name) for name in sorted(names)}


def _prepare_private_directory(path: Path, label: str) -> Path:
    raw_path = path.expanduser()
    if raw_path.is_symlink():
        raise BSimRuntimeError(f"{label} cannot be a symlink: {raw_path}")
    try:
        raw_path.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise BSimRuntimeError(f"{label} could not be created: {raw_path}") from error
    if raw_path.is_symlink() or not raw_path.is_dir():
        raise BSimRuntimeError(f"{label} is unavailable or unsafe: {raw_path}")
    return raw_path.resolve()


def minimal_probe_environment(
    executable: Path, *, temp_root: Path | None = None
) -> dict[str, str]:
    """Build a fresh environment for identity-only executable probes."""

    result = {
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "PATH": f"{executable.parent}:/usr/bin:/bin",
    }
    if temp_root is not None:
        scratch = _prepare_private_directory(temp_root, "runtime probe temp root")
        try:
            scratch.chmod(0o700)
        except OSError as error:
            raise BSimRuntimeError(
                f"runtime probe temp root permissions could not be sealed: {scratch}"
            ) from error
        result.update(
            {
                "TMPDIR": str(scratch),
                "TMP": str(scratch),
                "TEMP": str(scratch),
                "HOME": str(scratch),
                "JAVA_TOOL_OPTIONS": " ".join(
                    (
                        f"-Duser.home={scratch}",
                        f"-Djava.io.tmpdir={scratch}",
                        JAVA_DISABLE_PERF_DATA_OPTION,
                    )
                ),
            }
        )
    return result


def _java_runtime_version(executable: Path) -> str:
    try:
        result = subprocess.run(
            [
                str(executable),
                JAVA_DISABLE_PERF_DATA_OPTION,
                "-XshowSettings:properties",
                "-version",
            ],
            check=False,
            capture_output=True,
            text=True,
            env=minimal_probe_environment(executable),
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise BSimRuntimeError(
            "could not execute the plan-pinned Java runtime"
        ) from error
    output = "\n".join(part for part in (result.stdout, result.stderr) if part)
    match = re.search(r"^\s*java\.runtime\.version\s*=\s*(\S+)\s*$", output, re.M)
    if result.returncode != 0 or match is None:
        raise BSimRuntimeError("could not identify the plan-pinned Java runtime")
    return match.group(1)


def zstd_version(executable: Path) -> str:
    try:
        result = subprocess.run(
            [str(executable), "--version"],
            check=False,
            capture_output=True,
            text=True,
            env=minimal_probe_environment(executable),
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise BSimRuntimeError(
            "could not execute the plan-pinned zstd runtime"
        ) from error
    output = "\n".join(part for part in (result.stdout, result.stderr) if part)
    match = re.search(r"\bv(?P<version>\d+\.\d+\.\d+)\b", output)
    if result.returncode != 0 or match is None:
        raise BSimRuntimeError("could not identify the plan-pinned zstd executable")
    return match.group("version")


def _validate_regular_tree_authority(
    *,
    profile: Mapping[str, Any],
    project_root: Path,
    root: Path,
    prefix: str,
    expected_schema: str,
    expected_symlink_policy: str,
    expected_excluded_paths: tuple[str, ...] = (),
    expected_excluded_directory_names: tuple[str, ...] = (),
    label: str,
) -> dict[str, object]:
    if (
        profile[f"{prefix}_schema"] != expected_schema
        or profile[f"{prefix}_algorithm"] != RUNTIME_MANIFEST_ALGORITHM
        or profile[f"{prefix}_path_spelling"] != RUNTIME_MANIFEST_PATH_SPELLING
        or profile[f"{prefix}_symlink_policy"] != expected_symlink_policy
        or profile[f"{prefix}_state"] != RUNTIME_MANIFEST_STATE
    ):
        raise BSimRuntimeError(f"{label} manifest contract is unsupported")
    exclusion_key = f"{prefix}_excluded_paths"
    if expected_excluded_paths:
        if profile.get(exclusion_key) != list(expected_excluded_paths):
            raise BSimRuntimeError(f"{label} manifest exclusions are unsupported")
    elif exclusion_key in profile:
        raise BSimRuntimeError(f"{label} manifest has unexpected exclusions")
    excluded_names_key = f"{prefix}_excluded_directory_names"
    if expected_excluded_directory_names:
        if profile.get(excluded_names_key) != list(expected_excluded_directory_names):
            raise BSimRuntimeError(
                f"{label} manifest directory-name exclusions are unsupported"
            )
    elif excluded_names_key in profile:
        raise BSimRuntimeError(f"{label} manifest has unexpected named exclusions")
    expected_sha256 = _lower_sha256(
        profile[f"{prefix}_sha256"], f"{label} manifest SHA-256"
    )
    authority_object = _safe_project_path(
        project_root,
        profile[f"{prefix}_object_key"],
        f"{label} manifest object key",
    )
    _reject_project_symlink_traversal(
        project_root, authority_object, f"{label} manifest authority object"
    )
    _regular_file(authority_object, f"{label} manifest authority object")
    payload, file_count = regular_tree_manifest_payload(
        root,
        symlink_policy=expected_symlink_policy,
        excluded_relative_paths=expected_excluded_paths,
        excluded_directory_names=expected_excluded_directory_names,
    )
    if (
        hashlib.sha256(payload).hexdigest() != expected_sha256
        or _sha256_file(authority_object) != expected_sha256
        or authority_object.read_bytes() != payload
    ):
        raise BSimRuntimeError(f"{label} tree or manifest authority object changed")
    return {
        "root": str(root.resolve()),
        "files": file_count,
        "manifest_schema": expected_schema,
        "manifest_algorithm": RUNTIME_MANIFEST_ALGORITHM,
        "manifest_path_spelling": RUNTIME_MANIFEST_PATH_SPELLING,
        "manifest_symlink_policy": expected_symlink_policy,
        "manifest_excluded_paths": list(expected_excluded_paths),
        "manifest_excluded_directory_names": list(expected_excluded_directory_names),
        "manifest_sha256": expected_sha256,
        "manifest_object": _file_identity(authority_object),
    }


def validate_sealed_runtime_profile(
    profile: Mapping[str, Any],
    project_root: Path,
    *,
    require_current_python: bool,
    require_isolated_python: bool = True,
) -> dict[str, object] | None:
    """Rehash and probe all v12 runtime identities.

    Legacy v10/v11 profiles contain none of the v12 fields and return ``None``.
    If any v12 field is present, every field is mandatory.
    """

    if not sealed_runtime_requested(profile):
        return None
    missing = sorted(key for key in _SEALED_PROFILE_KEYS if key not in profile)
    if missing:
        raise BSimRuntimeError(
            "sealed BSim runtime profile is incomplete: " + ", ".join(missing)
        )
    revision_keys = ("source_git_commit", "source_git_tree")
    revision_values = {key: profile.get(key) for key in revision_keys}
    if (
        revision_values["source_git_commit"] is not None
        and revision_values["source_git_tree"] is None
    ):
        raise BSimRuntimeError("sealed source Git authority is incomplete")
    for key, value in revision_values.items():
        if value is not None and (
            not isinstance(value, str)
            or len(value) not in {40, 64}
            or any(character not in _LOWER_HEX for character in value)
        ):
            raise BSimRuntimeError(f"sealed {key} is malformed")
    tool_authority_requested = any(
        f"{role}_executable" in profile or f"{role}_executable_sha256" in profile
        for role, _path in SEALED_TOOL_EXECUTABLE_PATHS
    )
    tools: dict[str, dict[str, object]] = {}
    if tool_authority_requested:
        for role, expected_path in SEALED_TOOL_EXECUTABLE_PATHS:
            path_key = f"{role}_executable"
            digest_key = f"{role}_executable_sha256"
            if profile.get(path_key) != expected_path:
                raise BSimRuntimeError(
                    f"sealed {role} executable path differs from the reviewed boundary"
                )
            executable = _absolute_path(profile[path_key], f"sealed {role} executable")
            _regular_file(executable, f"sealed {role} executable", executable=True)
            expected_digest = _lower_sha256(
                profile.get(digest_key), f"sealed {role} executable SHA-256"
            )
            if _sha256_file(executable) != expected_digest:
                raise BSimRuntimeError(f"sealed {role} executable digest changed")
            tools[role] = _file_identity(executable)
    worker_evidence_required = profile.get("require_worker_cgroup_evidence")
    if worker_evidence_required is not None and not isinstance(
        worker_evidence_required, bool
    ):
        raise BSimRuntimeError(
            "worker cgroup evidence requirement must be an exact boolean"
        )
    project_root = project_root.resolve()

    execution_root = _absolute_path(
        profile["ghidra_execution_root"], "Ghidra execution root"
    )
    if execution_root.is_symlink() or not execution_root.is_dir():
        raise BSimRuntimeError("Ghidra execution root is unavailable or unsafe")
    execution_root = execution_root.resolve()
    if (
        profile["ghidra_execution_manifest_schema"] != RUNTIME_MANIFEST_SCHEMA
        or profile["ghidra_execution_manifest_algorithm"] != RUNTIME_MANIFEST_ALGORITHM
        or profile["ghidra_execution_manifest_path_spelling"]
        != RUNTIME_MANIFEST_PATH_SPELLING
        or profile["ghidra_execution_manifest_symlink_policy"]
        != GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY
        or profile["ghidra_execution_manifest_state"] != RUNTIME_MANIFEST_STATE
    ):
        raise BSimRuntimeError("Ghidra execution-manifest contract is unsupported")
    execution_manifest_sha256 = _lower_sha256(
        profile["ghidra_execution_manifest_sha256"],
        "Ghidra execution-manifest SHA-256",
    )
    execution_object = _safe_project_path(
        project_root,
        profile["ghidra_execution_manifest_object_key"],
        "Ghidra execution-manifest object key",
    )
    _reject_project_symlink_traversal(
        project_root,
        execution_object,
        "Ghidra execution-manifest authority object",
    )
    _regular_file(execution_object, "Ghidra execution-manifest authority object")
    execution_payload, execution_file_count = _runtime_manifest_payload(execution_root)
    if (
        hashlib.sha256(execution_payload).hexdigest() != execution_manifest_sha256
        or _sha256_file(execution_object) != execution_manifest_sha256
        or execution_object.read_bytes() != execution_payload
    ):
        raise BSimRuntimeError(
            "Ghidra execution tree or manifest authority object changed"
        )
    present_patch_keys = _GHIDRA_PATCH_KEYS.intersection(profile)
    ghidra_patch: dict[str, object] | None = None
    if present_patch_keys:
        if present_patch_keys != _GHIDRA_PATCH_KEYS:
            raise BSimRuntimeError("sealed Ghidra patch authority is incomplete")
        if profile["ghidra_patch_id"] != GHIDRA_PATCH_ID:
            raise BSimRuntimeError("sealed Ghidra patch identity is unsupported")
        patch_file = _safe_project_path(
            project_root, profile["ghidra_patch_file"], "Ghidra patch file"
        )
        _reject_project_symlink_traversal(project_root, patch_file, "Ghidra patch file")
        _regular_file(patch_file, "Ghidra patch file")
        expected_patch_values = {
            "ghidra_patch_file_sha256": GHIDRA_PATCH_FILE_SHA256,
            "ghidra_original_software_modeling_jar_sha256": (
                GHIDRA_ORIGINAL_SOFTWARE_MODELING_JAR_SHA256
            ),
            "ghidra_patched_software_modeling_jar_sha256": (
                GHIDRA_PATCHED_SOFTWARE_MODELING_JAR_SHA256
            ),
            "ghidra_patched_software_modeling_source_zip_sha256": (
                GHIDRA_PATCHED_SOFTWARE_MODELING_SOURCE_ZIP_SHA256
            ),
        }
        for key, expected in expected_patch_values.items():
            if _lower_sha256(profile[key], key.replace("_", " ")) != expected:
                raise BSimRuntimeError(f"sealed {key.replace('_', ' ')} changed")
        if _sha256_file(patch_file) != GHIDRA_PATCH_FILE_SHA256:
            raise BSimRuntimeError("sealed Ghidra patch file changed")
        patched_jar = (
            execution_root
            / "Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar"
        )
        patched_sources = (
            execution_root
            / "Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling-src.zip"
        )
        _regular_file(patched_jar, "patched Ghidra SoftwareModeling JAR")
        _regular_file(patched_sources, "patched Ghidra SoftwareModeling sources")
        if (
            _sha256_file(patched_jar) != GHIDRA_PATCHED_SOFTWARE_MODELING_JAR_SHA256
            or _sha256_file(patched_sources)
            != GHIDRA_PATCHED_SOFTWARE_MODELING_SOURCE_ZIP_SHA256
        ):
            raise BSimRuntimeError("patched Ghidra SoftwareModeling identity changed")
        ghidra_patch = {
            "id": GHIDRA_PATCH_ID,
            "patch_file": _file_identity(patch_file),
            "original_software_modeling_jar_sha256": (
                GHIDRA_ORIGINAL_SOFTWARE_MODELING_JAR_SHA256
            ),
            "patched_software_modeling_jar": _file_identity(patched_jar),
            "patched_software_modeling_sources": _file_identity(patched_sources),
        }

    java_home = _absolute_path(profile["java_home"], "Java home")
    if java_home.is_symlink() or not java_home.is_dir():
        raise BSimRuntimeError("Java home is unavailable or unsafe")
    java_home = java_home.resolve()
    java_home_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=java_home,
        prefix="java_home_manifest",
        expected_schema=JAVA_HOME_MANIFEST_SCHEMA,
        expected_symlink_policy=JAVA_HOME_MANIFEST_SYMLINK_POLICY,
        expected_excluded_paths=JAVA_HOME_MANIFEST_EXCLUDED_PATHS,
        label="Java home",
    )
    java_executable = _absolute_path(profile["java_executable"], "Java executable")
    _regular_file(java_executable, "Java executable", executable=True)
    if java_executable.resolve() != (java_home / "bin/java").resolve():
        raise BSimRuntimeError("Java executable is outside the plan-pinned Java home")
    expected_java_sha256 = _lower_sha256(
        profile["java_executable_sha256"], "Java executable SHA-256"
    )
    if _sha256_file(java_executable) != expected_java_sha256:
        raise BSimRuntimeError("Java executable digest differs from the plan")
    expected_java_version = profile["java_runtime_version"]
    if (
        not isinstance(expected_java_version, str)
        or not expected_java_version
        or _java_runtime_version(java_executable) != expected_java_version
    ):
        raise BSimRuntimeError("Java runtime version differs from the plan")
    if profile["java_tool_options"] != CANONICAL_JAVA_TOOL_OPTIONS:
        raise BSimRuntimeError("Java tool options differ from the reviewed profile")
    if profile["java_vm_args"] != []:
        raise BSimRuntimeError("sealed BSim runtime forbids appended JVM arguments")
    if profile["java_active_processor_count"] != EXPECTED_ACTIVE_PROCESSORS:
        raise BSimRuntimeError("Java active-processor count differs from the profile")
    generation_keys = {
        "java_generation_tool_options",
        "java_generation_active_processor_count",
        "java_generation_thread_pool_size",
    }
    present_generation_keys = generation_keys.intersection(profile)
    if present_generation_keys and present_generation_keys != generation_keys:
        raise BSimRuntimeError("sealed BSim generation Java profile is incomplete")
    if present_generation_keys:
        if (
            profile["java_generation_tool_options"]
            != CANONICAL_GENERATION_JAVA_TOOL_OPTIONS
        ):
            raise BSimRuntimeError(
                "generation Java tool options differ from the reviewed profile"
            )
        if (
            profile["java_generation_active_processor_count"]
            != EXPECTED_GENERATION_ACTIVE_PROCESSORS
        ):
            raise BSimRuntimeError(
                "generation Java active-processor count differs from the profile"
            )
        if (
            profile["java_generation_thread_pool_size"]
            != EXPECTED_GENERATION_THREAD_POOL_SIZE
        ):
            raise BSimRuntimeError(
                "generation Ghidra thread-pool size differs from the profile"
            )

    python_executable = _safe_project_path(
        project_root, profile["python_executable"], "Python executable"
    )
    _reject_project_symlink_traversal(
        project_root,
        python_executable,
        "Python executable",
        allow_final_symlink=True,
    )
    _regular_file(
        python_executable,
        "Python executable",
        executable=True,
        allow_symlink=True,
    )
    resolved_python = _absolute_path(
        profile["python_resolved_executable"], "resolved Python executable"
    )
    _regular_file(resolved_python, "resolved Python executable", executable=True)
    if python_executable.resolve() != resolved_python.resolve():
        raise BSimRuntimeError("Python executable resolves to another interpreter")
    expected_python_sha256 = _lower_sha256(
        profile["python_executable_sha256"], "Python executable SHA-256"
    )
    if _sha256_file(resolved_python) != expected_python_sha256:
        raise BSimRuntimeError("Python executable digest differs from the plan")
    raw_native_libraries = profile["native_runtime_libraries"]
    if not isinstance(raw_native_libraries, list) or len(raw_native_libraries) != len(
        NATIVE_RUNTIME_LIBRARY_PATHS
    ):
        raise BSimRuntimeError("native runtime-library authority is incomplete")
    native_libraries: list[dict[str, object]] = []
    for raw, (expected_role, expected_path) in zip(
        raw_native_libraries, NATIVE_RUNTIME_LIBRARY_PATHS, strict=True
    ):
        if not isinstance(raw, Mapping) or set(raw) != {"role", "path", "sha256"}:
            raise BSimRuntimeError("native runtime-library entry is malformed")
        role = raw["role"]
        spelling = raw["path"]
        raw_sha256 = raw["sha256"]
        if role != expected_role or spelling != expected_path:
            raise BSimRuntimeError(
                "native runtime-library order or path differs from the reviewed boundary"
            )
        path = _absolute_path(spelling, f"native runtime library {expected_role}")
        _regular_file(path, f"native runtime library {expected_role}")
        expected_sha256 = _lower_sha256(
            raw_sha256, f"native runtime library {expected_role} SHA-256"
        )
        if _sha256_file(path) != expected_sha256:
            raise BSimRuntimeError(
                f"native runtime library {expected_role} digest differs from the plan"
            )
        native_libraries.append({"role": expected_role, **_file_identity(path)})
    native_by_role = {str(row["role"]): row for row in native_libraries}
    libpython = Path(str(native_by_role["libpython"]["path"]))
    python_stdlib = _absolute_path(
        profile["python_stdlib_root"], "Python standard-library root"
    )
    if python_stdlib.is_symlink() or not python_stdlib.is_dir():
        raise BSimRuntimeError("Python standard-library root is unavailable or unsafe")
    python_stdlib = python_stdlib.resolve()
    python_stdlib_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=python_stdlib,
        prefix="python_stdlib_manifest",
        expected_schema=PYTHON_STDLIB_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY,
        expected_excluded_paths=PYTHON_STDLIB_MANIFEST_EXCLUDED_PATHS,
        label="Python standard library",
    )
    if profile["python_stdlib_required_absent_paths"] != list(
        PYTHON_STDLIB_REQUIRED_ABSENT_PATHS
    ):
        raise BSimRuntimeError(
            "Python standard-library absent-path authority is unsupported"
        )
    for spelling in PYTHON_STDLIB_REQUIRED_ABSENT_PATHS:
        absent_path = Path(spelling)
        if absent_path.exists() or absent_path.is_symlink():
            raise BSimRuntimeError(
                f"Python import-path authority requires an absent path: {absent_path}"
            )
    if profile["python_pycache_prefix"] != PYTHON_PYCACHE_PREFIX:
        raise BSimRuntimeError(
            "Python pycache prefix differs from the reviewed boundary"
        )
    pycache_prefix = Path(PYTHON_PYCACHE_PREFIX)
    if pycache_prefix.exists() or pycache_prefix.is_symlink():
        raise BSimRuntimeError("Python pycache prefix must remain absent")
    venv_config = _safe_project_path(
        project_root, profile["python_venv_config"], "Python venv configuration"
    )
    _reject_project_symlink_traversal(
        project_root, venv_config, "Python venv configuration"
    )
    _regular_file(venv_config, "Python venv configuration")
    expected_venv_sha256 = _lower_sha256(
        profile["python_venv_config_sha256"], "Python venv configuration SHA-256"
    )
    if _sha256_file(venv_config) != expected_venv_sha256:
        raise BSimRuntimeError("Python venv configuration differs from the plan")
    project_source = _safe_project_path(
        project_root, profile["python_project_source"], "Python project source"
    )
    _reject_project_symlink_traversal(
        project_root, project_source, "Python project source"
    )
    if project_source.is_symlink() or not project_source.is_dir():
        raise BSimRuntimeError("Python project source is unavailable or unsafe")
    project_source = project_source.resolve()
    project_source_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=project_source,
        prefix="python_project_source_manifest",
        expected_schema=PYTHON_PROJECT_SOURCE_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_PROJECT_SOURCE_MANIFEST_SYMLINK_POLICY,
        expected_excluded_directory_names=(
            PYTHON_PROJECT_SOURCE_EXCLUDED_DIRECTORY_NAMES
        ),
        label="Python project source",
    )
    site_packages = _safe_project_path(
        project_root, profile["python_site_packages"], "Python site-packages"
    )
    _reject_project_symlink_traversal(
        project_root, site_packages, "Python site-packages"
    )
    if site_packages.is_symlink() or not site_packages.is_dir():
        raise BSimRuntimeError("Python site-packages is unavailable or unsafe")
    site_packages = site_packages.resolve()
    site_packages_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=site_packages,
        prefix="python_site_packages_manifest",
        expected_schema=PYTHON_SITE_PACKAGES_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY,
        label="Python site-packages",
    )
    if require_current_python:
        current = Path(sys.executable)
        if current.resolve() != resolved_python.resolve():
            raise BSimRuntimeError(
                "capture is running under another Python interpreter"
            )
        if require_isolated_python and (
            sys.flags.isolated != 1
            or sys.flags.no_site != 1
            or sys.flags.ignore_environment != 1
            or sys.flags.dont_write_bytecode != 1
            or sys.pycache_prefix != PYTHON_PYCACHE_PREFIX
        ):
            raise BSimRuntimeError(
                "capture requires pinned Python with -I -S -B and the sealed pycache prefix"
            )
        _bootstrap_and_validate_loaded_python_runtime(native_by_role)

    zstd_executable = _absolute_path(profile["zstd_executable"], "zstd executable")
    _regular_file(zstd_executable, "zstd executable", executable=True)
    expected_zstd_sha256 = _lower_sha256(
        profile["zstd_executable_sha256"], "zstd executable SHA-256"
    )
    if _sha256_file(zstd_executable) != expected_zstd_sha256:
        raise BSimRuntimeError("zstd executable digest differs from the plan")
    zstd_shared_library = Path(str(native_by_role["libzstd"]["path"]))
    zstd_soname = _absolute_path(
        profile["zstd_shared_library_soname"], "zstd shared-library SONAME link"
    )
    if not zstd_soname.is_symlink() or zstd_soname.resolve() != zstd_shared_library:
        raise BSimRuntimeError(
            "zstd shared-library SONAME link does not resolve to the pinned library"
        )
    expected_zstd_version = profile["zstd_version"]
    if (
        not isinstance(expected_zstd_version, str)
        or not expected_zstd_version
        or zstd_version(zstd_executable) != expected_zstd_version
    ):
        raise BSimRuntimeError("zstd version differs from the plan")
    if profile["host_os_tcb_residual"] != list(HOST_OS_TCB_RESIDUAL):
        raise BSimRuntimeError(
            "host-OS TCB residual differs from the reviewed boundary"
        )

    result: dict[str, object] = {
        "schema_version": SEALED_RUNTIME_SCHEMA,
        "ghidra_execution": {
            "root": str(execution_root),
            "files": execution_file_count,
            "manifest_sha256": execution_manifest_sha256,
            "manifest_symlink_policy": GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
            "manifest_object": _file_identity(execution_object),
        },
        "java": {
            "home": str(java_home),
            "home_authority": java_home_authority,
            "executable": _file_identity(java_executable),
            "runtime_version": expected_java_version,
            "tool_options": CANONICAL_JAVA_TOOL_OPTIONS,
            "vm_args": [],
            "active_processor_count": EXPECTED_ACTIVE_PROCESSORS,
            "generation_tool_options": profile.get(
                "java_generation_tool_options", CANONICAL_JAVA_TOOL_OPTIONS
            ),
            "generation_active_processor_count": profile.get(
                "java_generation_active_processor_count", EXPECTED_ACTIVE_PROCESSORS
            ),
            "generation_thread_pool_size": profile.get(
                "java_generation_thread_pool_size", EXPECTED_GHIDRA_THREAD_POOL_SIZE
            ),
        },
        "python": {
            "executable": str(python_executable),
            "resolved_executable": _file_identity(resolved_python),
            "libpython": native_by_role["libpython"],
            "stdlib_authority": python_stdlib_authority,
            "stdlib_required_absent_paths": list(PYTHON_STDLIB_REQUIRED_ABSENT_PATHS),
            "pycache_prefix": PYTHON_PYCACHE_PREFIX,
            "venv_config": _file_identity(venv_config),
            "project_source": str(project_source),
            "project_source_authority": project_source_authority,
            "site_packages": str(site_packages),
            "site_packages_authority": site_packages_authority,
        },
        "zstd": {
            "executable": _file_identity(zstd_executable),
            "shared_library": native_by_role["libzstd"],
            "shared_library_soname": {
                "path": str(zstd_soname),
                "target": os.readlink(zstd_soname),
                "resolved_path": str(zstd_shared_library),
            },
            "version": expected_zstd_version,
        },
        "native_runtime_libraries": native_libraries,
        "host_os_tcb_residual": list(HOST_OS_TCB_RESIDUAL),
    }
    if tools:
        result["tools"] = tools
    if ghidra_patch is not None:
        result["ghidra_patch"] = ghidra_patch
    if revision_values["source_git_tree"] is not None:
        result["source_git"] = {
            "commit": revision_values["source_git_commit"],
            "src_tree": revision_values["source_git_tree"],
        }
    return result


def validate_python_import_authority(
    profile: Mapping[str, Any], project_root: Path
) -> dict[str, object]:
    """Rehash only bytes Python can execute before a capture child self-checks.

    The capture child performs the complete Java/Ghidra/zstd validation before
    using those runtimes. A long-lived queue worker uses this narrower check
    immediately before ``Popen`` to close host-visible Python import drift
    without duplicating the 32k-file Java-home scan for every cell.
    """

    required = {
        "python_executable",
        "python_resolved_executable",
        "python_executable_sha256",
        "native_runtime_libraries",
        "python_stdlib_root",
        "python_stdlib_manifest_schema",
        "python_stdlib_manifest_algorithm",
        "python_stdlib_manifest_path_spelling",
        "python_stdlib_manifest_symlink_policy",
        "python_stdlib_manifest_excluded_paths",
        "python_stdlib_manifest_sha256",
        "python_stdlib_manifest_object_key",
        "python_stdlib_manifest_state",
        "python_stdlib_required_absent_paths",
        "python_pycache_prefix",
        "python_venv_config",
        "python_venv_config_sha256",
        "python_project_source",
        "python_project_source_manifest_schema",
        "python_project_source_manifest_algorithm",
        "python_project_source_manifest_path_spelling",
        "python_project_source_manifest_symlink_policy",
        "python_project_source_manifest_excluded_directory_names",
        "python_project_source_manifest_sha256",
        "python_project_source_manifest_object_key",
        "python_project_source_manifest_state",
        "python_site_packages",
        "python_site_packages_manifest_schema",
        "python_site_packages_manifest_algorithm",
        "python_site_packages_manifest_path_spelling",
        "python_site_packages_manifest_symlink_policy",
        "python_site_packages_manifest_sha256",
        "python_site_packages_manifest_object_key",
        "python_site_packages_manifest_state",
    }
    missing = sorted(required - set(profile))
    if missing:
        raise BSimRuntimeError(
            "sealed Python import authority is incomplete: " + ", ".join(missing)
        )
    project_root = project_root.resolve()
    python_executable = _safe_project_path(
        project_root, profile["python_executable"], "Python executable"
    )
    _reject_project_symlink_traversal(
        project_root, python_executable, "Python executable", allow_final_symlink=True
    )
    _regular_file(
        python_executable, "Python executable", executable=True, allow_symlink=True
    )
    resolved_python = _absolute_path(
        profile["python_resolved_executable"], "resolved Python executable"
    )
    _regular_file(resolved_python, "resolved Python executable", executable=True)
    if python_executable.resolve() != resolved_python.resolve():
        raise BSimRuntimeError("Python executable resolves to another interpreter")
    if _sha256_file(resolved_python) != _lower_sha256(
        profile["python_executable_sha256"], "Python executable SHA-256"
    ):
        raise BSimRuntimeError("Python executable digest differs from the plan")

    raw_native_libraries = profile["native_runtime_libraries"]
    if not isinstance(raw_native_libraries, list) or len(raw_native_libraries) != len(
        NATIVE_RUNTIME_LIBRARY_PATHS
    ):
        raise BSimRuntimeError("native runtime-library authority is incomplete")
    native_libraries: list[dict[str, object]] = []
    for raw, (expected_role, expected_path) in zip(
        raw_native_libraries, NATIVE_RUNTIME_LIBRARY_PATHS, strict=True
    ):
        if not isinstance(raw, Mapping) or set(raw) != {"role", "path", "sha256"}:
            raise BSimRuntimeError("native runtime-library entry is malformed")
        if raw["role"] != expected_role or raw["path"] != expected_path:
            raise BSimRuntimeError(
                "native runtime-library order or path differs from the reviewed boundary"
            )
        path = _absolute_path(raw["path"], f"native runtime library {expected_role}")
        _regular_file(path, f"native runtime library {expected_role}")
        expected_sha256 = _lower_sha256(
            raw["sha256"], f"native runtime library {expected_role} SHA-256"
        )
        if _sha256_file(path) != expected_sha256:
            raise BSimRuntimeError(
                f"native runtime library {expected_role} digest differs from the plan"
            )
        native_libraries.append({"role": expected_role, **_file_identity(path)})
    native_by_role = {str(row["role"]): row for row in native_libraries}

    python_stdlib = _absolute_path(
        profile["python_stdlib_root"], "Python standard-library root"
    )
    if python_stdlib.is_symlink() or not python_stdlib.is_dir():
        raise BSimRuntimeError("Python standard-library root is unavailable or unsafe")
    python_stdlib = python_stdlib.resolve()
    stdlib_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=python_stdlib,
        prefix="python_stdlib_manifest",
        expected_schema=PYTHON_STDLIB_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_STDLIB_MANIFEST_SYMLINK_POLICY,
        expected_excluded_paths=PYTHON_STDLIB_MANIFEST_EXCLUDED_PATHS,
        label="Python standard library",
    )
    if profile["python_stdlib_required_absent_paths"] != list(
        PYTHON_STDLIB_REQUIRED_ABSENT_PATHS
    ):
        raise BSimRuntimeError(
            "Python standard-library absent-path authority is unsupported"
        )
    for spelling in PYTHON_STDLIB_REQUIRED_ABSENT_PATHS:
        path = Path(spelling)
        if path.exists() or path.is_symlink():
            raise BSimRuntimeError(
                f"Python import-path authority requires an absent path: {path}"
            )
    if profile["python_pycache_prefix"] != PYTHON_PYCACHE_PREFIX:
        raise BSimRuntimeError(
            "Python pycache prefix differs from the reviewed boundary"
        )
    if Path(PYTHON_PYCACHE_PREFIX).exists() or Path(PYTHON_PYCACHE_PREFIX).is_symlink():
        raise BSimRuntimeError("Python pycache prefix must remain absent")

    venv_config = _safe_project_path(
        project_root, profile["python_venv_config"], "Python venv configuration"
    )
    _reject_project_symlink_traversal(
        project_root, venv_config, "Python venv configuration"
    )
    _regular_file(venv_config, "Python venv configuration")
    if _sha256_file(venv_config) != _lower_sha256(
        profile["python_venv_config_sha256"], "Python venv configuration SHA-256"
    ):
        raise BSimRuntimeError("Python venv configuration differs from the plan")

    project_source = _safe_project_path(
        project_root, profile["python_project_source"], "Python project source"
    )
    _reject_project_symlink_traversal(
        project_root, project_source, "Python project source"
    )
    if project_source.is_symlink() or not project_source.is_dir():
        raise BSimRuntimeError("Python project source is unavailable or unsafe")
    project_source = project_source.resolve()
    source_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=project_source,
        prefix="python_project_source_manifest",
        expected_schema=PYTHON_PROJECT_SOURCE_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_PROJECT_SOURCE_MANIFEST_SYMLINK_POLICY,
        expected_excluded_directory_names=PYTHON_PROJECT_SOURCE_EXCLUDED_DIRECTORY_NAMES,
        label="Python project source",
    )
    site_packages = _safe_project_path(
        project_root, profile["python_site_packages"], "Python site-packages"
    )
    _reject_project_symlink_traversal(
        project_root, site_packages, "Python site-packages"
    )
    if site_packages.is_symlink() or not site_packages.is_dir():
        raise BSimRuntimeError("Python site-packages is unavailable or unsafe")
    site_packages = site_packages.resolve()
    site_authority = _validate_regular_tree_authority(
        profile=profile,
        project_root=project_root,
        root=site_packages,
        prefix="python_site_packages_manifest",
        expected_schema=PYTHON_SITE_PACKAGES_MANIFEST_SCHEMA,
        expected_symlink_policy=PYTHON_SITE_PACKAGES_MANIFEST_SYMLINK_POLICY,
        label="Python site-packages",
    )

    if Path(sys.executable).resolve() != resolved_python.resolve() or (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYTHON_PYCACHE_PREFIX
    ):
        raise BSimRuntimeError(
            "worker requires pinned Python with -I -S -B and the sealed pycache prefix"
        )
    _bootstrap_and_validate_loaded_python_runtime(native_by_role)

    return {
        "python": {
            "executable": str(python_executable),
            "resolved_executable": _file_identity(resolved_python),
            "libpython": native_by_role["libpython"],
            "stdlib_authority": stdlib_authority,
            "stdlib_required_absent_paths": list(PYTHON_STDLIB_REQUIRED_ABSENT_PATHS),
            "pycache_prefix": PYTHON_PYCACHE_PREFIX,
            "venv_config": _file_identity(venv_config),
            "project_source": str(project_source),
            "project_source_authority": source_authority,
            "site_packages": str(site_packages),
            "site_packages_authority": site_authority,
        },
        "native_runtime_libraries": native_libraries,
    }


def minimal_capture_environment(
    profile: Mapping[str, Any],
    user_home: Path,
    *,
    temp_root: Path | None = None,
) -> dict[str, str]:
    """Build the complete environment for v12 capture subprocesses."""

    if not sealed_runtime_requested(profile):
        raise BSimRuntimeError("minimal capture environment requires a sealed profile")
    user_home = _prepare_private_directory(user_home, "capture user home")
    scratch = _prepare_private_directory(
        temp_root if temp_root is not None else user_home / ".tmp",
        "capture temp root",
    )
    try:
        scratch.chmod(0o700)
    except OSError as error:
        raise BSimRuntimeError(
            f"capture temp root permissions could not be sealed: {scratch}"
        ) from error
    xdg = {
        "XDG_CONFIG_HOME": user_home / ".config",
        "XDG_CACHE_HOME": user_home / ".cache",
        "XDG_DATA_HOME": user_home / ".local/share",
        "XDG_STATE_HOME": user_home / ".local/state",
        "XDG_RUNTIME_DIR": user_home / ".runtime",
    }
    for path in xdg.values():
        path.mkdir(parents=True, exist_ok=True)
    xdg["XDG_RUNTIME_DIR"].chmod(0o700)
    java_home = Path(str(profile["java_home"]))
    execution_root = Path(str(profile["ghidra_execution_root"]))
    java_options = sealed_java_tool_options(
        profile,
        user_home=user_home,
        temp_root=scratch,
    )
    result = {
        "HOME": str(user_home.resolve()),
        "GHIDRA_USER_HOME": str(user_home.resolve()),
        "GHIDRA_HEADLESS": str((execution_root / "support/analyzeHeadless").resolve()),
        "JAVA_HOME": str(java_home.resolve()),
        "JAVA_TOOL_OPTIONS": java_options,
        "GHIDRA_BSIM_MAXMEM": "4G",
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "1704067200",
        "ZERO_AR_DATE": "1",
        "TMPDIR": str(scratch),
        "TMP": str(scratch),
        "TEMP": str(scratch),
        "PATH": f"{java_home.resolve() / 'bin'}:/usr/bin:/bin",
        **{name: str(path.resolve()) for name, path in xdg.items()},
    }
    if any(name in result for name in FORBIDDEN_SUBPROCESS_ENVIRONMENT):
        raise AssertionError("minimal BSim environment contains a forbidden variable")
    return result


def minimal_generation_environment(
    profile: Mapping[str, Any],
    user_home: Path,
    *,
    temp_root: Path | None = None,
) -> dict[str, str]:
    """Build the sealed environment for the official signature exporter.

    Profiles predating the stage-specific generation treatment retain their
    capture-wide Java options.  A successor profile can explicitly bind the
    reviewed single-processor exporter treatment without slowing fresh import
    and Program-inventory analysis.
    """

    environment = minimal_capture_environment(
        profile,
        user_home,
        temp_root=temp_root,
    )
    generation_options = str(
        profile.get("java_generation_tool_options", profile["java_tool_options"])
    )
    environment["JAVA_TOOL_OPTIONS"] = sealed_java_tool_options(
        profile,
        user_home=user_home,
        temp_root=temp_root,
        base_options=generation_options,
    )
    return environment


def sealed_java_tool_options(
    profile: Mapping[str, Any],
    *,
    user_home: Path,
    temp_root: Path | None = None,
    base_options: str | None = None,
) -> str:
    """Compose the exact dynamic Java options for one sealed capture process."""

    scratch = (temp_root if temp_root is not None else user_home / ".tmp").resolve()
    return " ".join(
        (
            (
                base_options
                if base_options is not None
                else str(profile["java_tool_options"])
            ),
            f"-Duser.home={user_home.resolve()}",
            f"-Djava.io.tmpdir={scratch}",
            JAVA_DISABLE_PERF_DATA_OPTION,
        )
    )


def validate_runtime_identity(
    project_root: Path, plan_or_profile: Mapping[str, Any]
) -> dict[str, object]:
    """Return the flat, resolved v12 runtime interface used by queue workers."""

    nested_profile = plan_or_profile.get("profile")
    profile = nested_profile if isinstance(nested_profile, Mapping) else plan_or_profile
    runtime = validate_sealed_runtime_profile(
        profile,
        project_root,
        require_current_python=True,
        require_isolated_python=True,
    )
    if runtime is None:
        raise BSimRuntimeError("queue execution requires the sealed v12 runtime")
    source_git = runtime.get("source_git")
    if (
        not isinstance(source_git, Mapping)
        or not isinstance(source_git.get("commit"), str)
        or not isinstance(source_git.get("src_tree"), str)
    ):
        raise BSimRuntimeError(
            "queue execution requires committed source Git provenance"
        )
    tools = runtime.get("tools")
    if not isinstance(tools, Mapping) or set(tools) != {
        role for role, _path in SEALED_TOOL_EXECUTABLE_PATHS
    }:
        raise BSimRuntimeError("queue execution requires sealed tool executables")
    python = runtime["python"]
    java = runtime["java"]
    zstd = runtime["zstd"]
    assert isinstance(python, dict)
    assert isinstance(java, dict)
    assert isinstance(zstd, dict)
    java_executable = java["executable"]
    zstd_executable = zstd["executable"]
    assert isinstance(java_executable, dict)
    assert isinstance(zstd_executable, dict)
    return {
        "python_executable": python["executable"],
        "python_site_packages": python["site_packages"],
        "python_libpython": python["libpython"]["path"],
        "python_stdlib_root": python["stdlib_authority"]["root"],
        "python_project_source": python["project_source"],
        "java_home": java["home"],
        "java_executable": java_executable["path"],
        "java_tool_options": java["tool_options"],
        "java_vm_args": list(java["vm_args"]),
        "zstd_executable": zstd_executable["path"],
        "zstd_shared_library": zstd["shared_library"]["path"],
        "zstd_shared_library_soname": zstd["shared_library_soname"]["path"],
        "native_runtime_libraries": runtime["native_runtime_libraries"],
        "tools": tools,
        "sealed_runtime": runtime,
    }


def minimal_runtime_environment(
    profile: Mapping[str, Any],
    user_home: Path,
    *,
    temp_root: Path | None = None,
) -> dict[str, str]:
    """Queue-CLI spelling for the sealed capture environment builder."""

    return minimal_capture_environment(profile, user_home, temp_root=temp_root)


def isolated_python_command(
    runtime: Mapping[str, Any], script: Path, *arguments: object
) -> list[str]:
    python = runtime.get("python")
    if not isinstance(python, Mapping):
        raise BSimRuntimeError("sealed runtime lacks its Python identity")
    executable = python.get("executable")
    if not isinstance(executable, str) or not executable:
        raise BSimRuntimeError("sealed runtime lacks its Python executable")
    return [
        executable,
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(script),
        *(str(argument) for argument in arguments),
    ]


def isolated_bsim_cli_command(project_root: Path, *arguments: object) -> list[str]:
    """Return the sole supported outer BSim queue application command."""

    root = project_root.resolve()
    return [
        str(root / ".venv/bin/python"),
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={PYTHON_PYCACHE_PREFIX}",
        str(root / "scripts/bsim_isolated_cli.py"),
        "--project-root",
        str(root),
        "--source-root",
        str(root / "src"),
        "--site-packages",
        str(root / ".venv/lib/python3.14/site-packages"),
        "--",
        *(str(argument) for argument in arguments),
    ]


def current_python_evidence(expected_site_packages: Path) -> dict[str, object]:
    """Record the isolated interpreter and loaded third-party module origins."""

    site_root = expected_site_packages.resolve()
    origins: dict[str, str] = {}
    for name in ("jpype", "pyghidra"):
        module = sys.modules.get(name)
        origin = getattr(module, "__file__", None)
        if not isinstance(origin, str):
            raise BSimRuntimeError(f"loaded module lacks an origin: {name}")
        raw_path = Path(origin)
        if raw_path.is_symlink() or not raw_path.is_file():
            raise BSimRuntimeError(f"loaded module origin is unavailable: {name}")
        path = raw_path.resolve()
        try:
            path.relative_to(site_root)
        except ValueError as error:
            raise BSimRuntimeError(
                f"loaded module is outside plan-pinned site-packages: {name}"
            ) from error
        origins[name] = str(path)
    return {
        "executable": str(Path(sys.executable)),
        "resolved_executable": str(Path(sys.executable).resolve()),
        "prefix": sys.prefix,
        "isolated": bool(sys.flags.isolated),
        "no_site": bool(sys.flags.no_site),
        "ignore_environment": bool(sys.flags.ignore_environment),
        "dont_write_bytecode": bool(sys.flags.dont_write_bytecode),
        "pycache_prefix": sys.pycache_prefix,
        "site_packages": str(site_root),
        "module_origins": origins,
    }


def _expected_python_runtime(
    profile: Mapping[str, Any], project_root: Path
) -> dict[str, str]:
    executable = _safe_project_path(
        project_root, profile["python_executable"], "Python executable"
    )
    site_packages = _safe_project_path(
        project_root, profile["python_site_packages"], "Python site-packages"
    )
    return {
        "executable": str(executable),
        "resolved_executable": str(
            _absolute_path(
                profile["python_resolved_executable"], "resolved Python executable"
            ).resolve()
        ),
        "prefix": str(executable.parent.parent),
        "site_packages": str(site_packages.resolve()),
    }


def validate_recorded_execution_environment(
    document: object,
    *,
    profile: Mapping[str, Any],
    project_root: Path,
    outer_user_home: Path,
    stage_user_home: Path,
    outer_temp_root: Path | None = None,
) -> None:
    """Gate the JVM/Python environment recorded by an importer or inventory."""

    if not isinstance(document, dict):
        raise BSimRuntimeError("recorded execution environment is unavailable")
    requested = document.get("requested")
    forbidden = document.get("forbidden_environment")
    if not isinstance(requested, dict) or not isinstance(forbidden, dict):
        raise BSimRuntimeError("recorded execution environment is incomplete")
    scratch = (
        outer_temp_root.resolve()
        if outer_temp_root is not None
        else (outer_user_home / ".tmp").resolve()
    )
    outer_options = sealed_java_tool_options(
        profile,
        user_home=outer_user_home,
        temp_root=scratch,
    )
    expected_requested = {
        "JAVA_HOME": str(Path(str(profile["java_home"])).resolve()),
        "JAVA_TOOL_OPTIONS": outer_options,
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(scratch),
        "TMP": str(scratch),
        "TEMP": str(scratch),
    }
    if requested != expected_requested:
        raise BSimRuntimeError("requested Java execution environment differs")
    if set(forbidden) != set(FORBIDDEN_SUBPROCESS_ENVIRONMENT) or any(
        value is not None for value in forbidden.values()
    ):
        raise BSimRuntimeError("forbidden environment reached the JVM subprocess")
    effective = f"{outer_options} -Duser.home={stage_user_home.resolve()}"
    if document.get("effective_java_tool_options") != effective:
        raise BSimRuntimeError("effective Java tool options differ")
    if document.get("appended_vm_args") != []:
        raise BSimRuntimeError("recorded JVM has appended arguments")
    launch_args = document.get("launch_property_vm_args")
    final_args = document.get("final_launcher_vm_args")
    jvm_args = document.get("jvm_input_args")
    if (
        not isinstance(launch_args, list)
        or not all(isinstance(value, str) for value in launch_args)
        or final_args != launch_args
        or jvm_args != [*shlex.split(effective), *launch_args]
    ):
        raise BSimRuntimeError("recorded JVM argument structure differs")
    if document.get("available_processors") != EXPECTED_ACTIVE_PROCESSORS:
        raise BSimRuntimeError("recorded JVM processor count differs")
    if document.get("ghidra_default_thread_pool_size") != (
        EXPECTED_GHIDRA_THREAD_POOL_SIZE
    ):
        raise BSimRuntimeError("recorded Ghidra thread-pool size differs")
    properties = document.get("system_properties")
    if not isinstance(properties, dict):
        raise BSimRuntimeError("recorded JVM system properties are unavailable")
    expected_properties = {
        "java.home": str(Path(str(profile["java_home"])).resolve()),
        "java.runtime.version": profile["java_runtime_version"],
        "java.io.tmpdir": str(scratch),
        "user.home": str(stage_user_home.resolve()),
        "user.timezone": "UTC",
    }
    if any(properties.get(key) != value for key, value in expected_properties.items()):
        raise BSimRuntimeError("recorded JVM system properties differ")
    if properties.get("file.encoding") not in {"UTF8", "UTF-8"}:
        raise BSimRuntimeError("recorded JVM file encoding differs")
    for key in ("cpu.core.limit", "cpu.core.override"):
        if key in properties and properties[key] != "":
            raise BSimRuntimeError("recorded Ghidra CPU override differs")

    python = document.get("python")
    expected_python = _expected_python_runtime(profile, project_root.resolve())
    if not isinstance(python, dict):
        raise BSimRuntimeError("recorded Python runtime is unavailable")
    for key, expected in expected_python.items():
        if python.get(key) != expected:
            raise BSimRuntimeError(f"recorded Python runtime differs: {key}")
    if (
        python.get("isolated") is not True
        or python.get("no_site") is not True
        or python.get("ignore_environment") is not True
        or python.get("dont_write_bytecode") is not True
        or python.get("pycache_prefix") != PYTHON_PYCACHE_PREFIX
    ):
        raise BSimRuntimeError("recorded Python process was not isolated with -I -S -B")
    origins = python.get("module_origins")
    if not isinstance(origins, dict) or set(origins) != {"jpype", "pyghidra"}:
        raise BSimRuntimeError("recorded Python module origins are incomplete")
    site_root = Path(expected_python["site_packages"])
    for name, spelling in origins.items():
        if not isinstance(spelling, str):
            raise BSimRuntimeError(f"recorded Python module origin differs: {name}")
        path = Path(spelling)
        if path.is_symlink() or not path.is_file():
            raise BSimRuntimeError(
                f"recorded Python module origin is unavailable: {name}"
            )
        try:
            path.resolve().relative_to(site_root)
        except ValueError as error:
            raise BSimRuntimeError(
                f"recorded Python module origin escaped site-packages: {name}"
            ) from error


def load_worker_runtime_evidence(path: Path, expected_sha256: str) -> dict[str, object]:
    """Load the queue-owned, digest-bound cgroup admission evidence."""

    _lower_sha256(expected_sha256, "worker runtime evidence SHA-256")
    raw_path = path.expanduser()
    _regular_file(raw_path, "worker runtime evidence")
    path = raw_path.resolve()
    try:
        payload = path.read_bytes()
        if hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise BSimRuntimeError("worker runtime evidence digest differs")
        document = json.loads(payload.decode("utf-8"))
    except BSimRuntimeError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimRuntimeError("worker runtime evidence is unreadable") from error
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != WORKER_RUNTIME_SCHEMA
        or document.get("status") != "pass"
    ):
        raise BSimRuntimeError("worker runtime evidence is not a passing v1 receipt")
    return {
        "file": {
            "path": str(path),
            "bytes": len(payload),
            "sha256": expected_sha256,
        },
        "document": document,
    }


def resolve_executable(value: str | Path) -> Path:
    """Resolve a legacy executable name or a sealed absolute path."""

    path = Path(value)
    if path.is_absolute():
        return path
    resolved = shutil.which(str(value))
    if resolved is None:
        raise BSimRuntimeError(f"executable was not found: {value}")
    return Path(resolved)
