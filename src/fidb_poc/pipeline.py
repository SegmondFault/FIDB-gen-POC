from __future__ import annotations

from contextlib import nullcontext
import csv
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, ContextManager, Iterable, Mapping
from urllib.error import HTTPError

from . import __version__, ghidra_fid
from .adapters import (
    AdapterError,
    Detection,
    build_commands,
    build_environment,
    copy_pristine_source,
    detect_project,
    find_static_archives,
    linked_output_command,
    prepare_build_workspace,
)
from .config import Configuration, Library, Route, Treatment
from .toolchain_cache import acquire_pinned, inspect_cached
from .timing import utc_now

TimingFactory = Callable[
    [str, str, Mapping[str, object] | None], ContextManager[dict[str, object]]
]
SkipCallback = Callable[[str, str, Mapping[str, object] | None], None]


def _timed(
    timing: TimingFactory | None,
    stage: str,
    message: str,
    metrics: Mapping[str, object] | None = None,
) -> ContextManager[dict[str, object]]:
    if timing is None:
        return nullcontext(dict(metrics or {}))
    return timing(stage, message, metrics)


def _skip(
    skipped: SkipCallback | None,
    stage: str,
    message: str,
    metrics: Mapping[str, object] | None = None,
) -> None:
    if skipped is not None:
        skipped(stage, message, metrics)


DETERMINISTIC_ENVIRONMENT = {
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
    "SOURCE_DATE_EPOCH": "1704067200",
    "ZERO_AR_DATE": "1",
}

# Build subprocesses start from this deliberately small subset.  In particular,
# caller-provided CFLAGS, CPPFLAGS, LDFLAGS, MAKEFLAGS and CONFIG_SITE must not
# silently change a supposedly frozen build cell.
PASSTHROUGH_ENVIRONMENT = {
    "COMSPEC",
    "GHIDRA_HEADLESS",
    "JAVA_HOME",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "WINDIR",
    "_JAVA_OPTIONS",
}

STANDARD_GHIDRA_HEADLESS = Path("/opt/ghidra/support/analyzeHeadless")


@dataclass
class BuildRecord:
    library: str = ""
    version: str = ""
    route: str = ""
    treatment: str = ""
    sensitivity_factor: str = ""
    treatment_description: str = ""
    target_os: str = ""
    architecture: str = ""
    binary_format: str = ""
    detected_languages: str = ""
    detected_build_system: str = ""
    detection_evidence: str = ""
    source_url: str = ""
    source_sha256: str = ""
    build_input_pins: str = "[]"
    compiler_command: str = ""
    compiler_path: str = ""
    compiler_sha256: str = ""
    compiler_version: str = ""
    compiler_flags: str = ""
    host_compiler_command: str = ""
    host_compiler_path: str = ""
    host_compiler_sha256: str = ""
    host_compiler_version: str = ""
    archiver_command: str = ""
    archiver_path: str = ""
    archiver_sha256: str = ""
    archiver_version: str = ""
    ranlib_command: str = ""
    ranlib_path: str = ""
    ranlib_sha256: str = ""
    ranlib_version: str = ""
    static_archive_path: str = ""
    static_archive_sha256: str = ""
    analysis_artifact_kind: str = ""
    analysis_artifact_path: str = ""
    analysis_artifact_sha256: str = ""
    object_count: int = 0
    ghidra_language: str = ""
    ghidra_compiler_spec: str = ""
    ghidra_version: str = ""
    ghidra_release: str = ""
    ghidra_build: str = ""
    ghidra_application_properties_sha256: str = ""
    ghidra_headless_path: str = ""
    pyghidra_version: str = ""
    java_path: str = ""
    java_version: str = ""
    fidb_path: str = ""
    fidb_sha256: str = ""
    fidb_bytes: int = 0
    fid_signatures_path: str = ""
    fid_signatures_sha256: str = ""
    fid_signature_records: int = 0
    fid_unique_full_hashes: int = 0
    fid_unique_signatures: int = 0
    fid_programs: int = 0
    fid_attempted: int = 0
    fid_added: int = 0
    fid_excluded: int = 0
    status: str = "requested"
    error: str = ""


class PipelineError(RuntimeError):
    pass


@dataclass(frozen=True)
class GhidraIdentity:
    version: str
    release: str
    build: str
    properties_sha256: str
    headless_path: str


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_executable(
    command: tuple[str, ...], environment: dict[str, str] | None = None
) -> Path:
    search_path = environment.get("PATH") if environment is not None else None
    candidate = shutil.which(command[0], path=search_path)
    if candidate is None:
        raise PipelineError(f"required executable is unavailable: {command[0]}")
    resolved = Path(candidate).resolve()
    if (
        resolved.name == "xcrun"
        and len(command) == 4
        and command[1:3] == ("--sdk", "macosx")
        and command[3] in {"clang", "ar", "ranlib"}
    ):
        try:
            located = subprocess.run(
                [str(resolved), "--sdk", "macosx", "--find", command[3]],
                env=environment,
                text=True,
                capture_output=True,
                timeout=30,
                check=True,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError) as error:
            raise PipelineError(
                f"could not resolve Apple SDK tool: {command[3]}"
            ) from error
        tool = Path(located)
        if not tool.is_absolute() or not tool.is_file():
            raise PipelineError(f"xcrun returned an invalid path for {command[3]}")
        return tool.resolve()
    return resolved


def command_text(command: Iterable[str]) -> str:
    return " ".join(command)


def run_command(
    command: list[str],
    *,
    cwd: Path | None,
    environment: dict[str, str],
    log_path: Path,
    timeout: int = 1800,
    verbose: bool = False,
) -> subprocess.CompletedProcess[str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started_at = utc_now()
    started_ns = time.monotonic_ns()
    outcome = "failed"
    returncode: int | None = None
    stdout = ""
    try:
        if verbose:
            print(f"    $ {command_text(command)}")
            process = subprocess.Popen(
                command,
                cwd=cwd,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            assert process.stdout is not None
            lines: list[str] = []
            # Streaming retains the historical behaviour. A fully silent
            # process cannot be timed out until stdout closes in this mode.
            for line in process.stdout:
                lines.append(line)
                print(f"    | {line.rstrip()}")
            process.stdout.close()
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                outcome = "timeout"
                stdout = "".join(lines)
                raise
            result = subprocess.CompletedProcess(
                command, returncode, "".join(lines), None
            )
        else:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
            returncode = result.returncode
        stdout = result.stdout or ""
        outcome = "completed" if result.returncode == 0 else "failed"
    except subprocess.TimeoutExpired as error:
        outcome = "timeout"
        if isinstance(error.stdout, bytes):
            stdout = error.stdout.decode("utf-8", errors="replace")
        elif isinstance(error.stdout, str):
            stdout = error.stdout
        raise
    finally:
        duration_ns = max(0, time.monotonic_ns() - started_ns)
        log_path.write_text(
            "\n".join(
                (
                    f"$ {command_text(command)}",
                    f"started_at_utc={started_at}",
                    f"finished_at_utc={utc_now()}",
                    f"duration_ns={duration_ns}",
                    f"outcome={outcome}",
                    f"returncode={returncode if returncode is not None else 'unavailable'}",
                    "",
                    stdout,
                )
            ),
            encoding="utf-8",
        )
    if result.returncode != 0:
        raise PipelineError(
            f"command failed ({result.returncode}); see {log_path}: "
            f"{command_text(command)}"
        )
    return result


def pipeline_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if name in PASSTHROUGH_ENVIRONMENT
    }
    environment.update(DETERMINISTIC_ENVIRONMENT)
    if extra:
        environment.update(extra)
    return environment


def _remove_generated_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def _recreate_directory(path: Path) -> None:
    _remove_generated_path(path)
    path.mkdir(parents=True)


def validate_generated_root(project_root: Path, path: Path, expected_name: str) -> Path:
    resolved_root = project_root.resolve()
    expected = resolved_root / expected_name
    if path.name != Path(expected_name).name or path.is_symlink():
        raise PipelineError(f"refusing unsafe generated root: {path}")
    if path.exists() and not path.is_dir():
        raise PipelineError(f"generated root is not a directory: {path}")
    resolved_path = path.resolve()
    if resolved_path != expected:
        raise PipelineError(
            f"generated root must resolve exactly to {expected}: {path}"
        )
    return resolved_path


def validate_generated_child(root: Path, path: Path, relative_name: str) -> Path:
    resolved_root = root.resolve()
    expected = resolved_root / relative_name
    if path.is_symlink() or path.resolve() != expected:
        raise PipelineError(
            f"refusing unsafe generated path; expected {expected}: {path}"
        )
    return expected


def _verify_library_archive(
    library: Library,
    archive: Path,
    timing: TimingFactory | None,
    *,
    fail_mismatch: bool,
) -> bool:
    with _timed(
        timing,
        "input-verification",
        "verifying pinned native-library source archive",
        {
            "input_kind": "source",
            "library": library.identifier,
            "expected_sha256": library.sha256,
            "bytes": archive.stat().st_size,
        },
    ) as metrics:
        observed = sha256(archive)
        matched = observed == library.sha256
        metrics.update({"observed_sha256": observed, "matched": matched})
        if fail_mismatch and not matched:
            raise PipelineError(
                f"source hash mismatch for {library.identifier}: "
                f"expected {library.sha256}, observed {observed}"
            )
        return matched


def download_library(
    library: Library,
    downloads: Path,
    *,
    content_addressed: bool = False,
    timing: TimingFactory | None = None,
    skipped: SkipCallback | None = None,
) -> Path:
    downloads.mkdir(parents=True, exist_ok=True)
    if content_addressed:
        inspection = inspect_cached(downloads, library.sha256)
        if inspection.state == "verified-cached":
            archive = inspection.path
            _skip(
                skipped,
                "source-acquire",
                "using shared cached pinned native-library source archive",
                {
                    "library": library.identifier,
                    "input_kind": "source",
                    "cache_hit": True,
                    "bytes": archive.stat().st_size,
                    "sha256": library.sha256,
                },
            )
        else:
            with _timed(
                timing,
                "source-acquire",
                "acquiring pinned native-library source archive into shared cache",
                {
                    "library": library.identifier,
                    "input_kind": "source",
                    "cache_hit": False,
                    "url": library.url,
                    "sha256": library.sha256,
                },
            ) as metrics:
                acquired = acquire_pinned(library.url, library.sha256, downloads)
                archive = acquired.path
                metrics.update(
                    {
                        "cache_hit": acquired.cache_hit,
                        "download_attempts": acquired.attempts,
                        "bytes": acquired.bytes,
                    }
                )
        _verify_library_archive(library, archive, timing, fail_mismatch=True)
        return archive

    archive = downloads / f"{library.identifier}.tar.gz"
    if archive.exists():
        if archive.is_file() and _verify_library_archive(
            library, archive, timing, fail_mismatch=False
        ):
            _skip(
                skipped,
                "source-acquire",
                "using cached pinned native-library source archive",
                {
                    "library": library.identifier,
                    "input_kind": "source",
                    "cache_hit": True,
                    "bytes": archive.stat().st_size,
                    "sha256": library.sha256,
                },
            )
            return archive
        archive.unlink()

    partial = archive.with_suffix(archive.suffix + ".partial")
    request = urllib.request.Request(
        library.url, headers={"User-Agent": f"fidb-poc/{__version__}"}
    )
    try:
        with _timed(
            timing,
            "source-acquire",
            "acquiring pinned native-library source archive",
            {
                "library": library.identifier,
                "input_kind": "source",
                "cache_hit": False,
                "url": library.url,
                "sha256": library.sha256,
            },
        ) as metrics:
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(request, timeout=120) as response:
                        with partial.open("wb") as output:
                            shutil.copyfileobj(response, output)
                    metrics["download_attempts"] = attempt + 1
                    break
                except HTTPError as error:
                    partial.unlink(missing_ok=True)
                    retryable = error.code == 429 or 500 <= error.code < 600
                    if not retryable or attempt == 2:
                        raise
                    time.sleep(2 ** (attempt + 1))
                except Exception:
                    partial.unlink(missing_ok=True)
                    raise
            metrics["bytes"] = partial.stat().st_size
        _verify_library_archive(library, partial, timing, fail_mismatch=True)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    partial.replace(archive)
    return archive


def _safe_member_path(destination: Path, member_name: str) -> Path:
    member = Path(member_name)
    if member.is_absolute() or ".." in member.parts:
        raise PipelineError(f"unsafe archive path: {member_name}")
    resolved = (destination / member).resolve()
    if destination.resolve() not in (resolved, *resolved.parents):
        raise PipelineError(f"archive member escapes destination: {member_name}")
    return resolved


def _safe_symlink_target(destination: Path, link_path: Path, link_name: str) -> Path:
    """Resolve a deferred archive symlink without permitting an escape."""

    link = Path(link_name)
    if link.is_absolute():
        raise PipelineError(f"unsafe archive symlink target: {link_name}")
    resolved = (link_path.parent / link).resolve()
    root = destination.resolve()
    if root not in (resolved, *resolved.parents):
        raise PipelineError(f"archive symlink target escapes destination: {link_name}")
    if not resolved.exists():
        raise PipelineError(f"archive symlink target does not exist: {link_name}")
    return resolved


def _extract_tar_members(archive: Path, staging: Path) -> tuple[int, int]:
    member_count = 0
    file_count = 0
    deferred_symlinks: list[tuple[Path, str]] = []
    deferred_directory_times: list[tuple[Path, int | float]] = []
    with tarfile.open(archive, "r:*") as source_tar:
        for member in source_tar.getmembers():
            member_count += 1
            target = _safe_member_path(staging, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                deferred_directory_times.append((target, member.mtime))
                continue
            if member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                deferred_symlinks.append((target, member.linkname))
                continue
            if not member.isfile():
                raise PipelineError(
                    f"unsupported archive member type for {member.name!r}"
                )
            file_count += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            input_stream = source_tar.extractfile(member)
            if input_stream is None:
                raise PipelineError(f"could not read archive member {member.name!r}")
            with input_stream, target.open("wb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
            os.utime(target, (member.mtime, member.mtime))

    for target, link_name in deferred_symlinks:
        _safe_symlink_target(staging, target, link_name)
        target.symlink_to(link_name)
        file_count += 1

    for target, modified_at in reversed(deferred_directory_times):
        os.utime(target, (modified_at, modified_at))
    return member_count, file_count


def _extract_zip_members(archive: Path, staging: Path) -> tuple[int, int]:
    member_count = 0
    file_count = 0
    deferred_symlinks: list[tuple[Path, str]] = []
    with zipfile.ZipFile(archive) as source_zip:
        for member in source_zip.infolist():
            if not member.filename:
                continue
            member_count += 1
            target = _safe_member_path(staging, member.filename)
            mode = member.external_attr >> 16
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if stat.S_ISLNK(mode):
                target.parent.mkdir(parents=True, exist_ok=True)
                deferred_symlinks.append(
                    (target, source_zip.read(member).decode("utf-8"))
                )
                continue
            file_type = stat.S_IFMT(mode)
            if file_type and file_type != stat.S_IFREG:
                raise PipelineError(
                    f"unsupported archive member type for {member.filename!r}"
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            with (
                source_zip.open(member) as input_stream,
                target.open("wb") as output_stream,
            ):
                shutil.copyfileobj(input_stream, output_stream)
            target.chmod(0o755 if mode & 0o111 else 0o644)
            file_count += 1

    for target, link_name in deferred_symlinks:
        _safe_symlink_target(staging, target, link_name)
        target.symlink_to(link_name)
        file_count += 1
    return member_count, file_count


def _seven_zip_records(archive: Path) -> list[dict[str, str]]:
    executable = shutil.which("7z") or shutil.which("7zz")
    if executable is None:
        raise PipelineError("7-Zip source archive requires the reviewed 7z tool")
    result = subprocess.run(
        (executable, "l", "-slt", "-ba", str(archive)),
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if result.returncode != 0:
        raise PipelineError(f"could not inspect 7-Zip source archive: {result.stderr}")
    records: list[dict[str, str]] = []
    for block in result.stdout.split("\n\n"):
        record = {}
        for line in block.splitlines():
            if " = " in line:
                key, value = line.split(" = ", 1)
                record[key] = value
        if "Path" in record:
            records.append(record)
    if not records:
        raise PipelineError("7-Zip source archive contains no members")
    return records


def _extract_seven_zip_members(archive: Path, staging: Path) -> tuple[int, int]:
    records = _seven_zip_records(archive)
    expected: dict[str, bool] = {}
    for record in records:
        name = record["Path"]
        _safe_member_path(staging, name)
        if name in expected:
            raise PipelineError(f"duplicate archive member path: {name}")
        if record.get("Encrypted") == "+":
            raise PipelineError(f"encrypted archive member is unsupported: {name}")
        attributes = record.get("Attributes", "")
        unix_mode = attributes.split()[-1] if attributes.split() else ""
        if unix_mode.startswith("l") or "Symbolic Link" in record:
            raise PipelineError(f"7-Zip source symlink is unsupported: {name}")
        expected[name] = attributes.startswith("D") or unix_mode.startswith("d")

    executable = shutil.which("7z") or shutil.which("7zz")
    assert executable is not None
    result = subprocess.run(
        (executable, "x", "-bd", "-y", f"-o{staging}", str(archive)),
        text=True,
        capture_output=True,
        timeout=600,
        check=False,
    )
    if result.returncode != 0:
        raise PipelineError(f"could not extract 7-Zip source archive: {result.stderr}")

    observed: dict[str, bool] = {}
    for path in staging.rglob("*"):
        relative = path.relative_to(staging).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise PipelineError(f"unsupported extracted 7-Zip member: {relative}")
        observed[relative] = stat.S_ISDIR(mode)
        if stat.S_ISREG(mode):
            path.chmod(0o755 if mode & 0o111 else 0o644)
    if observed != expected:
        raise PipelineError("7-Zip extraction did not match its inspected member set")
    return len(records), sum(not is_directory for is_directory in observed.values())


def extract_source(
    library: Library,
    archive: Path,
    sources: Path,
    *,
    timing: TimingFactory | None = None,
    verified: bool = False,
) -> Path:
    if not verified:
        _verify_library_archive(library, archive, timing, fail_mismatch=True)
    with _timed(
        timing,
        "source-extract",
        "extracting pinned native-library source archive",
        {"library": library.identifier, "archive_bytes": archive.stat().st_size},
    ) as metrics:
        sources.mkdir(parents=True, exist_ok=True)
        destination = sources / library.identifier
        member_count = 0
        file_count = 0
        with tempfile.TemporaryDirectory(
            prefix=f".{library.identifier}-", dir=sources
        ) as temporary:
            staging = Path(temporary) / library.identifier
            staging.mkdir()
            with archive.open("rb") as archive_stream:
                archive_magic = archive_stream.read(6)
            if tarfile.is_tarfile(archive):
                member_count, file_count = _extract_tar_members(archive, staging)
            elif zipfile.is_zipfile(archive):
                member_count, file_count = _extract_zip_members(archive, staging)
            elif archive_magic == b"7z\xbc\xaf'\x1c":
                member_count, file_count = _extract_seven_zip_members(archive, staging)
            else:
                raise PipelineError("unsupported native-library source archive")

            staged_root = staging / library.source_directory
            if not staged_root.is_dir():
                raise PipelineError(
                    f"archive for {library.identifier} did not contain "
                    f"{library.source_directory!r}"
                )
            _remove_generated_path(destination)
            staging.replace(destination)
        metrics.update(
            {"archive_member_count": member_count, "extracted_file_count": file_count}
        )
        return destination / library.source_directory


def executable_identity(
    command: tuple[str, ...],
    environment: dict[str, str],
    *,
    label: str,
) -> tuple[Path, str]:
    executable = resolve_executable(command, environment)
    identity_command = [*command, "--version"]
    if (
        len(command) == 4
        and Path(command[0]).name == "xcrun"
        and command[1:3] == ("--sdk", "macosx")
        and command[3] in {"ar", "ranlib"}
    ):
        identity_command = [*command[:3], "--show-sdk-version"]
    with tempfile.TemporaryDirectory(prefix=f"fidb-{label}-identity-") as temporary:
        result = subprocess.run(
            identity_command,
            cwd=temporary,
            env=environment,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
    version = "\n".join(
        part.strip() for part in (result.stdout, result.stderr) if part.strip()
    )
    if result.returncode != 0 or not version:
        raise PipelineError(f"could not identify {label}: {command_text(command)}")
    if identity_command[-1] == "--show-sdk-version":
        version = f"Apple macOS SDK {version}; tool={executable}"
    return executable, version


def compiler_identity(route: Route, environment: dict[str, str]) -> tuple[Path, str]:
    executable, version = executable_identity(
        route.compiler, environment, label="compiler"
    )
    missing_markers = [
        marker for marker in route.compiler_version_markers if marker not in version
    ]
    if missing_markers:
        raise PipelineError(
            f"compiler for {route.id} failed identity check; "
            f"missing version markers: {missing_markers}"
        )
    return executable, version


def _base_record(
    library: Library,
    route: Route,
    treatment: Treatment,
    detection: Detection,
) -> BuildRecord:
    return BuildRecord(
        library=library.name,
        version=library.version,
        route=route.id,
        treatment=treatment.id,
        sensitivity_factor=treatment.factor,
        treatment_description=treatment.description,
        target_os=route.target_os,
        architecture=route.architecture,
        binary_format=route.binary_format,
        detected_languages=";".join(detection.languages),
        detected_build_system=detection.build_system,
        detection_evidence=";".join(detection.evidence),
        source_url=library.url,
        source_sha256=library.sha256,
        build_input_pins=json.dumps(
            [row.pin() for row in library.build_inputs],
            sort_keys=True,
            separators=(",", ":"),
        ),
        compiler_command=command_text(route.compiler),
        compiler_flags=command_text(treatment.flags_for(route)),
        archiver_command=command_text(route.archiver),
        ranlib_command=command_text(route.ranlib),
        ghidra_language=route.ghidra_language,
        ghidra_compiler_spec=route.ghidra_compiler_spec,
    )


def _build_workspace_name(library: Library, route: Route, treatment: Treatment) -> str:
    cell_id = f"{library.identifier}-{route.id}-{treatment.id}"
    if route.target_os != "windows":
        return cell_id
    # Autoconf probes for MinGW binaries may run through Wine/binfmt. Wine's
    # working-directory bridge still has a much smaller practical path budget
    # than Linux; long treatment names previously made probe results vary.
    digest = hashlib.sha256(cell_id.encode("utf-8")).hexdigest()[:16]
    return f"{library.name}-{digest}"


def _stage_build_inputs(
    library: Library, prepared_inputs: Mapping[str, Path], cell_source: Path
) -> None:
    """Place only checksum-verified recipe inputs in fixed adapter locations."""

    for build_input in library.build_inputs:
        prepared = prepared_inputs.get(build_input.cache_key)
        if prepared is None:
            raise PipelineError(
                f"prepared build input is missing for {build_input.cache_key}"
            )
        if build_input.kind == "source-tree":
            destination = cell_source / "fidb-inputs" / build_input.identifier
            copy_pristine_source(prepared, destination)
        elif build_input.kind == "meson-package-cache":
            package_cache = cell_source / "subprojects/packagecache"
            package_cache.mkdir(parents=True, exist_ok=True)
            shutil.copy2(prepared, package_cache / build_input.filename)
        else:  # guarded by the recipe loader; retain a fail-closed runtime edge
            raise PipelineError(f"unsupported build input kind: {build_input.kind}")


def prepare_build_inputs(
    library: Library,
    downloads: Path,
    sources: Path,
    *,
    content_addressed: bool = False,
    timing: TimingFactory | None = None,
    skipped: SkipCallback | None = None,
) -> dict[str, Path]:
    """Acquire and prepare every checksum-pinned secondary recipe input."""

    prepared: dict[str, Path] = {}
    for build_input in library.build_inputs:
        archive = download_library(
            build_input,
            downloads,
            content_addressed=content_addressed,
            timing=timing,
            skipped=skipped,
        )
        if build_input.kind == "source-tree":
            prepared[build_input.cache_key] = extract_source(
                build_input,
                archive,
                sources,
                timing=timing,
                verified=True,
            )
        else:
            prepared[build_input.cache_key] = archive
    return prepared


def _extract_archive_objects(
    archive: Path,
    destination: Path,
    route: Route,
    environment: dict[str, str],
    log_path: Path,
) -> list[Path]:
    # Native archives are not consistent about the suffix used for a real
    # relocatable object. musl uses .lo and uClibc commonly uses .os; validate
    # the binary content later, but admit these established archive forms here.
    object_suffixes = {".o", ".obj", ".lo", ".os"}
    # llvm-windres emits genuine relocatable COFF objects with a conventional
    # .res suffix. Keep that route-specific form; binary-header validation
    # below remains the authority and rejects non-COFF resource payloads.
    if route.binary_format == "PE/COFF":
        object_suffixes.add(".res")
    listing = run_command(
        [*route.archiver, "t", str(archive)],
        cwd=archive.parent,
        environment=environment,
        log_path=log_path.with_name(f"{archive.name}-list.log"),
    ).stdout.splitlines()
    members = [name.strip() for name in listing if name.strip()]
    counts = Counter(members)
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    invalid_members = sorted(
        name
        for name in members
        if Path(name).name != name or Path(name).suffix.lower() not in object_suffixes
    )
    if invalid_members:
        raise PipelineError(
            f"archive {archive.name} has non-object or nested members: "
            f"{invalid_members}"
        )
    _recreate_directory(destination)
    run_command(
        [*route.archiver, "x", str(archive)],
        cwd=destination,
        environment=environment,
        log_path=log_path.with_name(f"{archive.name}-extract.log"),
    )
    observed_members = [name for name in members if name not in duplicates]
    if duplicates:
        with tempfile.TemporaryDirectory(
            prefix=f".{archive.name}-duplicates-", dir=destination.parent
        ) as temporary:
            extraction = Path(temporary)
            for member in duplicates:
                (destination / member).unlink(missing_ok=True)
                for occurrence in range(1, counts[member] + 1):
                    run_command(
                        [
                            *route.archiver,
                            "xN",
                            str(occurrence),
                            str(archive),
                            member,
                        ],
                        cwd=extraction,
                        environment=environment,
                        log_path=log_path.with_name(
                            f"{archive.name}-{member}-{occurrence}-extract.log"
                        ),
                    )
                    extracted = extraction / member
                    if not extracted.is_file():
                        raise PipelineError(
                            f"archive did not extract occurrence {occurrence} of {member}"
                        )
                    extracted.replace(destination / f"{occurrence:04d}-{member}")
                    observed_members.append(member)
    objects = sorted(
        path
        for path in destination.iterdir()
        if path.is_file() and path.suffix.lower() in object_suffixes
    )
    if not objects:
        raise PipelineError(f"archive {archive} contains no object members")
    if Counter(observed_members) != Counter(members):
        raise PipelineError(
            f"archive extraction did not reconcile for {archive.name}; "
            f"listed={sorted(members)}, extracted={sorted(observed_members)}"
        )
    unexpected = sorted(
        path.name
        for path in destination.iterdir()
        if not path.is_file()
        or (
            path.name not in members
            and not any(path.name.endswith(f"-{member}") for member in duplicates)
        )
    )
    if unexpected:
        raise PipelineError(
            f"archive extraction produced unexpected entries for {archive.name}: "
            f"{unexpected}"
        )
    normalized: list[Path] = []
    for path in objects:
        if path.suffix.lower() not in {".lo", ".os"}:
            normalized.append(path)
            continue
        destination_path = path.with_suffix(".o")
        if destination_path.exists():
            raise PipelineError(
                f"archive object suffix normalization collides for {path.name}"
            )
        path.rename(destination_path)
        normalized.append(destination_path)
    return normalized


def _validate_objects(
    objects: list[Path], route: Route, environment: dict[str, str]
) -> None:
    for object_path in objects:
        if route.binary_format == "PE/COFF":
            data = object_path.read_bytes()[:20]
            expected_machine = {"x86_64": 0x8664}.get(route.architecture)
            machine = int.from_bytes(data[:2], "little") if len(data) >= 2 else -1
            sections = int.from_bytes(data[2:4], "little") if len(data) >= 4 else 0
            optional_header = (
                int.from_bytes(data[16:18], "little") if len(data) >= 18 else -1
            )
            if (
                expected_machine is None
                or machine != expected_machine
                or sections == 0
                or optional_header != 0
            ):
                raise PipelineError(
                    f"{object_path.name} does not match route {route.id}: "
                    f"invalid COFF header (machine=0x{machine & 0xffff:04x}, "
                    f"sections={sections}, optional_header={optional_header})"
                )
            continue
        result = subprocess.run(
            ["file", "--brief", str(object_path)],
            env=environment,
            text=True,
            capture_output=True,
            check=True,
        )
        missing = _missing_file_markers(result.stdout, route.object_file_markers)
        if missing:
            raise PipelineError(
                f"{object_path.name} does not match route {route.id}: "
                f"{result.stdout.strip()} (missing {missing})"
            )


def _validate_linked_output(
    output: Path, route: Route, environment: dict[str, str]
) -> None:
    result = subprocess.run(
        ["file", "--brief", str(output)],
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    )
    missing = _missing_file_markers(result.stdout, route.linked_file_markers)
    if missing:
        raise PipelineError(
            f"{output.name} does not match linked route {route.id}: "
            f"{result.stdout.strip()} (missing {missing})"
        )


_FILE_MARKER_EQUIVALENTS = {
    "Intel 80386": ("Intel 80386", "Intel i386"),
}


def _missing_file_markers(description: str, markers: tuple[str, ...]) -> list[str]:
    """Return unmatched ABI markers, accepting only reviewed `file` aliases."""

    return [
        marker
        for marker in markers
        if not any(
            candidate in description
            for candidate in _FILE_MARKER_EQUIVALENTS.get(marker, (marker,))
        )
    ]


def build_library(
    library: Library,
    route: Route,
    treatment: Treatment,
    detection: Detection,
    source_root: Path,
    work: Path,
    logs: Path,
    verbose: bool = False,
    *,
    build_inputs: dict[str, Path] | None = None,
    build_jobs_per_cell: int = 4,
    timing: TimingFactory | None = None,
    skipped: SkipCallback | None = None,
) -> tuple[BuildRecord, list[Path]]:
    record = _base_record(library, route, treatment, detection)
    if route.toolchain_state == "unavailable":
        record.status = "unsupported"
        record.error = route.toolchain_blocker
        _skip(
            skipped,
            "compile",
            "managed toolchain route is unavailable",
            {"library": library.identifier, "route": route.id},
        )
        return record, []
    if not library.applies_to(route):
        record.status = "unsupported"
        record.error = "library recipe is not reviewed for this route"
        _skip(
            skipped,
            "compile",
            "native library recipe does not apply to route",
            {"library": library.identifier, "route": route.id},
        )
        return record, []
    if not treatment.applies_to(route):
        record.status = "unsupported"
        record.error = "treatment is not valid for this route"
        _skip(
            skipped,
            "compile",
            "native treatment does not apply to route",
            {
                "library": library.identifier,
                "route": route.id,
                "treatment": treatment.id,
            },
        )
        return record, []
    cell_id = f"{library.identifier}-{route.id}-{treatment.id}"
    build_root = work / "builds" / _build_workspace_name(library, route, treatment)
    _remove_generated_path(build_root)
    cell_source = copy_pristine_source(source_root, build_root / "source")
    _stage_build_inputs(library, build_inputs or {}, cell_source)
    prepare_build_workspace(
        detection.build_system,
        route=route,
        compiler_flags=treatment.flags_for(route),
        source_root=cell_source,
    )
    objects_root = build_root / "objects"
    environment = pipeline_environment(
        build_environment(
            detection.build_system,
            route=route,
            compiler_flags=treatment.flags_for(route),
        )
    )
    host_compiler = environment.get("CC_FOR_BUILD")
    if host_compiler:
        host_path, host_version = executable_identity(
            (host_compiler,), environment, label="host compiler"
        )
        record.host_compiler_command = host_compiler
        record.host_compiler_path = str(host_path)
        record.host_compiler_sha256 = sha256(host_path)
        record.host_compiler_version = host_version.replace("\n", " | ")
    compiler_path, compiler_version = compiler_identity(route, environment)
    archiver_path, archiver_version = executable_identity(
        route.archiver, environment, label="archiver"
    )
    ranlib_path, ranlib_version = executable_identity(
        route.ranlib, environment, label="ranlib"
    )
    commands = build_commands(
        detection.build_system,
        route=route,
        compiler_flags=treatment.flags_for(route),
        jobs=build_jobs_per_cell,
        source_root=cell_source,
    )
    _skip(
        skipped,
        "patch",
        "native reviewed adapter has no patch phase",
        {"library": library.identifier, "patch_count": 0},
    )

    def command_stage(command: tuple[str, ...]) -> str:
        if (
            "configure" in command
            or command[:2] == ("cmake", "-S")
            or command[:2] == ("meson", "setup")
        ):
            return "configure"
        return "compile"

    if not any(command_stage(command) == "configure" for command in commands):
        _skip(
            skipped,
            "configure",
            "native reviewed adapter has no configure command",
            {"library": library.identifier, "adapter": detection.build_system},
        )
    for index, command in enumerate(commands, start=1):
        stage = command_stage(command)
        with _timed(
            timing,
            stage,
            f"running reviewed native {stage} command",
            {
                "library": library.identifier,
                "route": route.id,
                "treatment": treatment.id,
                "adapter": detection.build_system,
                "command_index": index,
                "command_count": len(commands),
                "jobs": 4,
            },
        ):
            run_command(
                list(command),
                cwd=cell_source,
                environment=environment,
                log_path=logs / "build" / f"{cell_id}-{index:02d}.log",
                timeout=3600,
                verbose=verbose,
            )

    with _timed(
        timing,
        "archive-object-selection",
        "selecting native static archives and analysis objects",
        {"library": library.identifier, "treatment_phase": treatment.phase},
    ) as selection_metrics:
        archives = find_static_archives(cell_source, library.static_archives)
        selection_metrics.update(
            {
                "archive_count": len(archives),
                "archive_bytes": sum(path.stat().st_size for path in archives),
            }
        )
        if treatment.phase == "compile":
            analysis_artifacts: list[Path] = []
            for index, archive in enumerate(archives, start=1):
                analysis_artifacts.extend(
                    _extract_archive_objects(
                        archive,
                        objects_root / f"{index:02d}-{archive.stem}",
                        route,
                        environment,
                        logs / "archive" / cell_id / archive.name,
                    )
                )
            artifact_kind = "archive_members"
        else:
            artifact_kind = "linked_library"
        selection_metrics.update(
            {
                "analysis_artifact_kind": artifact_kind,
                "object_count": (
                    len(analysis_artifacts) if treatment.phase == "compile" else 0
                ),
                "object_bytes": (
                    sum(path.stat().st_size for path in analysis_artifacts)
                    if treatment.phase == "compile"
                    else 0
                ),
            }
        )

    if treatment.phase != "compile":
        linked_root = build_root / "linked"
        linked_root.mkdir(parents=True, exist_ok=True)
        linked_output = linked_root / f"{library.name}{route.linked_suffix}"
        command = linked_output_command(
            route=route,
            treatment=treatment,
            archives=archives,
            output=linked_output,
        )
        with _timed(
            timing,
            "compile",
            "linking reviewed native analysis artifact",
            {
                "library": library.identifier,
                "route": route.id,
                "treatment": treatment.id,
                "archive_count": len(archives),
            },
        ):
            run_command(
                list(command),
                cwd=build_root,
                environment=environment,
                log_path=logs / "link" / f"{cell_id}.log",
                timeout=3600,
                verbose=verbose,
            )
        analysis_artifacts = [linked_output]

    with _timed(
        timing,
        "artifact-validation",
        "validating native analysis artifacts",
        {
            "library": library.identifier,
            "route": route.id,
            "analysis_artifact_kind": artifact_kind,
            "object_count": len(analysis_artifacts),
        },
    ):
        if treatment.phase == "compile":
            _validate_objects(analysis_artifacts, route, environment)
        else:
            _validate_linked_output(analysis_artifacts[0], route, environment)

    record.compiler_path = str(compiler_path)
    record.compiler_sha256 = sha256(compiler_path)
    record.compiler_version = compiler_version.replace("\n", " | ")
    record.archiver_path = str(archiver_path)
    record.archiver_sha256 = sha256(archiver_path)
    record.archiver_version = archiver_version.replace("\n", " | ")
    record.ranlib_path = str(ranlib_path)
    record.ranlib_sha256 = sha256(ranlib_path)
    record.ranlib_version = ranlib_version.replace("\n", " | ")
    record.static_archive_path = ";".join(
        str(path.relative_to(work.parent)) for path in archives
    )
    record.static_archive_sha256 = ";".join(sha256(path) for path in archives)
    record.analysis_artifact_kind = artifact_kind
    record.analysis_artifact_path = ";".join(
        str(path.relative_to(work.parent)) for path in analysis_artifacts
    )
    record.analysis_artifact_sha256 = ";".join(
        sha256(path) for path in analysis_artifacts
    )
    record.object_count = len(analysis_artifacts)
    record.status = "built"
    return record, analysis_artifacts


def find_ghidra() -> tuple[Path, Path]:
    configured = os.environ.get("GHIDRA_HEADLESS")
    candidates = [Path(configured)] if configured else []
    if STANDARD_GHIDRA_HEADLESS not in candidates:
        candidates.append(STANDARD_GHIDRA_HEADLESS)
    candidates.extend(
        sorted(
            Path("/opt/homebrew/Cellar/ghidra").glob(
                "*/libexec/support/analyzeHeadless"
            ),
            reverse=True,
        )
    )
    for headless in candidates:
        if headless.is_file():
            return headless, headless.parent.parent
    raise PipelineError("Ghidra analyzeHeadless was not found; set GHIDRA_HEADLESS")


def find_pyghidra(headless: Path) -> Path:
    # Still used by language_probe.py's separate subprocess-based probe flow;
    # _populate_group no longer needs it (see ghidra_fid.py).
    launcher = headless.with_name("pyghidraRun")
    if launcher.is_file():
        return launcher
    raise PipelineError(
        f"Ghidra PyGhidra launcher was not found beside {headless}; "
        "install Ghidra 12 or later"
    )


def _require_executable_file(path: Path, label: str) -> Path:
    if not path.is_file() or not os.access(path, os.X_OK):
        raise PipelineError(f"{label} is not executable: {path}")
    return path


def ghidra_identity(headless: Path, ghidra_home: Path) -> GhidraIdentity:
    properties_path = ghidra_home / "Ghidra/application.properties"
    if not properties_path.is_file():
        raise PipelineError(
            f"Ghidra application properties were not found: {properties_path}"
        )
    properties = {}
    for raw_line in properties_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        properties[name.strip()] = value.strip()
    required = {
        "version": properties.get("application.version", ""),
        "release": properties.get("application.release.name", ""),
        "build": properties.get("application.build.date", ""),
    }
    missing = sorted(name for name, value in required.items() if not value)
    if missing:
        raise PipelineError(
            f"Ghidra application properties are missing: {', '.join(missing)}"
        )
    return GhidraIdentity(
        version=required["version"],
        release=required["release"],
        build=required["build"],
        properties_sha256=sha256(properties_path),
        headless_path=str(headless.resolve()),
    )


def java_identity(environment: dict[str, str]) -> tuple[Path, str, int]:
    java_home = environment.get("JAVA_HOME")
    if java_home:
        configured = Path(java_home) / "bin/java"
        if not configured.is_file() or not os.access(configured, os.X_OK):
            raise PipelineError(
                f"JAVA_HOME does not contain executable bin/java: {java_home}"
            )
        executable = configured.resolve()
    else:
        executable = resolve_executable(("java",), environment)
    result = subprocess.run(
        [str(executable), "-version"],
        env=environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    match = re.search(r'version\s+"(?P<version>\d+(?:\.\d+)*)', output)
    if result.returncode != 0 or match is None:
        raise PipelineError(f"could not identify Java runtime: {output or executable}")
    version = match.group("version")
    components = version.split(".")
    major = int(components[1] if components[0] == "1" else components[0])
    if major < 21:
        raise PipelineError(
            f"Ghidra requires Java 21 or later; found Java {version} at {executable}"
        )
    return executable, version, major


def pyghidra_identity() -> str:
    # PyGhidra now runs in-process (see ghidra_fid.py), so its version is simply
    # this interpreter's installed package metadata, not a probed subprocess.
    try:
        return importlib.metadata.version("pyghidra")
    except importlib.metadata.PackageNotFoundError as error:
        raise PipelineError("could not identify installed pyghidra package") from error


def ghidra_environment(project_root: Path) -> dict[str, str]:
    project_root.mkdir(parents=True, exist_ok=True)
    xdg_directories = {
        "XDG_CONFIG_HOME": project_root / ".config",
        "XDG_CACHE_HOME": project_root / ".cache",
        "XDG_DATA_HOME": project_root / ".local/share",
        "XDG_STATE_HOME": project_root / ".local/state",
        "XDG_RUNTIME_DIR": project_root / ".runtime",
    }
    for directory in xdg_directories.values():
        directory.mkdir(parents=True, exist_ok=True)
    xdg_directories["XDG_RUNTIME_DIR"].chmod(0o700)
    inherited_java_options = os.environ.get("JAVA_TOOL_OPTIONS", "").strip()
    java_tool_options = " ".join(
        part
        for part in (
            inherited_java_options,
            f"-Duser.home={project_root.resolve()}",
        )
        if part
    )
    environment = pipeline_environment(
        {
            "GHIDRA_USER_HOME": str(project_root.resolve()),
            "HOME": str(project_root.resolve()),
            **{
                name: str(directory.resolve())
                for name, directory in xdg_directories.items()
            },
            "JAVA_TOOL_OPTIONS": java_tool_options,
        }
    )
    java_home = Path("/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home")
    if "JAVA_HOME" not in environment and java_home.is_dir():
        environment["JAVA_HOME"] = str(java_home)
        environment["PATH"] = f"{java_home / 'bin'}:{environment['PATH']}"
    return environment


def _validate_population_report(
    populations: list[dict],
    libraries: list[Library],
    group_id: str,
    output_directory: Path,
    expected_program_counts: dict[str, int],
) -> dict[str, dict]:
    expected_names = [library.name for library in libraries]
    observed_names = [row.get("library") for row in populations]
    if Counter(observed_names) != Counter(expected_names):
        raise PipelineError(
            "Ghidra population report does not match the requested libraries; "
            f"expected={sorted(expected_names)}, observed={sorted(observed_names)}"
        )

    by_library = {row["library"]: row for row in populations}
    for library in libraries:
        row = by_library[library.name]
        expected_fidb = (
            output_directory / f"{library.identifier}-{group_id}.fidb"
        ).resolve()
        expected_signatures = (
            output_directory / f"{library.identifier}-{group_id}.fid-signatures.jsonl"
        ).resolve()
        observed_fidb = Path(row.get("fidb_path", "")).resolve()
        observed_signatures = Path(row.get("fid_signatures_path", "")).resolve()
        expected_identity = {
            "library": library.name,
            "version": library.version,
            "variant": group_id,
        }
        for field, expected in expected_identity.items():
            if row.get(field) != expected:
                raise PipelineError(
                    f"Ghidra population report has the wrong {field} for "
                    f"{library.identifier}: expected={expected!r}, "
                    f"observed={row.get(field)!r}"
                )
        if observed_fidb != expected_fidb:
            raise PipelineError(
                f"Ghidra population report points at an unexpected FIDB for "
                f"{library.identifier}: {observed_fidb}"
            )
        if observed_signatures != expected_signatures:
            raise PipelineError(
                f"Ghidra population report points at unexpected signatures for "
                f"{library.identifier}: {observed_signatures}"
            )

        counts = {
            field: row.get(field)
            for field in ("program_count", "attempted", "added", "excluded")
        }
        if any(type(value) is not int or value < 0 for value in counts.values()):
            raise PipelineError(
                f"Ghidra population report has invalid counts for "
                f"{library.identifier}: {counts}"
            )
        if counts["program_count"] == 0 or counts["attempted"] == 0:
            raise PipelineError(
                f"Ghidra population report is empty for {library.identifier}"
            )
        expected_program_count = expected_program_counts.get(library.name)
        if expected_program_count is None:
            raise PipelineError(
                f"missing intended program count for {library.identifier}"
            )
        if counts["program_count"] != expected_program_count:
            raise PipelineError(
                f"Ghidra program count does not match the submitted artifacts for "
                f"{library.identifier}: expected={expected_program_count}, "
                f"observed={counts['program_count']}"
            )
        if counts["attempted"] != counts["added"] + counts["excluded"]:
            raise PipelineError(
                f"Ghidra population counts do not reconcile for "
                f"{library.identifier}: {counts}"
            )
        if counts["added"] == 0:
            raise PipelineError(f"Ghidra added no signatures for {library.identifier}")
        if not expected_fidb.is_file() or expected_fidb.stat().st_size == 0:
            raise PipelineError(f"Ghidra did not produce a non-empty {expected_fidb}")
        signature_counts = {
            field: row.get(field)
            for field in ("records", "unique_full_hashes", "unique_signatures")
        }
        if any(
            type(value) is not int or value <= 0 for value in signature_counts.values()
        ):
            raise PipelineError(
                f"Ghidra signature export has invalid counts for "
                f"{library.identifier}: {signature_counts}"
            )
        if (
            signature_counts["records"] > counts["added"]
            or signature_counts["unique_full_hashes"] > signature_counts["records"]
            or signature_counts["unique_signatures"] > signature_counts["records"]
        ):
            raise PipelineError(
                f"Ghidra signature counts do not reconcile for "
                f"{library.identifier}: {signature_counts}, added={counts['added']}"
            )
        if not expected_signatures.is_file() or expected_signatures.stat().st_size == 0:
            raise PipelineError(
                f"Ghidra did not produce non-empty signatures: {expected_signatures}"
            )
    return by_library


def _populate_group(
    configuration: Configuration,
    project_root: Path,
    route: Route,
    treatment: Treatment,
    records: dict[tuple[str, str, str], BuildRecord],
    objects: dict[tuple[str, str, str], list[Path]],
    verbose: bool = False,
    *,
    timing: TimingFactory | None = None,
) -> None:
    group_id = f"{route.id}-{treatment.id}"
    projects = project_root / "work/ghidra/projects" / group_id
    references = project_root / "work/ghidra/references" / route.id / treatment.id
    candidates = project_root / "work/ghidra/candidates" / group_id
    output_fidb = project_root / "artifacts/libs/fidb"
    output_signatures = project_root / "artifacts/libs/fid-signatures"
    output_fidb.mkdir(parents=True, exist_ok=True)
    output_signatures.mkdir(parents=True, exist_ok=True)
    _recreate_directory(projects)
    _recreate_directory(references)
    _recreate_directory(candidates)
    # Shared across every route/treatment group in this run: the JVM can only
    # start once per process, so isolation is scoped to the whole `execute()`
    # run rather than per group (see ghidra_fid.ensure_started).
    user_root = project_root / "work/ghidra/user"
    user_root.mkdir(parents=True, exist_ok=True)

    available = []
    expected_program_counts: dict[str, int] = {}
    for library in configuration.libraries:
        key = (library.identifier, route.id, treatment.id)
        if records[key].status != "built":
            continue
        available.append(library)
        expected_program_counts[library.name] = len(objects[key])
        if not objects[key]:
            raise PipelineError(
                f"no analysis artifacts were submitted for {library.identifier}"
            )
    if not available:
        return

    with _timed(
        timing,
        "ghidra-startup",
        "initializing isolated Ghidra JVM",
        {"route": route.id, "treatment": treatment.id},
    ) as startup_metrics:
        headless, ghidra_home = find_ghidra()
        _require_executable_file(headless, "Ghidra analyzeHeadless")
        identity = ghidra_identity(headless, ghidra_home)
        environment = ghidra_environment(user_root)
        java, java_version, java_major = java_identity(environment)
        pyghidra_version = pyghidra_identity()
        started_now = ghidra_fid.ensure_started(ghidra_home, environment)
        startup_metrics.update(
            {
                "ghidra_version": identity.version,
                "java_major": java_major,
                "pyghidra_version": pyghidra_version,
                "jvm_started_now": started_now,
            }
        )
    for library in available:
        key = (library.identifier, route.id, treatment.id)
        record = records[key]
        record.ghidra_version = identity.version
        record.ghidra_release = identity.release
        record.ghidra_build = identity.build
        record.ghidra_application_properties_sha256 = identity.properties_sha256
        record.ghidra_headless_path = identity.headless_path
        record.pyghidra_version = pyghidra_version
        record.java_path = str(java)
        record.java_version = java_version

    populations = []
    for library in available:
        key = (library.identifier, route.id, treatment.id)
        library_folder = references / library.identifier
        library_folder.mkdir(parents=True, exist_ok=True)
        staged_objects = []
        for index, object_path in enumerate(objects[key], start=1):
            destination = library_folder / f"{index:04d}-{object_path.name}"
            shutil.copy2(object_path, destination)
            staged_objects.append(destination)

        candidate_fidb = candidates / f"{library.identifier}-{group_id}.fidb"
        project_name = f"FIDB_{library.identifier}_{group_id}".replace("-", "_")
        result = ghidra_fid.build_library_fidb(
            objects=staged_objects,
            project_dir=projects / library.identifier,
            project_name=project_name,
            output=candidate_fidb,
            library=library.name,
            version=library.version,
            variant=group_id,
            language=route.ghidra_language,
            compiler_spec=route.ghidra_compiler_spec,
            timing=timing,
        )
        candidate_signatures = candidates / (
            f"{library.identifier}-{group_id}.fid-signatures.jsonl"
        )
        signature_counts = ghidra_fid.export_fid_signatures(
            candidate_fidb, candidate_signatures, route.ghidra_language
        )
        populations.append(
            {
                "library": library.name,
                "version": library.version,
                "variant": group_id,
                "fidb_path": str(candidate_fidb.resolve()),
                "fid_signatures_path": str(candidate_signatures.resolve()),
                **signature_counts,
                "program_count": result["programs"],
                "attempted": result["attempted"],
                "added": result["added"],
                "excluded": result["excluded"],
            }
        )

    with _timed(
        timing,
        "fid-validation",
        "validating native Ghidra FID population",
        {"library_count": len(available), "population_count": len(populations)},
    ) as validation_metrics:
        by_library = _validate_population_report(
            populations,
            available,
            group_id,
            candidates,
            expected_program_counts,
        )
        validation_metrics.update(
            {
                "programs": sum(int(item["program_count"]) for item in populations),
                "attempted": sum(int(item["attempted"]) for item in populations),
                "added": sum(int(item["added"]) for item in populations),
                "excluded": sum(int(item["excluded"]) for item in populations),
            }
        )
    with _timed(
        timing,
        "fidb-export",
        "publishing packed native FIDB artifacts",
        {"library_count": len(available)},
    ) as export_metrics:
        exported_bytes = 0
        for library in available:
            population = by_library[library.name]
            candidate_fidb = Path(population["fidb_path"])
            final_fidb = output_fidb / candidate_fidb.name
            candidate_fidb.replace(final_fidb)
            candidate_signatures = Path(population["fid_signatures_path"])
            final_signatures = output_signatures / candidate_signatures.name
            candidate_signatures.replace(final_signatures)
            exported_bytes += final_fidb.stat().st_size
            exported_bytes += final_signatures.stat().st_size
            population["fidb_path"] = str(final_fidb.resolve())
            population["fid_signatures_path"] = str(final_signatures.resolve())
        export_metrics["bytes"] = exported_bytes
    for library in available:
        key = (library.identifier, route.id, treatment.id)
        record = records[key]
        population = by_library[library.name]
        fidb = Path(population["fidb_path"])
        record.fidb_path = str(fidb.resolve().relative_to(project_root.resolve()))
        record.fidb_sha256 = sha256(fidb)
        record.fidb_bytes = fidb.stat().st_size
        signatures = Path(population["fid_signatures_path"])
        record.fid_signatures_path = str(
            signatures.resolve().relative_to(project_root.resolve())
        )
        record.fid_signatures_sha256 = sha256(signatures)
        record.fid_signature_records = population["records"]
        record.fid_unique_full_hashes = population["unique_full_hashes"]
        record.fid_unique_signatures = population["unique_signatures"]
        record.fid_programs = population["program_count"]
        record.fid_attempted = population["attempted"]
        record.fid_added = population["added"]
        record.fid_excluded = population["excluded"]
        record.status = "complete"


def populate_fidbs(
    configuration: Configuration,
    project_root: Path,
    records: dict[tuple[str, str, str], BuildRecord],
    objects: dict[tuple[str, str, str], list[Path]],
    verbose: bool = False,
    *,
    timing: TimingFactory | None = None,
) -> None:
    for route in configuration.routes:
        for treatment in configuration.treatments:
            group_keys = [
                (library.identifier, route.id, treatment.id)
                for library in configuration.libraries
            ]
            if not any(records[key].status == "built" for key in group_keys):
                continue
            try:
                _populate_group(
                    configuration,
                    project_root,
                    route,
                    treatment,
                    records,
                    objects,
                    verbose=verbose,
                    timing=timing,
                )
            except (
                KeyError,
                OSError,
                PipelineError,
                TypeError,
                ValueError,
                subprocess.SubprocessError,
            ) as error:
                group_id = f"{route.id}-{treatment.id}"
                _remove_generated_path(
                    project_root / "work/ghidra/candidates" / group_id
                )
                for library, key in zip(configuration.libraries, group_keys):
                    partial_fidb = (
                        project_root
                        / "artifacts/libs/fidb"
                        / f"{library.identifier}-{group_id}.fidb"
                    )
                    partial_fidb.unlink(missing_ok=True)
                    partial_signatures = (
                        project_root
                        / "artifacts/libs/fid-signatures"
                        / f"{library.identifier}-{group_id}.fid-signatures.jsonl"
                    )
                    partial_signatures.unlink(missing_ok=True)
                    if records[key].status in {"built", "complete"}:
                        records[key].status = "fid_failed"
                        records[key].error = str(error)
                        records[key].fidb_path = ""
                        records[key].fidb_sha256 = ""
                        records[key].fidb_bytes = 0
                        records[key].fid_signatures_path = ""
                        records[key].fid_signatures_sha256 = ""
                        records[key].fid_signature_records = 0
                        records[key].fid_unique_full_hashes = 0
                        records[key].fid_unique_signatures = 0
                        records[key].fid_programs = 0
                        records[key].fid_attempted = 0
                        records[key].fid_added = 0
                        records[key].fid_excluded = 0


def write_manifest(records: Iterable[BuildRecord], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows = [asdict(record) for record in records]
    if not rows:
        raise PipelineError("cannot write an empty manifest")
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
            stream.flush()
            os.fsync(stream.fileno())
        temporary_path.chmod(0o644)
        temporary_path.replace(destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def plan(configuration: Configuration) -> list[str]:
    cells = [
        (library, route, treatment)
        for library in configuration.libraries
        for route in configuration.routes
        for treatment in configuration.treatments
    ]
    runnable = sum(
        library.applies_to(route)
        and treatment.applies_to(route)
        and route.toolchain_state != "unavailable"
        for library, route, treatment in cells
    )
    lines = [
        f"Plan: {len(configuration.libraries)} libraries; "
        f"{len(configuration.routes)} routes; "
        f"{len(configuration.treatments)} treatments; "
        f"{len(cells)} cells ({runnable} runnable)"
    ]
    for library, route, treatment in cells:
        status = (
            "runnable"
            if library.applies_to(route)
            and treatment.applies_to(route)
            and route.toolchain_state != "unavailable"
            else "unsupported"
        )
        lines.append(f"- {library.identifier} | {route.id} | {treatment.id} | {status}")
    return lines


def execute(
    configuration: Configuration,
    project_root: Path,
    progress: Callable[[str], None] | None = None,
    verbose: bool = False,
    *,
    build_jobs_per_cell: int = 4,
    source_downloads: Path | None = None,
    timing: TimingFactory | None = None,
    skipped: SkipCallback | None = None,
) -> Path:
    if build_jobs_per_cell < 1 or build_jobs_per_cell > 32:
        raise ValueError("build jobs per cell must be between 1 and 32")
    announce = progress or (lambda _: None)
    _skip(
        skipped,
        "toolchain-acquire",
        "native route uses an installed reviewed toolchain",
        {"download_required": False, "route_count": len(configuration.routes)},
    )
    _skip(
        skipped,
        "toolchain-extract",
        "installed native toolchain requires no extraction",
        {"extraction_required": False, "route_count": len(configuration.routes)},
    )
    downloads = (
        source_downloads.resolve()
        if source_downloads is not None
        else project_root / "work/downloads"
    )
    sources = project_root / "work/sources"
    work = project_root / "work"
    logs = work / "logs"
    output = project_root / "artifacts" / "libs"
    manifest = output / "fidb_manifest.csv"
    validate_generated_root(project_root, work, "work")
    validate_generated_root(project_root, output, "artifacts/libs")
    generated_children = (
        (work, sources, "sources"),
        (work, work / "builds", "builds"),
        (work, logs, "logs"),
        (work, work / "ghidra", "ghidra"),
        (output, output / "fidb", "fidb"),
        (output, output / "fid-signatures", "fid-signatures"),
        (output, manifest, "fidb_manifest.csv"),
    )
    if source_downloads is None:
        generated_children = ((work, downloads, "downloads"), *generated_children)
    for generated_root, path, relative_name in generated_children:
        validate_generated_child(generated_root, path, relative_name)
    if downloads.exists() and not downloads.is_dir():
        raise PipelineError(f"download cache is not a directory: {downloads}")
    if manifest.exists() and not manifest.is_file():
        raise PipelineError(f"manifest path is not a file: {manifest}")
    downloads.mkdir(parents=True, exist_ok=True)
    _recreate_directory(sources)
    _recreate_directory(work / "builds")
    _recreate_directory(logs)
    _recreate_directory(work / "ghidra")
    _recreate_directory(output / "fidb")
    _recreate_directory(output / "fid-signatures")
    manifest.unlink(missing_ok=True)
    records: dict[tuple[str, str, str], BuildRecord] = {}
    object_sets: dict[tuple[str, str, str], list[Path]] = {}
    source_roots: dict[str, Path] = {}
    build_input_roots: dict[str, dict[str, Path]] = {}
    detections: dict[str, Detection] = {}

    for index, library in enumerate(configuration.libraries, start=1):
        announce(
            f"[source {index}/{len(configuration.libraries)}] " f"{library.identifier}"
        )
        build_input_roots[library.identifier] = prepare_build_inputs(
            library,
            downloads,
            sources / "build-inputs",
            content_addressed=source_downloads is not None,
            timing=timing,
            skipped=skipped,
        )
        archive = download_library(
            library,
            downloads,
            content_addressed=source_downloads is not None,
            timing=timing,
            skipped=skipped,
        )
        source_root = extract_source(
            library, archive, sources, timing=timing, verified=True
        )
        with _timed(
            timing,
            "artifact-validation",
            "validating extracted native-library project",
            {"library": library.identifier},
        ) as detection_metrics:
            try:
                detection = detect_project(library, source_root)
            except AdapterError as error:
                raise PipelineError(str(error)) from error
            detection_metrics.update(
                {
                    "build_system": detection.build_system,
                    "languages": list(detection.languages),
                }
            )
        source_roots[library.identifier] = source_root
        detections[library.identifier] = detection
        announce(
            f"  verified: {detection.build_system}; "
            f"languages={','.join(detection.languages)}"
        )

    cell_count = (
        len(configuration.libraries)
        * len(configuration.routes)
        * len(configuration.treatments)
    )
    cell_index = 0
    for library in configuration.libraries:
        for route in configuration.routes:
            for treatment in configuration.treatments:
                cell_index += 1
                key = (library.identifier, route.id, treatment.id)
                announce(
                    f"[build {cell_index}/{cell_count}] {library.identifier} | "
                    f"{route.id} | {treatment.id}"
                )
                try:
                    record, built_objects = build_library(
                        library,
                        route,
                        treatment,
                        detections[library.identifier],
                        source_roots[library.identifier],
                        work,
                        logs,
                        verbose=verbose,
                        build_inputs=build_input_roots[library.identifier],
                        build_jobs_per_cell=build_jobs_per_cell,
                        timing=timing,
                        skipped=skipped,
                    )
                except (
                    AdapterError,
                    OSError,
                    PipelineError,
                    subprocess.SubprocessError,
                ) as error:
                    record = _base_record(
                        library, route, treatment, detections[library.identifier]
                    )
                    record.status = "build_failed"
                    record.error = str(error)
                    built_objects = []
                records[key] = record
                object_sets[key] = built_objects
                visible_status = (
                    "compiled" if record.status == "built" else record.status
                )
                announce(f"  {visible_status}")

    announce("[ghidra] generating candidate FIDBs")
    populate_fidbs(
        configuration,
        project_root,
        records,
        object_sets,
        verbose=verbose,
        timing=timing,
    )
    ordered = [
        records[(library.identifier, route.id, treatment.id)]
        for library in configuration.libraries
        for route in configuration.routes
        for treatment in configuration.treatments
    ]
    write_manifest(ordered, manifest)
    outcomes = Counter(record.status for record in ordered)
    summary = ", ".join(
        f"{status}={count}" for status, count in sorted(outcomes.items())
    )
    announce(f"Result: {summary}")
    announce(f"Manifest: {manifest}")
    incomplete = [record for record in ordered if record.status != "complete"]
    if incomplete:
        details = ", ".join(
            f"{record.library}/{record.route}/{record.treatment}={record.status}"
            for record in incomplete
        )
        raise PipelineError(
            f"pipeline did not complete every requested cell; {details}; "
            f"manifest retained at {manifest}"
        )
    return manifest


def doctor(configuration: Configuration, project_root: Path) -> list[str]:
    messages = []
    environment = pipeline_environment()
    required_tools = {
        name: resolve_executable((name,), environment)
        for name in ("file", "make", "sh")
    }
    messages.append(
        "build-tools: "
        + " ".join(f"{name}={path}" for name, path in required_tools.items())
    )
    for route in configuration.routes:
        compiler, compiler_version = compiler_identity(route, environment)
        archiver, archiver_version = executable_identity(
            route.archiver, environment, label="archiver"
        )
        ranlib, ranlib_version = executable_identity(
            route.ranlib, environment, label="ranlib"
        )
        messages.append(
            f"{route.id}: compiler={compiler} archiver={archiver} "
            f"ranlib={ranlib} language={route.ghidra_language} "
            f"compiler_spec={route.ghidra_compiler_spec} "
            f"compiler_version={compiler_version.splitlines()[0]} "
            f"archiver_version={archiver_version.splitlines()[0]} "
            f"ranlib_version={ranlib_version.splitlines()[0]}"
        )
    java, java_version, _ = java_identity(environment)
    messages.append(f"java: {java} version={java_version}")
    pyghidra_version = pyghidra_identity()
    messages.append(f"pyghidra-package: {pyghidra_version} python={sys.executable}")
    headless, ghidra_home = find_ghidra()
    _require_executable_file(headless, "Ghidra analyzeHeadless")
    identity = ghidra_identity(headless, ghidra_home)
    messages.append(
        f"ghidra: {identity.headless_path} version={identity.version} "
        f"release={identity.release} build={identity.build} "
        f"properties_sha256={identity.properties_sha256}"
    )
    messages.append(
        f"matrix: {len(configuration.treatments)} treatments; "
        f"{len(configuration.routes)} routes; {len(configuration.libraries)} libraries"
    )
    return messages
