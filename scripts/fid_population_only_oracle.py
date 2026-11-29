#!/usr/bin/env python3
"""Populate FID from a frozen, already-analysed Ghidra project copy.

This is a diagnostic oracle, not a production build path.  It deliberately
omits object import and auto-analysis so repeated runs can locate exported
signature-ledger drift on one side or the other of the analysis/population
boundary.  The ledger does not capture native relationships or query outcomes.
The source project is never opened: its ``.gpr`` file and matching ``.rep`` tree
are content-verified, deep-copied, and only the private copy is given to
Ghidra.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import time
from typing import Iterable

import jpype
import pyghidra

from fidb_poc import ghidra_fid
from fidb_poc.pipeline import find_ghidra, ghidra_environment, ghidra_identity

TREE_HASH_ALGORITHM = "sha256-length-framed-project-tree-v1"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _frame(digest: object, value: bytes) -> None:
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def _walk_safe_tree(path: Path, relative: Path) -> Iterable[tuple[Path, Path, str]]:
    """Yield a stable tree without following links or accepting special files."""

    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode):
        raise ValueError(f"project tree contains a symbolic link: {path}")
    if stat.S_ISREG(metadata.st_mode):
        yield path, relative, "file"
        return
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError(f"project tree contains a non-file entry: {path}")

    yield path, relative, "directory"
    for child in sorted(path.iterdir(), key=lambda item: item.name):
        yield from _walk_safe_tree(child, relative / child.name)


def _project_snapshot(parent: Path, project_name: str) -> dict[str, object]:
    """Hash relative paths and file bytes for exactly one Ghidra project pair."""

    gpr = parent / f"{project_name}.gpr"
    repository = parent / f"{project_name}.rep"
    if not gpr.is_file() or gpr.is_symlink():
        raise ValueError(f"Ghidra project file is unavailable or unsafe: {gpr}")
    if not repository.is_dir() or repository.is_symlink():
        raise ValueError(
            f"Ghidra project repository is unavailable or unsafe: {repository}"
        )

    entries: list[tuple[Path, Path, str]] = []
    entries.extend(_walk_safe_tree(gpr, Path(gpr.name)))
    entries.extend(_walk_safe_tree(repository, Path(repository.name)))
    entries.sort(key=lambda item: item[1].as_posix())

    digest = hashlib.sha256()
    digest.update(b"fidb-frozen-ghidra-project-tree\x00v1\x00")
    file_count = 0
    directory_count = 0
    file_bytes = 0
    for absolute, relative, kind in entries:
        _frame(digest, kind.encode("ascii"))
        _frame(digest, relative.as_posix().encode("utf-8"))
        if kind == "directory":
            directory_count += 1
            continue
        size = absolute.stat().st_size
        digest.update(size.to_bytes(8, "big"))
        with absolute.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        file_count += 1
        file_bytes += size

    return {
        "algorithm": TREE_HASH_ALGORITHM,
        "sha256": digest.hexdigest(),
        "files": file_count,
        "directories": directory_count,
        "bytes": file_bytes,
    }


def _same_snapshot(left: dict[str, object], right: dict[str, object]) -> bool:
    return left == right


def _copy_frozen_project(
    source_parent: Path,
    project_name: str,
    copy_parent: Path,
) -> tuple[dict[str, object], dict[str, object]]:
    """Deep-copy and immediately prove that source and copy are identical."""

    source_before = _project_snapshot(source_parent, project_name)
    copy_parent.mkdir(parents=True, exist_ok=False)
    shutil.copy2(
        source_parent / f"{project_name}.gpr",
        copy_parent / f"{project_name}.gpr",
    )
    shutil.copytree(
        source_parent / f"{project_name}.rep",
        copy_parent / f"{project_name}.rep",
        copy_function=shutil.copy2,
    )
    source_after = _project_snapshot(source_parent, project_name)
    copied = _project_snapshot(copy_parent, project_name)
    if not _same_snapshot(source_before, source_after):
        raise RuntimeError("source Ghidra project changed while it was copied")
    if not _same_snapshot(source_before, copied):
        raise RuntimeError("copied Ghidra project does not match its source")
    return source_before, copied


def _load_expected_basenames(
    manifest_path: Path,
) -> tuple[list[str], dict[str, object]]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "fidb-pre-ghidra-object-set/v1":
        raise ValueError("unsupported pre-Ghidra object-set schema")
    rows = manifest.get("objects")
    if not isinstance(rows, list) or not rows:
        raise ValueError("pre-Ghidra object-set manifest contains no objects")

    names: list[str] = []
    for expected_position, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise ValueError(f"invalid object row at position {expected_position}")
        if row.get("position") != expected_position:
            raise ValueError("object positions must be contiguous and ordered")
        name = row.get("name")
        if (
            not isinstance(name, str)
            or not name
            or PurePosixPath(name).name != name
            or Path(name).name != name
            or name in {".", ".."}
        ):
            raise ValueError(f"invalid object basename at position {expected_position}")
        names.append(name)
    if len(set(names)) != len(names):
        raise ValueError("object manifest basenames are not unique")
    return sorted(names), manifest


def _validate_program_paths(
    program_paths: list[str], expected_basenames: list[str] | None
) -> None:
    if not program_paths:
        raise RuntimeError("frozen Ghidra project contains no programs")
    if program_paths != sorted(program_paths):
        raise RuntimeError("frozen Ghidra program paths were not sorted")
    if len(set(program_paths)) != len(program_paths):
        raise RuntimeError("frozen Ghidra project contains duplicate program paths")

    basenames = [PurePosixPath(path).name for path in program_paths]
    if any(
        not path.startswith("/") or not basename
        for path, basename in zip(program_paths, basenames)
    ):
        raise RuntimeError("frozen Ghidra project contains an invalid program path")
    if len(set(basenames)) != len(basenames):
        raise RuntimeError("frozen Ghidra project contains duplicate program basenames")
    if expected_basenames is not None and sorted(basenames) != expected_basenames:
        missing = sorted(set(expected_basenames) - set(basenames))
        extra = sorted(set(basenames) - set(expected_basenames))
        raise RuntimeError(
            "frozen Ghidra program set does not match the object manifest "
            f"(missing={missing}, extra={extra})"
        )


def _start_ghidra(
    install_dir: Path,
    environment: dict[str, str],
    appended_vm_args: list[str],
) -> dict[str, object]:
    """Start one fresh JVM with diagnostic arguments last in VM-argument order."""

    if pyghidra.started() or jpype.isJVMStarted():
        raise RuntimeError("population-only oracle requires a fresh JVM process")
    if any(not value or "\x00" in value for value in appended_vm_args):
        raise ValueError("--vm-arg values must be non-empty and contain no NUL")

    os.environ.update(environment)
    launcher = pyghidra.HeadlessPyGhidraLauncher(install_dir=install_dir.resolve())
    launch_property_vm_args = [str(value) for value in launcher.vm_args]
    launcher.add_vmargs(*appended_vm_args)
    final_vm_args = [str(value) for value in launcher.vm_args]
    launcher.start()
    if not pyghidra.started():
        raise RuntimeError("PyGhidra launcher returned without initializing Ghidra")
    return {
        "launcher": type(launcher).__name__,
        "launch_property_vm_args": launch_property_vm_args,
        "appended_vm_args": list(appended_vm_args),
        "final_launcher_vm_args": final_vm_args,
    }


def _effective_runtime(startup: dict[str, object]) -> dict[str, object]:
    from ghidra.util import SystemUtilities
    from java.lang import Runtime, System
    from java.lang.management import ManagementFactory

    property_names = (
        "cpu.core.limit",
        "cpu.core.override",
        "file.encoding",
        "java.home",
        "java.runtime.version",
        "java.vendor",
        "java.vm.name",
        "os.arch",
        "os.name",
        "os.version",
        "user.home",
        "user.timezone",
    )
    system_properties = {}
    for name in property_names:
        value = System.getProperty(name)
        system_properties[name] = None if value is None else str(value)
    return {
        **startup,
        "jvm_input_args": [
            str(value)
            for value in ManagementFactory.getRuntimeMXBean().getInputArguments()
        ],
        "system_properties": system_properties,
        "available_processors": int(Runtime.getRuntime().availableProcessors()),
        "ghidra_default_thread_pool_size": int(
            SystemUtilities.getDefaultThreadPoolSize()
        ),
    }


def _population_from_frozen_project(
    project_parent: Path,
    project_name: str,
    output: Path,
    *,
    library: str,
    version: str,
    variant: str,
    language: str,
    expected_basenames: list[str] | None,
) -> tuple[dict[str, int], list[str]]:
    from ghidra.feature.fid.db import FidFileManager
    from ghidra.feature.fid.service import FidService
    from ghidra.program.database import ProgramContentHandler
    from ghidra.program.model.lang import LanguageID
    from java.io import File
    from java.util import ArrayList

    monitor = pyghidra.task_monitor()
    with pyghidra.open_project(project_parent, project_name) as project:
        domain_files = []
        pyghidra.walk_project(
            project,
            lambda domain_file: domain_files.append(domain_file),
            file_filter=lambda domain_file: (
                domain_file.getContentType()
                == ProgramContentHandler.PROGRAM_CONTENT_TYPE
            ),
        )
        domain_files.sort(key=lambda domain_file: str(domain_file.getPathname()))
        program_paths = [str(item.getPathname()) for item in domain_files]
        _validate_program_paths(program_paths, expected_basenames)

        programs = ArrayList()
        for domain_file in domain_files:
            programs.add(domain_file)

        output.parent.mkdir(parents=True, exist_ok=True)
        manager = FidFileManager.getInstance()
        manager.load()
        manager.createNewFidDatabase(File(str(output.resolve())))
        fid_file = manager.addUserFidFile(File(str(output.resolve())))
        database = fid_file.getFidDB(True)
        try:
            population = FidService().createNewLibraryFromPrograms(
                database,
                library,
                version,
                variant,
                programs,
                None,
                LanguageID(language),
                None,
                None,
                monitor,
            )
            database.saveDatabase(
                f"FIDB PoC frozen-project population: {library}", monitor
            )
            counts = {
                "programs": int(programs.size()),
                "attempted": int(population.getTotalAttempted()),
                "added": int(population.getTotalAdded()),
                "excluded": int(population.getTotalExcluded()),
            }
        finally:
            database.close()
            manager.removeUserFile(fid_file)
    return counts, program_paths


def _file_identity(path: Path) -> dict[str, object]:
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": _sha256(path)}


def _write_json_atomic(path: Path, document: dict[str, object]) -> None:
    temporary = path.with_name(f".{path.name}.part")
    temporary.unlink(missing_ok=True)
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Populate FID from a copied, frozen Ghidra project"
    )
    parser.add_argument("source_project_parent", type=Path)
    parser.add_argument("source_project_name")
    parser.add_argument("output", type=Path)
    parser.add_argument("--library", required=True)
    parser.add_argument("--version", default="diagnostic")
    parser.add_argument("--variant", default="frozen-project")
    parser.add_argument("--language", required=True)
    parser.add_argument(
        "--object-manifest",
        type=Path,
        help="optional pre-Ghidra object-set manifest that fixes expected basenames",
    )
    parser.add_argument(
        "--vm-arg",
        action="append",
        default=[],
        help=(
            "JVM argument appended after Ghidra launch.properties; repeat as "
            "needed and use --vm-arg=-Dname=value syntax"
        ),
    )
    arguments = parser.parse_args()

    source_parent = arguments.source_project_parent.expanduser().resolve()
    if not source_parent.is_dir() or source_parent.is_symlink():
        raise ValueError(f"source project parent is unavailable: {source_parent}")
    project_name = arguments.source_project_name
    if (
        not project_name
        or Path(project_name).name != project_name
        or project_name in {".", ".."}
    ):
        raise ValueError("source project name must be one safe path element")

    output = arguments.output.expanduser().resolve()
    repository = (source_parent / f"{project_name}.rep").resolve()
    if output == repository or repository in output.parents:
        raise ValueError("output may not be inside the source project repository")
    output.mkdir(parents=True, exist_ok=False)

    expected_basenames = None
    manifest_evidence = None
    if arguments.object_manifest is not None:
        manifest_path = arguments.object_manifest.expanduser().resolve()
        if not manifest_path.is_file() or manifest_path.is_symlink():
            raise ValueError(f"object-set manifest is unavailable: {manifest_path}")
        expected_basenames, _ = _load_expected_basenames(manifest_path)
        manifest_evidence = _file_identity(manifest_path)

    copy_parent = output / "project"
    source_before, copy_before = _copy_frozen_project(
        source_parent, project_name, copy_parent
    )

    requested_environment = {
        name: os.environ.get(name)
        for name in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "LC_ALL", "TZ")
    }
    headless, install_dir = find_ghidra()
    environment = ghidra_environment(output / "user")
    startup = _start_ghidra(install_dir, environment, arguments.vm_arg)
    runtime = _effective_runtime(startup)

    fidb = output / "oracle.fidb"
    started_ns = time.monotonic_ns()
    counts, program_paths = _population_from_frozen_project(
        copy_parent,
        project_name,
        fidb,
        library=arguments.library,
        version=arguments.version,
        variant=arguments.variant,
        language=arguments.language,
        expected_basenames=expected_basenames,
    )
    signatures = output / "signatures.jsonl"
    signature_counts = ghidra_fid.export_fid_signatures(
        fidb, signatures, arguments.language
    )
    fidbf = output / "oracle.fidbf"
    ghidra_fid.export_raw_fidbf(fidb, fidbf)
    wall_time_ns = time.monotonic_ns() - started_ns

    source_after = _project_snapshot(source_parent, project_name)
    copy_after = _project_snapshot(copy_parent, project_name)
    if not _same_snapshot(source_before, source_after):
        raise RuntimeError("source Ghidra project changed during population")
    copy_unchanged = _same_snapshot(copy_before, copy_after)

    result = {
        "schema_version": "fidb-frozen-project-population-oracle/v1",
        "source_project": {
            "parent": str(source_parent),
            "name": project_name,
            "before": source_before,
            "after": source_after,
            "unchanged": True,
        },
        "copied_project": {
            "parent": str(copy_parent),
            "name": project_name,
            "before": copy_before,
            "after": copy_after,
            # Ghidra has no read-only project-open mode and may legitimately
            # update indexes or journals in this disposable deep copy.  Record
            # that fact instead of rejecting the population result.
            "unchanged": copy_unchanged,
        },
        "object_manifest": manifest_evidence,
        "expected_object_basenames": expected_basenames,
        "program_paths": program_paths,
        "library": arguments.library,
        "version": arguments.version,
        "variant": arguments.variant,
        "language": arguments.language,
        "ghidra": ghidra_identity(headless, install_dir).__dict__,
        "execution_environment": {
            "requested": requested_environment,
            "effective_java_tool_options": environment.get("JAVA_TOOL_OPTIONS"),
            **runtime,
        },
        "fresh_jvm": True,
        "wall_time_ns": wall_time_ns,
        "counts": counts,
        "signature_counts": signature_counts,
        "artifacts": {
            "fidb": _file_identity(fidb),
            "signatures": _file_identity(signatures),
            "fidbf": _file_identity(fidbf),
        },
    }
    _write_json_atomic(output / "result.json", result)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
