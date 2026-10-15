#!/usr/bin/env python3
"""Run a bounded Ghidra FID oracle over one retained pre-Ghidra object set.

The companion ``prepare_fid_objects.py`` command performs the reviewed compile
without starting Java.  This command consumes its content-addressed manifest,
verifies every object, and exercises only the Ghidra/FID stages.  An external
``timeout`` may stop a non-converging oracle; the object-progress receipt then
identifies the exact object active at the boundary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import time

import pyghidra

from fidb_poc import ghidra_fid
from fidb_poc.pipeline import find_ghidra, ghidra_environment, ghidra_identity
from fidb_poc.validation_analysis import (
    FID_BUILD_ANALYSIS_POLICY,
    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
    GHIDRA_DEFAULT_DIAGNOSTIC_POLICY,
    GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_objects(manifest_path: Path) -> tuple[dict[str, object], list[Path]]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "fidb-pre-ghidra-object-set/v1":
        raise ValueError("unsupported pre-Ghidra object-set schema")
    rows = manifest.get("objects")
    if not isinstance(rows, list) or not rows:
        raise ValueError("pre-Ghidra object-set manifest contains no objects")

    root = manifest_path.parent.resolve()
    objects = []
    for expected_position, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or set(row) != {
            "position",
            "path",
            "name",
            "bytes",
            "sha256",
        }:
            raise ValueError(f"invalid object row at position {expected_position}")
        if row["position"] != expected_position:
            raise ValueError("object positions must be contiguous and ordered")
        path = (root / str(row["path"])).resolve()
        try:
            path.relative_to(root)
        except ValueError as error:
            raise ValueError("object path escaped its diagnostic root") from error
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"object is unavailable or unsafe: {path}")
        if path.name != row["name"] or path.stat().st_size != row["bytes"]:
            raise ValueError(f"object identity changed: {path}")
        if _sha256(path) != row["sha256"]:
            raise ValueError(f"object digest changed: {path}")
        objects.append(path)
    return manifest, objects


def _start_ghidra(
    install_dir: Path,
    environment: dict[str, str],
    appended_vm_args: list[str],
) -> tuple[bool, list[str] | None]:
    """Start PyGhidra, optionally appending arguments after launch.properties.

    PyGhidra passes the arguments loaded from Ghidra's ``launch.properties``
    after ``JAVA_TOOL_OPTIONS``.  Some installations include empty
    ``cpu.core.*`` properties there, which shadow values supplied only through
    the environment.  This diagnostic-only hook appends an explicit override
    last and records the complete argument list used to start the JVM.
    """

    if not appended_vm_args:
        return ghidra_fid.ensure_started(install_dir, environment), None
    if pyghidra.started():
        raise RuntimeError("explicit diagnostic VM arguments require a fresh JVM")
    if any(not value or "\x00" in value for value in appended_vm_args):
        raise ValueError("--vm-arg values must be non-empty and contain no NUL")
    os.environ.update(environment)
    launcher = pyghidra.HeadlessPyGhidraLauncher(install_dir=install_dir.resolve())
    launcher.add_vmargs(*appended_vm_args)
    final_vm_args = [str(value) for value in launcher.vm_args]
    launcher.start()
    return True, final_vm_args


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--language", required=True)
    parser.add_argument("--compiler-spec", default="default")
    parser.add_argument(
        "--analysis-policy",
        choices=(
            FID_BUILD_ANALYSIS_POLICY,
            FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
        ),
        default=FID_BUILD_ANALYSIS_POLICY,
    )
    parser.add_argument(
        "--diagnostic-policy",
        choices=(
            GHIDRA_DEFAULT_DIAGNOSTIC_POLICY,
            GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
        ),
        default=GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
    )
    parser.add_argument(
        "--emit-comparison-artifacts",
        action="store_true",
        help=(
            "also export the canonical signature ledger and raw FIDBF so "
            "repeat runs can be compared above the packed-container layer"
        ),
    )
    parser.add_argument(
        "--vm-arg",
        action="append",
        default=[],
        help=(
            "diagnostic JVM argument appended after Ghidra launch.properties; "
            "repeat as needed and use --vm-arg=-Dname=value syntax"
        ),
    )
    arguments = parser.parse_args()

    manifest_path = arguments.manifest.expanduser().resolve()
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError(f"object-set manifest is unavailable: {manifest_path}")
    manifest, objects = _load_objects(manifest_path)
    output = arguments.output.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=False)

    requested_environment = {
        name: os.environ.get(name)
        for name in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "LC_ALL", "TZ")
    }
    headless, install_dir = find_ghidra()
    environment = ghidra_environment(output / "user")
    started, launcher_vm_args = _start_ghidra(
        install_dir, environment, arguments.vm_arg
    )
    from java.lang import Runtime, System
    from java.lang.management import ManagementFactory
    from ghidra.util import SystemUtilities

    default_thread_pool_size = int(SystemUtilities.getDefaultThreadPoolSize())
    effective_core_properties = {
        name: (
            None if System.getProperty(name) is None else str(System.getProperty(name))
        )
        for name in ("cpu.core.limit", "cpu.core.override")
    }
    diagnostics = ghidra_fid.configure_ghidra_diagnostics(arguments.diagnostic_policy)
    fidb = output / "oracle.fidb"
    started_ns = time.monotonic_ns()
    counts = ghidra_fid.build_library_fidb(
        objects=objects,
        project_dir=output / "project",
        project_name="fid_build_object_set_oracle",
        output=fidb,
        library=str(manifest["library"]),
        version="diagnostic",
        variant=str(manifest["treatment"]),
        language=arguments.language,
        compiler_spec=arguments.compiler_spec,
        analysis_policy=arguments.analysis_policy,
        diagnostic_policy=arguments.diagnostic_policy,
    )
    comparison_artifacts: dict[str, object] = {}
    if arguments.emit_comparison_artifacts:
        signatures = output / "signatures.jsonl"
        signature_counts = ghidra_fid.export_fid_signatures(
            fidb, signatures, arguments.language
        )
        fidbf = output / "oracle.fidbf"
        ghidra_fid.export_raw_fidbf(fidb, fidbf)
        comparison_artifacts = {
            "signature_counts": signature_counts,
            "signatures_sha256": _sha256(signatures),
            "fidbf_sha256": _sha256(fidbf),
        }
    wall_ns = time.monotonic_ns() - started_ns
    result = {
        "schema_version": "fidb-fid-build-object-set-oracle/v1",
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256(manifest_path),
        "library": manifest["library"],
        "route": manifest["route"],
        "treatment": manifest["treatment"],
        "object_count": len(objects),
        "object_bytes": sum(path.stat().st_size for path in objects),
        "analysis_policy": arguments.analysis_policy,
        "diagnostic_policy": diagnostics,
        "language": arguments.language,
        "compiler_spec": arguments.compiler_spec,
        "ghidra": ghidra_identity(headless, install_dir).__dict__,
        "execution_environment": {
            "requested": requested_environment,
            "effective_java_tool_options": environment.get("JAVA_TOOL_OPTIONS"),
            "appended_vm_args": arguments.vm_arg,
            "launcher_vm_args": launcher_vm_args,
            "jvm_input_args": [
                str(value)
                for value in ManagementFactory.getRuntimeMXBean().getInputArguments()
            ],
            "effective_core_properties": effective_core_properties,
            "available_processors": int(Runtime.getRuntime().availableProcessors()),
            "ghidra_default_thread_pool_size": default_thread_pool_size,
        },
        "jvm_started": started,
        "wall_time_ns": wall_ns,
        "counts": counts,
        "fidb_sha256": _sha256(fidb),
        **comparison_artifacts,
    }
    (output / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
