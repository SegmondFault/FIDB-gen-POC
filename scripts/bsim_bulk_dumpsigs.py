#!/usr/bin/env python3
"""Dump many BSim executables through one isolated PyGhidra process.

This successor prototype preserves Ghidra ``BulkSignatures.dumpSigs``
semantics while avoiding one JVM and one database connection per executable.
Its persistent-process design is adapted from BSimVis, and its database flow
follows Ghidra's BSimLaunchable/BulkSignatures implementation.  See ``NOTICE``.

The script does not create, update, or delete database records.  It only reads
an existing BSim database and writes one official signature XML document per
requested executable MD5 into a new, empty output directory.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP_SITE_PACKAGES = (
    PROJECT_ROOT
    / ".venv"
    / "lib"
    / f"python{sys.version_info.major}.{sys.version_info.minor}"
    / "site-packages"
)
MD5_PATTERN = re.compile(r"[0-9a-f]{32}")
RESULT_SCHEMA = "fidb-bsim-bulk-dumpsigs-result/v1"
SEMANTIC_SUMMARY_SCHEMA = "fidb-bsim-semantic-summary/v2"


def _require_pinned_module_origin(name: str) -> None:
    spec = importlib.util.find_spec(name)
    origin = None if spec is None else spec.origin
    if not isinstance(origin, str):
        raise RuntimeError(f"required sealed module is unavailable: {name}")
    try:
        Path(origin).resolve().relative_to(BOOTSTRAP_SITE_PACKAGES.resolve())
    except ValueError as error:
        raise RuntimeError(
            f"sealed module resolves outside pinned site-packages: {name}"
        ) from error


def load_expected_md5s(summary_path: Path) -> list[str]:
    """Load and validate the exact executable set from semantic evidence."""

    try:
        document = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"semantic summary is unreadable: {summary_path}") from error
    if document.get("schema_version") != SEMANTIC_SUMMARY_SCHEMA:
        raise ValueError("semantic summary has an unsupported schema")
    programs = document.get("programs")
    if not isinstance(programs, list) or not programs:
        raise ValueError("semantic summary has no Programs")
    expected_count = document.get("program_count")
    if expected_count != len(programs):
        raise ValueError("semantic summary Program count is inconsistent")
    values: list[str] = []
    for ordinal, program in enumerate(programs):
        if not isinstance(program, dict):
            raise ValueError(f"semantic summary Program {ordinal} is not an object")
        value = program.get("executable_md5")
        if not isinstance(value, str) or MD5_PATTERN.fullmatch(value) is None:
            raise ValueError(f"semantic summary Program {ordinal} has invalid MD5")
        values.append(value)
    if len(set(values)) != len(values):
        raise ValueError("semantic summary contains duplicate executable MD5 values")
    return sorted(values)


def prepare_output_directory(path: Path) -> Path:
    """Create a new output directory or require an existing one to be empty."""

    path = path.resolve()
    if path.exists():
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"output is not a safe directory: {path}")
        if any(path.iterdir()):
            raise ValueError(f"output directory is not empty: {path}")
    else:
        path.mkdir(parents=True)
    return path


def validate_dump_set(output: Path, expected_md5s: list[str]) -> None:
    expected = {f"sigs_{value}" for value in expected_md5s}
    observed = set()
    for path in output.iterdir():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"bulk dump produced a non-regular member: {path}")
        observed.add(path.name)
    missing = sorted(expected - observed)
    unexpected = sorted(observed - expected)
    if missing or unexpected:
        raise RuntimeError(
            "bulk dump output set differs from semantic evidence: "
            f"missing={missing[:3]!r}, unexpected={unexpected[:3]!r}"
        )


def start_ghidra(install_dir: Path, vm_args: list[str]):
    import jpype
    import pyghidra

    if pyghidra.started() or jpype.isJVMStarted():
        raise RuntimeError("bulk BSim dump requires one fresh JVM process")
    if any(not value or "\x00" in value for value in vm_args):
        raise ValueError("--vm-arg values must be non-empty and contain no NUL")
    launcher = pyghidra.HeadlessPyGhidraLauncher(install_dir=install_dir.resolve())
    if vm_args:
        launcher.add_vmargs(*vm_args)
    launcher.start()
    if not pyghidra.started():
        raise RuntimeError("PyGhidra did not initialize")
    return launcher


def dump_all(database_url: str, output: Path, md5_values: list[str]) -> None:
    """Use Ghidra's public BSim API and retain one connection for the batch."""

    from ghidra.features.bsim.query import BSimServerInfo
    from ghidra.features.bsim.query.ingest import BulkSignatures
    from java.io import File
    from java.net import URL

    server_info = BSimServerInfo(URL(database_url))
    bulk = BulkSignatures(server_info)
    try:
        result_folder = File(str(output))
        for ordinal, executable_md5 in enumerate(md5_values, start=1):
            bulk.dumpSigs(result_folder, executable_md5, None)
            if ordinal == 1 or ordinal % 100 == 0 or ordinal == len(md5_values):
                print(
                    f"dumped {ordinal}/{len(md5_values)} executables",
                    flush=True,
                )
    finally:
        bulk.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Dump a semantic-summary executable set in one Ghidra process"
    )
    parser.add_argument("database_url")
    parser.add_argument("semantic_summary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ghidra-install-dir", type=Path, default=Path("/opt/ghidra"))
    parser.add_argument("--vm-arg", action="append", default=[])
    parser.add_argument(
        "--sealed-runtime",
        action="store_true",
        help="require JPype and PyGhidra to resolve from the project venv",
    )
    parser.add_argument("--python-site-packages", type=Path)
    arguments = parser.parse_args()

    if not arguments.database_url.startswith("file:"):
        raise ValueError("prototype accepts only a local file: BSim database URL")
    install_dir = arguments.ghidra_install_dir.expanduser().resolve()
    if not (install_dir / "support/bsim").is_file():
        raise ValueError(f"Ghidra installation lacks support/bsim: {install_dir}")
    for path in (PROJECT_ROOT / "src", BOOTSTRAP_SITE_PACKAGES):
        if str(path) not in sys.path:
            sys.path.append(str(path))
    if arguments.sealed_runtime:
        if arguments.vm_arg:
            raise ValueError("sealed BSim runtime forbids appended JVM arguments")
        if arguments.python_site_packages is None:
            raise ValueError("sealed BSim runtime requires pinned site-packages")
        expected_site_packages = arguments.python_site_packages.expanduser().resolve()
        if expected_site_packages != BOOTSTRAP_SITE_PACKAGES.resolve():
            raise ValueError("sealed BSim site-packages differs from the bootstrap")
        if (
            sys.flags.isolated != 1
            or sys.flags.no_site != 1
            or sys.flags.ignore_environment != 1
            or sys.flags.dont_write_bytecode != 1
            or sys.pycache_prefix != "/proc/fidb-bsim-disabled-pycache"
        ):
            raise ValueError(
                "sealed BSim bulk dump requires Python -I -S -B and sealed pycache"
            )
        for module in ("jpype", "pyghidra"):
            _require_pinned_module_origin(module)

    md5_values = load_expected_md5s(arguments.semantic_summary.resolve())
    output = prepare_output_directory(arguments.output)
    started_at = time.monotonic()
    start_ghidra(install_dir, arguments.vm_arg)
    startup_seconds = time.monotonic() - started_at
    dump_started_at = time.monotonic()
    dump_all(arguments.database_url, output, md5_values)
    dump_seconds = time.monotonic() - dump_started_at
    validate_dump_set(output, md5_values)
    result = {
        "schema_version": RESULT_SCHEMA,
        "status": "pass",
        "database_backend": "h2-file-read-only-operation",
        "program_count": len(md5_values),
        "startup_seconds": startup_seconds,
        "dump_seconds": dump_seconds,
        "elapsed_seconds": time.monotonic() - started_at,
        "process_count": 1,
        "database_connection_scope": "one-BulkSignatures-instance-per-batch",
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
