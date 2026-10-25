#!/usr/bin/env python3
"""Dump many BSim executables through one isolated PyGhidra process.

This successor prototype preserves Ghidra's ``QueryName``/``ResponseName``
signature-dump semantics while avoiding one JVM and one database connection
per executable.  Its persistent-process design is adapted from BSimVis, and
its database flow follows Ghidra's BSimLaunchable/BulkSignatures
implementation.  See ``NOTICE``.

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
MAX_JAVA_INT = (1 << 31) - 1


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


def load_expected_programs(summary_path: Path) -> list[dict[str, object]]:
    """Load the exact executable set and query bounds from semantic evidence."""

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
    values: list[dict[str, object]] = []
    for ordinal, program in enumerate(programs):
        if not isinstance(program, dict):
            raise ValueError(f"semantic summary Program {ordinal} is not an object")
        executable_md5 = program.get("executable_md5")
        if (
            not isinstance(executable_md5, str)
            or MD5_PATTERN.fullmatch(executable_md5) is None
        ):
            raise ValueError(f"semantic summary Program {ordinal} has invalid MD5")
        signatures_emitted = program.get("signatures_emitted")
        functions_omitted = program.get("functions_omitted")
        if (
            not isinstance(signatures_emitted, int)
            or isinstance(signatures_emitted, bool)
            or signatures_emitted < 0
            or not isinstance(functions_omitted, int)
            or isinstance(functions_omitted, bool)
            or functions_omitted < 0
        ):
            raise ValueError(
                f"semantic summary Program {ordinal} has invalid function counts"
            )
        query_function_limit = signatures_emitted + functions_omitted
        if query_function_limit <= 0 or query_function_limit > MAX_JAVA_INT:
            raise ValueError(
                f"semantic summary Program {ordinal} has an invalid query bound"
            )
        values.append(
            {
                "executable_md5": executable_md5,
                "query_function_limit": query_function_limit,
            }
        )
    md5_values = [str(row["executable_md5"]) for row in values]
    if len(set(md5_values)) != len(md5_values):
        raise ValueError("semantic summary contains duplicate executable MD5 values")
    return sorted(values, key=lambda row: str(row["executable_md5"]))


def load_expected_md5s(summary_path: Path) -> list[str]:
    """Load the exact executable set from fully validated semantic evidence."""

    return [
        str(row["executable_md5"])
        for row in load_expected_programs(summary_path)
    ]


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


def dump_all(
    database_url: str,
    output: Path,
    programs: list[dict[str, object]],
) -> None:
    """Use Ghidra's public BSim API and retain one connection for the batch.

    ``QueryName`` defaults ``maxfunc`` to 1,000.  That silently truncates a
    signature dump for larger executables, so every query is instead bounded
    by the exact function population already sealed in semantic evidence.
    """

    from ghidra.features.bsim.query import BSimClientFactory, BSimServerInfo
    from ghidra.features.bsim.query.protocol import QueryName
    from java.io import FileWriter
    from java.net import URL

    server_info = BSimServerInfo(URL(database_url))
    database = BSimClientFactory.buildClient(server_info, True)
    try:
        if not database.initialize():
            error = database.getLastError()
            message = "unknown BSim database initialization failure"
            if error is not None and error.message is not None:
                message = str(error.message)
            raise RuntimeError(message)
        database_information = database.getInfo()
        if database_information is None:
            raise RuntimeError("BSim database did not return its information")
        for ordinal, program in enumerate(programs, start=1):
            executable_md5 = str(program["executable_md5"])
            query = QueryName()
            query.spec.exemd5 = executable_md5
            query.maxfunc = int(program["query_function_limit"])
            query.fillinCallgraph = bool(database_information.trackcallgraph)
            response = query.execute(database)
            if response is None:
                error = database.getLastError()
                message = "unknown BSim signature query failure"
                if error is not None and error.message is not None:
                    message = str(error.message)
                raise RuntimeError(message)
            if not response.uniqueexecutable:
                raise RuntimeError(
                    f"BSim query did not resolve one executable: {executable_md5}"
                )
            destination = output / f"sigs_{executable_md5}"
            writer = FileWriter(str(destination))
            try:
                response.manage.saveXml(writer)
            finally:
                writer.close()
            if ordinal == 1 or ordinal % 100 == 0 or ordinal == len(programs):
                print(
                    f"dumped {ordinal}/{len(programs)} executables",
                    flush=True,
                )
    finally:
        database.close()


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

    programs = load_expected_programs(arguments.semantic_summary.resolve())
    md5_values = [str(row["executable_md5"]) for row in programs]
    output = prepare_output_directory(arguments.output)
    started_at = time.monotonic()
    start_ghidra(install_dir, arguments.vm_arg)
    startup_seconds = time.monotonic() - started_at
    dump_started_at = time.monotonic()
    dump_all(arguments.database_url, output, programs)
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
        "database_connection_scope": "one-FunctionDatabase-instance-per-batch",
        "function_query_limit_source": "sealed-semantic-summary",
        "maximum_function_query_limit": max(
            int(row["query_function_limit"]) for row in programs
        ),
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
