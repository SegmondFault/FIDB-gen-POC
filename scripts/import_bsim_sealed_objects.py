#!/usr/bin/env python3
"""Create one clean analyzed Ghidra project from staged sealed objects.

The process is intentionally single-use: it refuses an already-started JVM,
verifies the staged inventory before Java starts, creates a previously absent
project, and publishes a create-only structured receipt.  It does not compile
sources, consult a retained Ghidra project, or generate BSim signatures.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP_SITE_PACKAGES = (
    PROJECT_ROOT
    / ".venv"
    / "lib"
    / f"python{sys.version_info.major}.{sys.version_info.minor}"
    / "site-packages"
)
for bootstrap_path in (
    PROJECT_ROOT / "src",
    BOOTSTRAP_SITE_PACKAGES,
):
    if str(bootstrap_path) not in sys.path:
        sys.path.append(str(bootstrap_path))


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


for sealed_module in ("jpype", "pyghidra"):
    _require_pinned_module_origin(sealed_module)

import jpype
import pyghidra

from fidb_poc import ghidra_fid
from fidb_poc.bsim_runtime import (
    PYTHON_PYCACHE_PREFIX,
    current_python_evidence,
    forbidden_environment_snapshot,
)
from fidb_poc.bsim_sealed_objects import STAGED_INVENTORY_SCHEMA
from fidb_poc.pipeline import find_ghidra, ghidra_environment, ghidra_identity
from fidb_poc.validation_analysis import (
    FID_BUILD_ANALYSIS_POLICY,
    FID_BUILD_RECOVERY_ANALYSIS_POLICY,
    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
)

RECEIPT_SCHEMA = "fidb-bsim-fresh-project-import/v1"
_STAGED_DOMAIN = b"fidb-bsim-staged-object-inventory\x00v1\x00"
_LOWER_HEX = frozenset("0123456789abcdef")


def _file_digest(path: Path, algorithm: str) -> str:
    if algorithm == "md5":
        digest = hashlib.md5(usedforsecurity=False)
    else:
        digest = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _hex(value: object, length: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(character not in _LOWER_HEX for character in value)
    ):
        raise ValueError(f"{label} must be lowercase hexadecimal")
    return value


def _canonical_inventory_sha256(document: dict[str, Any]) -> str:
    core = {
        key: document[key]
        for key in (
            "schema_version",
            "source_inventory_sha256",
            "object_count",
            "object_bytes",
            "objects",
        )
    }
    payload = json.dumps(
        core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(_STAGED_DOMAIN + payload).hexdigest()


def load_staged_inventory(path: Path) -> tuple[dict[str, Any], list[Path]]:
    """Load and independently rehash a staged, ordered object inventory."""

    raw_path = path.expanduser()
    if raw_path.is_symlink() or not raw_path.is_file():
        raise ValueError(f"staged inventory is unavailable or unsafe: {raw_path}")
    path = raw_path.resolve()
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"staged inventory is unreadable: {path}") from error
    expected_keys = {
        "schema_version",
        "source_inventory_sha256",
        "object_count",
        "object_bytes",
        "objects",
        "inventory_sha256",
    }
    if not isinstance(document, dict) or set(document) != expected_keys:
        raise ValueError("staged inventory has an invalid document shape")
    if document.get("schema_version") != STAGED_INVENTORY_SCHEMA:
        raise ValueError("unsupported staged-object inventory schema")
    _hex(document.get("source_inventory_sha256"), 64, "source inventory SHA-256")
    expected_inventory_sha = _hex(
        document.get("inventory_sha256"), 64, "staged inventory SHA-256"
    )
    if _canonical_inventory_sha256(document) != expected_inventory_sha:
        raise ValueError("staged inventory semantic digest mismatch")
    rows = document.get("objects")
    if not isinstance(rows, list) or not rows:
        raise ValueError("staged inventory contains no objects")
    object_count = document.get("object_count")
    object_bytes = document.get("object_bytes")
    if (
        isinstance(object_count, bool)
        or not isinstance(object_count, int)
        or object_count != len(rows)
        or isinstance(object_bytes, bool)
        or not isinstance(object_bytes, int)
        or object_bytes < 1
    ):
        raise ValueError("staged inventory count or byte total is invalid")

    paths: list[Path] = []
    names: set[str] = set()
    resolved_paths: set[Path] = set()
    observed_bytes = 0
    row_keys = {"position", "name", "path", "bytes", "sha256", "executable_md5"}
    for expected_position, raw in enumerate(rows, start=1):
        if not isinstance(raw, dict) or set(raw) != row_keys:
            raise ValueError(f"staged object {expected_position} has an invalid shape")
        if raw.get("position") != expected_position:
            raise ValueError("staged object positions must be contiguous and ordered")
        name = raw.get("name")
        if (
            not isinstance(name, str)
            or not name
            or "\x00" in name
            or Path(name).name != name
        ):
            raise ValueError(f"staged object {expected_position} has an unsafe name")
        if name in names:
            raise ValueError(f"staged inventory repeats object name: {name}")
        names.add(name)
        path_value = raw.get("path")
        if not isinstance(path_value, str) or "\x00" in path_value:
            raise ValueError(f"staged object {expected_position} has an invalid path")
        candidate = Path(path_value)
        if not candidate.is_absolute():
            raise ValueError(f"staged object {expected_position} path is not absolute")
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError(
                f"staged object {expected_position} is unavailable or unsafe"
            )
        candidate = candidate.resolve()
        if candidate.name != name:
            raise ValueError(
                f"staged object {expected_position} name differs from path"
            )
        if candidate in resolved_paths:
            raise ValueError("staged inventory repeats an object path")
        resolved_paths.add(candidate)
        byte_count = raw.get("bytes")
        if (
            isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or byte_count < 1
            or candidate.stat().st_size != byte_count
        ):
            raise ValueError(f"staged object {expected_position} byte count differs")
        expected_sha256 = _hex(
            raw.get("sha256"), 64, f"staged object {expected_position} SHA-256"
        )
        expected_md5 = _hex(
            raw.get("executable_md5"),
            32,
            f"staged object {expected_position} executable MD5",
        )
        if (
            _file_digest(candidate, "sha256") != expected_sha256
            or _file_digest(candidate, "md5") != expected_md5
        ):
            raise ValueError(f"staged object {expected_position} digest differs")
        paths.append(candidate)
        observed_bytes += byte_count
    if observed_bytes != object_bytes:
        raise ValueError("staged inventory object byte total differs")
    return document, paths


def _start_fresh_ghidra(
    install_dir: Path, environment: dict[str, str], vm_args: list[str]
) -> dict[str, object]:
    if pyghidra.started() or jpype.isJVMStarted():
        raise RuntimeError("sealed-object import requires one fresh JVM process")
    if any(not value or "\x00" in value for value in vm_args):
        raise ValueError("--vm-arg values must be non-empty and contain no NUL")
    os.environ.update(environment)
    launcher = pyghidra.HeadlessPyGhidraLauncher(install_dir=install_dir.resolve())
    initial_args = [str(value) for value in launcher.vm_args]
    if vm_args:
        launcher.add_vmargs(*vm_args)
    final_args = [str(value) for value in launcher.vm_args]
    launcher.start()
    if not pyghidra.started():
        raise RuntimeError("PyGhidra did not initialize")
    return {
        "launcher": type(launcher).__name__,
        "launch_property_vm_args": initial_args,
        "appended_vm_args": list(vm_args),
        "final_launcher_vm_args": final_args,
    }


def _runtime_evidence(startup: dict[str, object]) -> dict[str, object]:
    from ghidra.util import SystemUtilities
    from java.lang import Runtime, System
    from java.lang.management import ManagementFactory

    properties = {}
    for name in (
        "file.encoding",
        "java.home",
        "java.io.tmpdir",
        "java.runtime.version",
        "java.vendor",
        "java.vm.name",
        "os.arch",
        "user.home",
        "user.timezone",
    ):
        value = System.getProperty(name)
        properties[name] = None if value is None else str(value)
    return {
        **startup,
        "jvm_input_args": [
            str(value)
            for value in ManagementFactory.getRuntimeMXBean().getInputArguments()
        ],
        "system_properties": properties,
        "available_processors": int(Runtime.getRuntime().availableProcessors()),
        "ghidra_default_thread_pool_size": int(
            SystemUtilities.getDefaultThreadPoolSize()
        ),
    }


def _write_json_create_only(path: Path, document: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        raise FileExistsError(f"receipt already exists: {path}")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory_json", type=Path)
    parser.add_argument("project_parent", type=Path)
    parser.add_argument("project_name")
    parser.add_argument("receipt_json", type=Path)
    parser.add_argument("--language", required=True)
    parser.add_argument("--compiler-spec", required=True)
    parser.add_argument(
        "--analysis-policy",
        required=True,
        choices=(
            FID_BUILD_ANALYSIS_POLICY,
            FID_BUILD_RECOVERY_ANALYSIS_POLICY,
            FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
        ),
    )
    parser.add_argument(
        "--vm-arg",
        action="append",
        default=[],
        help="JVM argument appended after Ghidra launch.properties",
    )
    parser.add_argument("--sealed-runtime", action="store_true")
    parser.add_argument("--python-site-packages", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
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
            or sys.pycache_prefix != PYTHON_PYCACHE_PREFIX
        ):
            raise ValueError(
                "sealed BSim importer requires Python -I -S -B and sealed pycache"
            )
        forbidden_environment = forbidden_environment_snapshot()
        if any(value is not None for value in forbidden_environment.values()):
            raise ValueError("forbidden environment reached the sealed importer")
    else:
        expected_site_packages = None
        forbidden_environment = {}
    raw_receipt = arguments.receipt_json.expanduser()
    if raw_receipt.exists() or raw_receipt.is_symlink():
        receipt = raw_receipt.absolute()
        print(f"error: receipt already exists: {receipt}", file=sys.stderr)
        return 2
    receipt = raw_receipt.resolve()
    requested_at = datetime.now(UTC).isoformat()
    base: dict[str, object] = {
        "schema_version": RECEIPT_SCHEMA,
        "status": "failed",
        "created_at": requested_at,
        "project": {
            "parent": str(arguments.project_parent.expanduser().resolve()),
            "name": arguments.project_name,
        },
        "language_id": arguments.language,
        "compiler_spec_id": arguments.compiler_spec,
        "analysis_policy_id": arguments.analysis_policy,
    }
    started_ns = time.monotonic_ns()
    try:
        raw_inventory_path = arguments.inventory_json.expanduser()
        inventory, objects = load_staged_inventory(raw_inventory_path)
        inventory_path = raw_inventory_path.resolve()
        base["inventory"] = {
            "path": str(inventory_path),
            "sha256": _file_digest(inventory_path, "sha256"),
            "inventory_sha256": inventory["inventory_sha256"],
            "source_inventory_sha256": inventory["source_inventory_sha256"],
        }
        headless, install_dir = find_ghidra()
        environment = ghidra_environment(receipt.parent / "fresh-import-ghidra-user")
        requested_environment = {
            name: os.environ.get(name)
            for name in (
                "JAVA_HOME",
                "JAVA_TOOL_OPTIONS",
                "LC_ALL",
                "TZ",
                "TMPDIR",
                "TMP",
                "TEMP",
            )
        }
        if arguments.sealed_runtime:
            os.environ.clear()
            os.environ.update(environment)
        startup = _start_fresh_ghidra(install_dir, environment, arguments.vm_arg)
        runtime = _runtime_evidence(startup)
        rows = inventory["objects"]
        imported = ghidra_fid.import_analyzed_objects(
            objects=objects,
            expected_sha256=[str(row["sha256"]) for row in rows],
            expected_md5=[str(row["executable_md5"]) for row in rows],
            expected_bytes=[int(row["bytes"]) for row in rows],
            project_dir=arguments.project_parent,
            project_name=arguments.project_name,
            language=arguments.language,
            compiler_spec=arguments.compiler_spec,
            analysis_policy=arguments.analysis_policy,
        )
        if (
            imported.get("object_count") != inventory["object_count"]
            or imported.get("object_bytes") != inventory["object_bytes"]
            or imported.get("program_count") != inventory["object_count"]
        ):
            raise RuntimeError("fresh import counts differ from staged inventory")
        result = {
            **base,
            "status": "pass",
            "finished_at": datetime.now(UTC).isoformat(),
            "wall_time_ns": time.monotonic_ns() - started_ns,
            "ghidra": ghidra_identity(headless, install_dir).__dict__,
            "execution_environment": {
                "requested": requested_environment,
                "forbidden_environment": forbidden_environment,
                "effective_java_tool_options": environment.get("JAVA_TOOL_OPTIONS"),
                **runtime,
                **(
                    {"python": current_python_evidence(expected_site_packages)}
                    if expected_site_packages is not None
                    else {}
                ),
            },
            "object_count": imported["object_count"],
            "object_bytes": imported["object_bytes"],
            "program_count": imported["program_count"],
            "inputs": imported["inputs"],
            "import": imported,
        }
        _write_json_create_only(receipt, result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as error:
        failure = {
            **base,
            "status": "failed",
            "finished_at": datetime.now(UTC).isoformat(),
            "wall_time_ns": time.monotonic_ns() - started_ns,
            "error": {"type": type(error).__name__, "message": str(error)},
        }
        try:
            _write_json_create_only(receipt, failure)
        except (OSError, ValueError) as receipt_error:
            print(
                f"error: could not write failure receipt: {receipt_error}",
                file=sys.stderr,
            )
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
