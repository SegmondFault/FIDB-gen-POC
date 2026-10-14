#!/usr/bin/env python3
"""Export BSim's exact static Program/function eligibility denominator.

Run this only against a disposable copy of an already-analysed Ghidra project.
It does not analyse or generate signatures.  The eligibility predicates mirror
Ghidra 12.1.2 ``GenSignatures.SignatureTask``: thunks, entry points without an
instruction, and computed-jump entry points are excluded before decompilation.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import jpype
import pyghidra

from fidb_poc.bsim_evidence import INVENTORY_SCHEMA, write_json_atomic
from fidb_poc.pipeline import find_ghidra, ghidra_environment, ghidra_identity


def _start_ghidra(
    install_dir: Path,
    environment: dict[str, str],
    vm_args: list[str],
) -> dict[str, object]:
    if pyghidra.started() or jpype.isJVMStarted():
        raise RuntimeError("BSim inventory requires one fresh JVM process")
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
        "cpu.core.limit",
        "cpu.core.override",
        "file.encoding",
        "java.home",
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


def _function_eligibility(program, function) -> str:
    from ghidra.program.model.listing import Instruction
    from ghidra.program.model.symbol import RefType

    if bool(function.isThunk()):
        return "thunk"
    instruction = program.getListing().getCodeUnitAt(function.getEntryPoint())
    if not isinstance(instruction, Instruction):
        return "entrypoint-not-instruction"
    if instruction.getFlowType().equals(RefType.COMPUTED_JUMP):
        return "computed-jump-entrypoint"
    return "eligible"


def inventory_project(
    project_parent: Path, project_name: str
) -> list[dict[str, object]]:
    from ghidra.program.database import ProgramContentHandler

    domain_files = []
    with pyghidra.open_project(project_parent, project_name) as project:
        pyghidra.walk_project(
            project,
            lambda domain_file: domain_files.append(domain_file),
            file_filter=lambda domain_file: (
                domain_file.getContentType()
                == ProgramContentHandler.PROGRAM_CONTENT_TYPE
            ),
        )
        domain_files.sort(key=lambda item: str(item.getPathname()))
        programs = []
        for domain_file in domain_files:
            domain_path = str(domain_file.getPathname())
            with pyghidra.program_context(project, domain_path) as program:
                executable_md5 = program.getExecutableMD5()
                input_sha256 = program.getExecutableSHA256()
                if executable_md5 is None or input_sha256 is None:
                    raise RuntimeError(
                        f"Program lacks executable hashes: {domain_path}"
                    )
                functions = []
                iterator = program.getFunctionManager().getFunctions(True)
                for function in iterator:
                    offset = int(function.getEntryPoint().getOffset()) & ((1 << 64) - 1)
                    functions.append(
                        {
                            "name": str(function.getName(True)),
                            "address": f"{offset:016x}",
                            "eligibility": _function_eligibility(program, function),
                        }
                    )
                functions.sort(key=lambda row: (row["address"], row["name"]))
                programs.append(
                    {
                        "domain_path": domain_path,
                        "name": str(domain_file.getName()),
                        "input_sha256": str(input_sha256).lower(),
                        "executable_md5": str(executable_md5).lower(),
                        "language_id": str(program.getLanguageID()),
                        "compiler_spec_id": str(
                            program.getCompilerSpec().getCompilerSpecID()
                        ),
                        "functions": functions,
                    }
                )
    if not programs:
        raise RuntimeError("Ghidra project contains no Programs")
    return programs


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inventory BSim eligibility in a copied Ghidra project"
    )
    parser.add_argument("project_parent", type=Path)
    parser.add_argument("project_name")
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--vm-arg",
        action="append",
        default=[],
        help="JVM argument appended after launch.properties",
    )
    arguments = parser.parse_args()

    project_parent = arguments.project_parent.expanduser().resolve()
    if not project_parent.is_dir() or project_parent.is_symlink():
        raise ValueError(f"project parent is unavailable: {project_parent}")
    project_name = arguments.project_name
    if (
        not project_name
        or Path(project_name).name != project_name
        or project_name in {".", ".."}
    ):
        raise ValueError("project name must be one safe path element")
    output = arguments.output.expanduser().resolve()
    if output.exists():
        raise ValueError(f"inventory output already exists: {output}")

    requested_environment = {
        name: os.environ.get(name)
        for name in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "LC_ALL", "TZ")
    }
    headless, install_dir = find_ghidra()
    environment = ghidra_environment(output.parent / "inventory-ghidra-user")
    startup = _start_ghidra(install_dir, environment, arguments.vm_arg)
    programs = inventory_project(project_parent, project_name)
    counts: dict[str, int] = {
        "programs": len(programs),
        "functions_total": 0,
        "functions_eligible": 0,
    }
    for program in programs:
        functions = program["functions"]
        counts["functions_total"] += len(functions)
        counts["functions_eligible"] += sum(
            row["eligibility"] == "eligible" for row in functions
        )
        for row in functions:
            key = f"functions_{row['eligibility'].replace('-', '_')}"
            counts[key] = counts.get(key, 0) + 1
    document = {
        "schema_version": INVENTORY_SCHEMA,
        "project": {"parent": str(project_parent), "name": project_name},
        "ghidra": ghidra_identity(headless, install_dir).__dict__,
        "execution_environment": {
            "requested": requested_environment,
            "effective_java_tool_options": environment.get("JAVA_TOOL_OPTIONS"),
            **_runtime_evidence(startup),
        },
        "counts": counts,
        "programs": programs,
    }
    write_json_atomic(output, document)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
