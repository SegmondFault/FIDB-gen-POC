#!/usr/bin/env python3
"""Capture official BSim evidence from exact sealed object binaries.

This successor path always creates a new isolated Ghidra project.  Retained
projects may be supplied only as semantic comparison evidence and never supply
the Programs used for the captured bundle.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sys
import tomllib
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_evidence import (  # noqa: E402
    BSimEvidenceError,
    copy_frozen_project,
    file_identity,
    load_program_inventory,
    materialize_runtime_manifest,
    package_content_bundle,
    profile_signature_directory,
    project_tree_snapshot,
    reconcile_profile,
    reconciliation_admission,
    semantic_profile_summary,
    sha256_file,
    write_json_atomic,
    write_vector_index,
)
from fidb_poc.bsim_capture_contract import fresh_work_retention  # noqa: E402
from fidb_poc.bsim_sealed_objects import (  # noqa: E402
    INVENTORY_SCHEMA,
    SealedObjectError,
    load_sealed_object_inventory,
    reconcile_fresh_programs,
    stage_sealed_objects,
)
from fidb_poc.pipeline import find_ghidra, ghidra_environment  # noqa: E402
from scripts.capture_bsim_project import (  # noqa: E402
    _bind_source_cell,
    _copy_bundle_content,
    _h2_round_trip,
    _retain_inputs,
    _run_logged,
    _safe_project_name,
    _validate_profile,
)

RESULT_SCHEMA = "fidb-bsim-project-capture-result/v1"
CAPTURE_METHOD = "fresh-sealed-object-import/v1"
_LOWER_HEX = frozenset("0123456789abcdef")
_REQUIRED_CODE_IDENTITY = {
    "capture_driver": "scripts/capture_bsim_objects.py",
    "capture_support_driver": "scripts/capture_bsim_project.py",
    "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
    "sealed_object_module": "src/fidb_poc/bsim_sealed_objects.py",
    "ghidra_fid_module": "src/fidb_poc/ghidra_fid.py",
    "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
    "program_inventory_exporter": "scripts/bsim_program_inventory.py",
    "evidence_module": "src/fidb_poc/bsim_evidence.py",
    "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
    "pipeline_module": "src/fidb_poc/pipeline.py",
    "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
}


def _fresh_project_name(value: str) -> str:
    """Require the conservative alphabet used by the fresh Ghidra importer."""

    name = _safe_project_name(value)
    if not name.strip("_.") or any(
        not character.isascii() or not (character.isalnum() or character in {"_", "."})
        for character in name
    ):
        raise BSimEvidenceError(
            "fresh project name must contain only ASCII letters, digits, '_' or '.'"
        )
    return name


def _load_plan(path: Path) -> dict[str, Any]:
    try:
        plan = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BSimEvidenceError(f"could not read BSim plan: {path}") from error
    if plan.get("schema_version") != "fidb-bsim-backfill-plan/v2":
        raise BSimEvidenceError("fresh capture requires the generated v2 plan")
    if (
        plan.get("state") != "approved-disarmed"
        or plan.get("portable_signatures_only") is not True
        or plan.get("postgresql_materialization") is not False
    ):
        raise BSimEvidenceError(
            "fresh capture plan is not approved portable-only authority"
        )
    sealed = plan.get("sealed_inputs")
    execution = plan.get("execution")
    if (
        not isinstance(sealed, dict)
        or sealed.get("mode") != "fresh-sealed-object-import"
    ):
        raise BSimEvidenceError("plan does not require fresh sealed-object import")
    if not isinstance(execution, dict):
        raise BSimEvidenceError("plan lacks execution policy")
    hard_max = execution.get("hard_max_workers")
    if (
        isinstance(hard_max, bool)
        or not isinstance(hard_max, int)
        or not 0 < hard_max <= 32
    ):
        raise BSimEvidenceError("fresh capture worker ceiling must be in 1..32")
    for key in ("profile", "outputs"):
        if not isinstance(plan.get(key), dict):
            raise BSimEvidenceError(f"fresh capture plan lacks {key}")
    return plan


def _expected(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise BSimEvidenceError(f"{label} must be a positive integer")
    return value


def _validate_code_identity(plan: dict[str, Any]) -> dict[str, Any]:
    execution = plan.get("execution")
    if not isinstance(execution, dict):
        raise BSimEvidenceError("fresh capture plan lacks execution code identity")
    result: dict[str, Any] = {}
    for key, expected_relative in _REQUIRED_CODE_IDENTITY.items():
        if execution.get(key) != expected_relative:
            raise BSimEvidenceError(f"fresh capture plan selects another {key}")
        expected_sha = execution.get(f"{key}_sha256")
        if (
            not isinstance(expected_sha, str)
            or len(expected_sha) != 64
            or any(character not in _LOWER_HEX for character in expected_sha)
        ):
            raise BSimEvidenceError(f"fresh capture plan lacks {key} SHA-256")
        path = (PROJECT_ROOT / expected_relative).resolve()
        if not path.is_file() or path.is_symlink():
            raise BSimEvidenceError(f"fresh capture implementation is unsafe: {key}")
        actual_sha = sha256_file(path)
        if actual_sha != expected_sha:
            raise BSimEvidenceError(f"fresh capture implementation changed: {key}")
        result[key] = file_identity(path)
    return result


def _validate_runtime_manifest_authority(
    profile: dict[str, Any], runtime_manifest_path: Path
) -> dict[str, object]:
    if profile.get("ghidra_runtime_manifest_state") != (
        "materialized-and-sha256-verified"
    ):
        raise BSimEvidenceError("Ghidra runtime-manifest authority state differs")
    spelling = profile.get("ghidra_runtime_manifest_object_key")
    if (
        not isinstance(spelling, str)
        or not spelling
        or "\\" in spelling
        or "\x00" in spelling
    ):
        raise BSimEvidenceError("Ghidra runtime-manifest object key is unsafe")
    relative = PurePosixPath(spelling)
    if relative.is_absolute() or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise BSimEvidenceError("Ghidra runtime-manifest object key is unsafe")
    candidate = PROJECT_ROOT
    for part in relative.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise BSimEvidenceError(
                "Ghidra runtime-manifest object traverses a symlink"
            )
    if not candidate.is_file() or candidate.is_symlink():
        raise BSimEvidenceError("Ghidra runtime-manifest object is unavailable")
    expected_sha256 = profile.get("ghidra_runtime_manifest_sha256")
    if (
        sha256_file(candidate) != expected_sha256
        or candidate.read_bytes() != runtime_manifest_path.read_bytes()
    ):
        raise BSimEvidenceError("Ghidra runtime-manifest object differs from the plan")
    return file_identity(candidate)


def _validate_fresh_import_receipt(
    receipt: object,
    *,
    receipt_path: Path,
    staged_inventory: dict[str, Any],
    staged_inventory_path: Path,
    source_inventory_sha256: str,
    project_parent: Path,
    project_name: str,
    language_id: str,
    compiler_spec_id: str,
    analysis_policy_id: str,
) -> dict[str, Any]:
    """Bind a successful importer receipt to this exact capture attempt."""

    if not isinstance(receipt, dict):
        raise BSimEvidenceError("fresh import receipt is not an object")
    expected_header = {
        "schema_version": "fidb-bsim-fresh-project-import/v1",
        "status": "pass",
        "language_id": language_id,
        "compiler_spec_id": compiler_spec_id,
        "analysis_policy_id": analysis_policy_id,
        "object_count": staged_inventory["object_count"],
        "object_bytes": staged_inventory["object_bytes"],
        "program_count": staged_inventory["object_count"],
    }
    for key, expected in expected_header.items():
        if receipt.get(key) != expected:
            raise BSimEvidenceError(f"fresh import receipt differs: {key}")
    project = receipt.get("project")
    if not isinstance(project, dict) or project != {
        "parent": str(project_parent.resolve()),
        "name": project_name,
    }:
        raise BSimEvidenceError("fresh import receipt identifies another project")
    inventory = receipt.get("inventory")
    staged_file = file_identity(staged_inventory_path)
    expected_inventory = {
        "path": str(staged_inventory_path.resolve()),
        "sha256": staged_file["sha256"],
        "inventory_sha256": staged_inventory["inventory_sha256"],
        "source_inventory_sha256": source_inventory_sha256,
    }
    if not isinstance(inventory, dict) or inventory != expected_inventory:
        raise BSimEvidenceError("fresh import receipt inventory binding differs")
    inputs = receipt.get("inputs")
    expected_rows = staged_inventory.get("objects")
    if (
        not isinstance(inputs, list)
        or not isinstance(expected_rows, list)
        or len(inputs) != staged_inventory["object_count"]
        or len(expected_rows) != staged_inventory["object_count"]
    ):
        raise BSimEvidenceError("fresh import receipt input cardinality differs")
    for expected, observed in zip(expected_rows, inputs, strict=True):
        if not isinstance(expected, dict) or not isinstance(observed, dict):
            raise BSimEvidenceError("fresh import receipt has a malformed input row")
        for key in (
            "position",
            "name",
            "path",
            "bytes",
            "sha256",
            "executable_md5",
        ):
            if observed.get(key) != expected.get(key):
                raise BSimEvidenceError(
                    f"fresh import receipt input {expected.get('position')} differs: {key}"
                )
        program = observed.get("program")
        expected_program = {
            "name": expected["name"],
            "input_sha256": expected["sha256"],
            "executable_md5": expected["executable_md5"],
            "language_id": language_id,
            "compiler_spec_id": compiler_spec_id,
        }
        if not isinstance(program, dict) or any(
            program.get(key) != value for key, value in expected_program.items()
        ):
            raise BSimEvidenceError(
                f"fresh import receipt Program {expected.get('position')} differs"
            )
        domain_path = program.get("domain_path")
        if not isinstance(domain_path, str) or not domain_path:
            raise BSimEvidenceError("fresh import receipt Program lacks a domain path")
    return {
        "receipt": file_identity(receipt_path),
        "inventory": expected_inventory,
        "program_count": receipt["program_count"],
        "object_count": receipt["object_count"],
        "object_bytes": receipt["object_bytes"],
    }


def _comparison_from_capture(
    path: Path,
    fresh: dict[str, Any],
    expected_profile: str,
    fresh_source_cell: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise BSimEvidenceError(f"retained comparison result is unavailable: {path}")
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimEvidenceError("retained comparison result is unreadable") from error
    if not isinstance(result, dict) or result.get("status") != "pass":
        raise BSimEvidenceError("retained comparison result is not a pass")
    if fresh_source_cell is not None:
        retained_source = result.get("source_cell")
        if not isinstance(retained_source, dict):
            raise BSimEvidenceError("retained comparison lacks source-cell identity")
        for key in ("source_cell_id", "exact_identity"):
            if retained_source.get(key) != fresh_source_cell.get(key):
                raise BSimEvidenceError(
                    f"retained comparison describes another source cell: {key}"
                )
        retained_seal = retained_source.get("cell_seal")
        fresh_seal = fresh_source_cell.get("cell_seal")
        if (
            not isinstance(retained_seal, dict)
            or not isinstance(fresh_seal, dict)
            or retained_seal.get("sha256") != fresh_seal.get("sha256")
        ):
            raise BSimEvidenceError(
                "retained comparison describes another source cell: seal"
            )
    profile = result.get("profile_validation")
    normalized = result.get("normalized")
    if not isinstance(profile, dict) or profile.get("profile_id") != expected_profile:
        raise BSimEvidenceError("retained comparison used a different BSim profile")
    if not isinstance(normalized, dict):
        raise BSimEvidenceError("retained comparison lacks normalized semantics")
    if normalized.get("semantic_sha256") != fresh["semantic_sha256"]:
        raise BSimEvidenceError("fresh and retained BSim semantics differ")
    if (
        normalized.get("program_count") != fresh["program_count"]
        or normalized.get("signature_count") != fresh["signature_count"]
    ):
        raise BSimEvidenceError("fresh and retained BSim semantic counts differ")
    return {
        "status": "pass",
        "role": "comparison-only",
        "method": "previous-retained-project-capture",
        "capture_result": file_identity(path),
        "semantic_sha256": fresh["semantic_sha256"],
        "program_count": fresh["program_count"],
        "signature_count": fresh["signature_count"],
    }


def _comparison_from_project(
    *,
    parent: Path,
    name: str,
    expected_tree_sha256: str,
    output: Path,
    launcher: Path,
    environment: dict[str, str],
    timeout_seconds: int,
    profile: dict[str, Any],
    fresh: dict[str, Any],
) -> dict[str, Any]:
    copied_parent = output / "work/comparison-project"
    source, copied = copy_frozen_project(parent, name, copied_parent)
    if source["sha256"] != expected_tree_sha256:
        raise BSimEvidenceError(
            "retained comparison project digest differs from authority"
        )
    signatures = output / "work/comparison-signatures"
    signatures.mkdir(parents=True)
    run = _run_logged(
        [
            str(launcher),
            "generatesigs",
            "ghidra:" + str((copied_parent / name).resolve()),
            str(signatures),
            "--config",
            str(profile["configuration_name"]),
            "--overwrite",
        ],
        environment=environment,
        log_path=output / "logs/comparison-generatesigs.log",
        timeout_seconds=timeout_seconds,
    )
    if run["returncode"] != 0:
        raise BSimEvidenceError("retained comparison BSim generation failed")
    normalized = profile_signature_directory(
        signatures,
        expected_layout=int(profile["xml_layout_version"]),
        expected_major=int(profile["decompiler_signature_major"]),
        expected_minor=int(profile["decompiler_signature_minor"]),
        expected_settings=str(profile["settings"]),
    )
    if (
        normalized["semantic_sha256"] != fresh["semantic_sha256"]
        or normalized["program_count"] != fresh["program_count"]
        or normalized["signature_count"] != fresh["signature_count"]
    ):
        raise BSimEvidenceError("fresh and retained-project BSim semantics differ")
    final = project_tree_snapshot(parent, name)
    if final != source:
        raise BSimEvidenceError("retained comparison project changed during comparison")
    return {
        "status": "pass",
        "role": "comparison-only",
        "method": "fresh-copy-of-retained-project",
        "source_project": source,
        "copied_project": copied,
        "generation": run,
        "semantic_sha256": fresh["semantic_sha256"],
        "program_count": fresh["program_count"],
        "signature_count": fresh["signature_count"],
    }


def _admit_semantic_evidence(
    normalized: dict[str, Any],
    reconciliation: dict[str, Any],
    admission: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply the reviewed capture policy and return the sealed summaries."""

    admitted_reconciliation = reconciliation_admission(reconciliation, admission)
    if normalized["vector_hash_collision_count"] != 0:
        raise BSimEvidenceError("BSim vector hash64 maps to conflicting full vectors")
    return (
        {
            "semantic_sha256": normalized["semantic_sha256"],
            "program_count": normalized["program_count"],
            "signature_count": normalized["signature_count"],
            "omitted_function_count": normalized["omitted_function_count"],
            "unique_vector_count": normalized["unique_vector_count"],
            "vector_hash_collision_count": normalized["vector_hash_collision_count"],
        },
        {
            "status": reconciliation["status"],
            "sha256": reconciliation["reconciliation_sha256"],
            "totals": reconciliation["totals"],
            "admission": admitted_reconciliation,
        },
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell_seal", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--timeout-seconds", required=True, type=int)
    parser.add_argument("--expected-inventory-sha256", required=True)
    parser.add_argument("--expected-object-count", required=True, type=int)
    parser.add_argument("--expected-object-bytes", required=True, type=int)
    parser.add_argument("--project-name", default="fresh_bsim_cell")
    parser.add_argument(
        "--java-home", type=Path, default=Path("/usr/lib/jvm/java-21-openjdk")
    )
    parser.add_argument(
        "--java-tool-options",
        default="-Xms256m -Xmx4g -XX:ActiveProcessorCount=4",
    )
    parser.add_argument("--vm-arg", action="append", default=[])
    parser.add_argument("--h2-round-trip", action="store_true")
    parser.add_argument(
        "--prune-work-after-pass",
        action="store_true",
        help="unsupported until FID retention gates are integrated",
    )
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--retained-capture-result", type=Path)
    comparison.add_argument("--retained-project-parent", type=Path)
    parser.add_argument("--retained-project-name")
    parser.add_argument("--expected-retained-project-tree-sha256")
    arguments = parser.parse_args(argv)

    if arguments.prune_work_after_pass:
        raise BSimEvidenceError(
            "--prune-work-after-pass is unsupported for fresh sealed-object "
            "capture until the FID retention gates are integrated"
        )
    output = arguments.output.expanduser().resolve()
    plan_path = arguments.plan.expanduser().resolve()
    seal_path = arguments.cell_seal.expanduser().resolve()
    project_name = _fresh_project_name(arguments.project_name)
    if output.exists() or output.is_symlink():
        raise BSimEvidenceError(f"capture output already exists: {output}")
    if arguments.timeout_seconds <= 0:
        raise BSimEvidenceError("--timeout-seconds must be positive")
    if len(arguments.expected_inventory_sha256) != 64 or any(
        character not in _LOWER_HEX for character in arguments.expected_inventory_sha256
    ):
        raise BSimEvidenceError("expected inventory digest must be a SHA-256")
    _expected(arguments.expected_object_count, "expected object count")
    _expected(arguments.expected_object_bytes, "expected object bytes")
    if arguments.retained_project_parent is not None and (
        not arguments.retained_project_name
        or not arguments.expected_retained_project_tree_sha256
    ):
        raise BSimEvidenceError(
            "retained project comparison requires name and tree digest"
        )
    if arguments.retained_project_parent is None and (
        arguments.retained_project_name
        or arguments.expected_retained_project_tree_sha256
    ):
        raise BSimEvidenceError("retained project comparison arguments are incomplete")
    java_home = arguments.java_home.expanduser().resolve()
    if not (java_home / "bin/java").is_file():
        raise BSimEvidenceError(f"JAVA_HOME lacks bin/java: {java_home}")

    output.mkdir(parents=True)
    result_path = output / "capture-result.json"
    result: dict[str, Any] = {
        "schema_version": RESULT_SCHEMA,
        "capture_method": CAPTURE_METHOD,
        "status": "failed",
        "created_at": datetime.now(UTC).isoformat(),
        "plan": file_identity(plan_path),
    }
    try:
        plan = _load_plan(plan_path)
        result["code_identity"] = _validate_code_identity(plan)
        profile = dict(plan["profile"])
        outputs = dict(plan["outputs"])
        attempt_root = seal_path.parent.parent.resolve()
        result["source_cell"] = _bind_source_cell(
            plan, seal_path, attempt_root, attempt_root
        )
        inventory = load_sealed_object_inventory(seal_path, PROJECT_ROOT)
        expected_inventory = {
            "inventory_sha256": arguments.expected_inventory_sha256,
            "object_count": arguments.expected_object_count,
            "object_bytes": arguments.expected_object_bytes,
        }
        for key, expected_value in expected_inventory.items():
            if inventory.get(key) != expected_value:
                raise BSimEvidenceError(
                    f"sealed object inventory differs from manifest: {key}"
                )
        inventory_path = output / "evidence/sealed-object-inventory.json"
        write_json_atomic(inventory_path, inventory)
        staged = stage_sealed_objects(inventory, PROJECT_ROOT, output / "work/inputs")
        staged_path = output / "evidence/staged-object-inventory.json"
        write_json_atomic(staged_path, staged)
        result["sealed_objects"] = {
            "inventory": file_identity(inventory_path),
            "inventory_sha256": inventory["inventory_sha256"],
            "object_count": inventory["object_count"],
            "object_bytes": inventory["object_bytes"],
            "staged_inventory": file_identity(staged_path),
            "staged_inventory_sha256": staged["inventory_sha256"],
        }

        headless, install_dir = find_ghidra()
        result["profile_validation"] = _validate_profile(plan, headless, install_dir)
        bsim_launcher = Path(str(result["profile_validation"]["bsim_launcher"]))
        expected_launcher = profile.get("bsim_launcher")
        expected_launcher_sha256 = profile.get("bsim_launcher_sha256")
        if (
            not isinstance(expected_launcher, str)
            or not Path(expected_launcher).is_absolute()
            or Path(expected_launcher).is_symlink()
            or bsim_launcher.is_symlink()
            or not bsim_launcher.is_file()
            or not os.access(bsim_launcher, os.X_OK)
            or bsim_launcher.resolve() != Path(expected_launcher).resolve()
            or sha256_file(bsim_launcher) != expected_launcher_sha256
            or profile.get("exporter_sha256") != profile.get("bsim_jar_sha256")
        ):
            raise BSimEvidenceError(
                "official BSim launcher or exporter differs from the plan"
            )
        result["profile_validation"]["bsim_launcher_identity"] = file_identity(
            bsim_launcher
        )
        runtime_path = output / "profile/ghidra-runtime.manifest"
        runtime = materialize_runtime_manifest(
            Path(str(profile["ghidra_runtime_root"])), runtime_path
        )
        if runtime["manifest"]["sha256"] != profile["ghidra_runtime_manifest_sha256"]:
            raise BSimEvidenceError("Ghidra runtime manifest differs from the plan")
        runtime["authority_object"] = _validate_runtime_manifest_authority(
            profile, runtime_path
        )
        result["runtime_manifest"] = runtime

        environment = ghidra_environment(output / "work/ghidra-user")
        environment["JAVA_HOME"] = str(java_home)
        environment["JAVA_TOOL_OPTIONS"] = " ".join(
            part
            for part in (
                arguments.java_tool_options.strip(),
                f"-Duser.home={(output / 'work/ghidra-user').resolve()}",
            )
            if part
        )
        environment["GHIDRA_BSIM_MAXMEM"] = "4G"

        project_parent = output / "work/project"
        import_receipt_path = output / "evidence/fresh-import-receipt.json"
        import_command = [
            sys.executable,
            str(Path(__file__).with_name("import_bsim_sealed_objects.py")),
            str(staged_path),
            str(project_parent),
            project_name,
            str(import_receipt_path),
            "--language",
            str(result["source_cell"]["language_id"]),
            "--compiler-spec",
            str(result["source_cell"]["compiler_spec_id"]),
            "--analysis-policy",
            str(result["source_cell"]["analysis_policy_id"]),
        ]
        for vm_argument in arguments.vm_arg:
            import_command.append(f"--vm-arg={vm_argument}")
        import_run = _run_logged(
            import_command,
            environment=environment,
            log_path=output / "logs/fresh-import.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["fresh_import_run"] = import_run
        if import_run["returncode"] != 0:
            raise BSimEvidenceError(
                f"fresh Ghidra import failed with exit {import_run['returncode']}"
            )
        try:
            import_receipt = json.loads(import_receipt_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BSimEvidenceError("fresh import receipt is unreadable") from error
        result["fresh_import"] = _validate_fresh_import_receipt(
            import_receipt,
            receipt_path=import_receipt_path,
            staged_inventory=staged,
            staged_inventory_path=staged_path,
            source_inventory_sha256=str(inventory["inventory_sha256"]),
            project_parent=project_parent,
            project_name=project_name,
            language_id=str(result["source_cell"]["language_id"]),
            compiler_spec_id=str(result["source_cell"]["compiler_spec_id"]),
            analysis_policy_id=str(result["source_cell"]["analysis_policy_id"]),
        )
        result["fresh_import"]["project"] = project_tree_snapshot(
            project_parent, project_name
        )

        launcher = Path(str(result["profile_validation"]["bsim_launcher"]))
        signatures = output / "work/signatures"
        signatures.mkdir(parents=True)
        generation = _run_logged(
            [
                str(launcher),
                "generatesigs",
                "ghidra:" + str((project_parent / project_name).resolve()),
                str(signatures),
                "--config",
                str(profile["configuration_name"]),
                "--overwrite",
            ],
            environment=environment,
            log_path=output / "logs/generatesigs.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["generation"] = generation
        if generation["returncode"] != 0:
            raise BSimEvidenceError(
                f"official BSim exporter failed with exit {generation['returncode']}"
            )

        program_inventory_path = output / "evidence/program-inventory.json"
        inventory_command = [
            sys.executable,
            str(Path(__file__).with_name("bsim_program_inventory.py")),
            str(project_parent),
            project_name,
            str(program_inventory_path),
        ]
        for vm_argument in arguments.vm_arg:
            inventory_command.append(f"--vm-arg={vm_argument}")
        inventory_run = _run_logged(
            inventory_command,
            environment=environment,
            log_path=output / "logs/program-inventory.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["inventory_run"] = inventory_run
        if inventory_run["returncode"] != 0:
            raise BSimEvidenceError(
                f"Program inventory failed with exit {inventory_run['returncode']}"
            )
        program_inventory = load_program_inventory(program_inventory_path)
        result["program_inventory"] = file_identity(program_inventory_path)
        mapping = reconcile_fresh_programs(
            inventory,
            program_inventory,
            language_id=str(result["source_cell"]["language_id"]),
            compiler_spec_id=str(result["source_cell"]["compiler_spec_id"]),
        )
        mapping_path = output / "evidence/fresh-program-mapping.json"
        write_json_atomic(mapping_path, mapping)
        result["program_mapping"] = {
            "evidence": file_identity(mapping_path),
            "mapping_sha256": mapping["mapping_sha256"],
            "program_count": mapping["program_count"],
        }

        normalized = profile_signature_directory(
            signatures,
            expected_layout=int(profile["xml_layout_version"]),
            expected_major=int(profile["decompiler_signature_major"]),
            expected_minor=int(profile["decompiler_signature_minor"]),
            expected_settings=str(profile["settings"]),
        )
        semantic_summary = semantic_profile_summary(normalized)
        semantic_path = output / "evidence/semantic-summary.json"
        write_json_atomic(semantic_path, semantic_summary)
        vector_path = output / "evidence/vector-index.bin"
        vector_index = write_vector_index(vector_path, normalized)
        reconciliation = reconcile_profile(normalized, program_inventory)
        normalized_result, reconciliation_result = _admit_semantic_evidence(
            normalized, reconciliation, plan["admission"]
        )
        reconciliation_path = output / "evidence/reconciliation.json"
        write_json_atomic(reconciliation_path, reconciliation)
        result["normalized"] = {
            "evidence": file_identity(semantic_path),
            **normalized_result,
        }
        result["vector_index"] = vector_index
        result["reconciliation"] = {
            "evidence": file_identity(reconciliation_path),
            **reconciliation_result,
        }

        if arguments.retained_capture_result is not None:
            result["retained_comparison"] = _comparison_from_capture(
                arguments.retained_capture_result.expanduser().resolve(),
                normalized,
                str(profile["id"]),
                dict(result["source_cell"]),
            )
        elif arguments.retained_project_parent is not None:
            result["retained_comparison"] = _comparison_from_project(
                parent=arguments.retained_project_parent.expanduser().resolve(),
                name=_safe_project_name(str(arguments.retained_project_name)),
                expected_tree_sha256=str(
                    arguments.expected_retained_project_tree_sha256
                ),
                output=output,
                launcher=launcher,
                environment=environment,
                timeout_seconds=arguments.timeout_seconds,
                profile=profile,
                fresh=normalized,
            )

        if not arguments.h2_round_trip:
            raise BSimEvidenceError(
                "fresh sealed-object capture requires an H2 round trip"
            )
        result["h2_round_trip"] = _h2_round_trip(
            launcher,
            signatures,
            normalized,
            output / "work/h2-round-trip",
            environment,
            arguments.timeout_seconds,
            str(profile["configuration_name"]),
        )
        result["input_objects"] = _retain_inputs(
            output / "work/inputs", program_inventory, output / "inputs/sha256"
        )

        bundle_staging = output / "work/bundle-content"
        _copy_bundle_content(signatures, semantic_summary, profile, bundle_staging)
        bundle = package_content_bundle(
            bundle_staging,
            output / "objects/bsim-signatures.tar.zst",
            zstd_level=int(outputs["proposed_zstd_level"]),
            zstd_threads=int(outputs["zstd_threads"]),
        )
        retained_manifest = output / "evidence/bundle-content-manifest.json"
        shutil.copy2(Path(str(bundle["content_manifest"]["path"])), retained_manifest)
        bundle["content_manifest"] = file_identity(retained_manifest)
        result["bundle"] = bundle
        result["fresh_project_final"] = project_tree_snapshot(
            project_parent, project_name
        )
        result["logs_manifest"] = materialize_runtime_manifest(
            output / "logs", output / "evidence/logs.manifest"
        )

        provenance_path = output / "evidence/capture-pass-before-cleanup.json"
        provenance = {
            "schema_version": "fidb-bsim-capture-pass-before-cleanup/v1",
            "capture_method": CAPTURE_METHOD,
            "status": "pass",
            "plan": result["plan"],
            "code_identity": result["code_identity"],
            "source_cell": result["source_cell"],
            "source_project": {
                "role": "sealed-object-authority",
                "cell_seal": result["source_cell"]["cell_seal"],
                "sealed_objects": result["sealed_objects"],
            },
            "copied_project": result["fresh_project_final"],
            "fresh_import": result["fresh_import"],
            "program_inventory": result["program_inventory"],
            "program_mapping": result["program_mapping"],
            "profile_validation": result["profile_validation"],
            "generation": result["generation"],
            "runtime_manifest": result["runtime_manifest"],
            "normalized": result["normalized"],
            "vector_index": result["vector_index"],
            "reconciliation": result["reconciliation"],
            "h2_round_trip": result["h2_round_trip"],
            "retained_comparison": result.get("retained_comparison"),
            "input_objects": result["input_objects"],
            "logs_manifest": result["logs_manifest"],
            "bundle": result["bundle"],
        }
        write_json_atomic(provenance_path, provenance)
        result["pre_cleanup_pass_receipt"] = file_identity(provenance_path)
        result["provenance_receipt"] = result["pre_cleanup_pass_receipt"]
        result["work_cleanup"] = fresh_work_retention(output)
        result["status"] = "pass"
        write_json_atomic(result_path, result)
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        write_json_atomic(result_path, result)
        raise
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
