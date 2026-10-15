#!/usr/bin/env python3
"""Deterministically materialize the reviewed C10 BSim execution authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tomllib
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INTENT_SCHEMA = "fidb-bsim-c10-generation-intent/v1"
PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
REVIEWED_INTENT_STATE = "user-approved-awaiting-gates"
CURRENT_GENERATION = "v11"
CURRENT_CAMPAIGN_ID = f"c10-bsim-fresh-sealed-generation-{CURRENT_GENERATION}"
DEFAULT_INTENT = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.intent.toml")
DEFAULT_PLAN = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.toml")
DEFAULT_MANIFEST = Path(f"var/fidb-bsim/{CURRENT_CAMPAIGN_ID}/materialized-plan.json")
DEFAULT_QUEUE = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.queue.toml")
DEFAULT_ARMED_QUEUE = Path(
    f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.armed.queue.toml"
)


def _project_output(value: Path, label: str) -> Path:
    path = (PROJECT_ROOT / value).resolve()
    try:
        path.relative_to(PROJECT_ROOT)
    except ValueError as error:
        raise ValueError(f"{label} escapes the project") from error
    return path


def _replace_text(path: Path, rendered: str, *, create_only: bool) -> None:
    if create_only and (path.exists() or path.is_symlink()):
        raise ValueError(f"refusing to overwrite closed C10 authority: {path}")
    temporary = _stage_text(path, rendered)
    try:
        os.replace(temporary, path)
        _fsync_parent(path)
    finally:
        temporary.unlink(missing_ok=True)


def _stage_text(path: Path, rendered: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    if temporary.exists() or temporary.is_symlink():
        raise ValueError(f"C10 authority temporary path already exists: {temporary}")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return temporary


def _fsync_parent(path: Path) -> None:
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _unlink_exact(path: Path, rendered: str) -> None:
    if (
        path.is_file()
        and not path.is_symlink()
        and path.read_text(encoding="utf-8") == rendered
    ):
        path.unlink()
        _fsync_parent(path)


def _closed_set_api() -> tuple[Any, Any, Any, Any, Any]:
    """Load the sibling planner under both script and module invocation."""

    project_root_text = str(PROJECT_ROOT)
    if project_root_text not in sys.path:
        sys.path.insert(0, project_root_text)
    from scripts.plan_bsim_c10 import (  # pylint: disable=import-outside-toplevel
        build_manifest,
        render_armed_queue,
        render_disarmed_queue,
        render_manifest,
        write_closed_outputs,
    )

    return (
        build_manifest,
        render_armed_queue,
        render_disarmed_queue,
        render_manifest,
        write_closed_outputs,
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _verified_path(path_value: str, expected: str, label: str) -> Path:
    path = (PROJECT_ROOT / path_value).resolve()
    try:
        path.relative_to(PROJECT_ROOT)
    except ValueError as error:
        raise ValueError(f"{label} escapes the project") from error
    if sha256_file(path) != expected:
        raise ValueError(f"{label} digest mismatch")
    return path


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, list):
        if any(isinstance(item, (dict, list)) for item in value):
            raise TypeError("nested TOML arrays are not supported by this materializer")
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML value: {type(value).__name__}")


def render_plan(root: dict[str, Any], tables: list[tuple[str, dict[str, Any]]]) -> str:
    lines = [f"{key} = {_toml_value(value)}" for key, value in root.items()]
    for name, table in tables:
        lines.extend(("", f"[{name}]"))
        for key, value in table.items():
            if isinstance(value, dict):
                raise TypeError(f"nested table is not supported: {name}.{key}")
            lines.append(f"{key} = {_toml_value(value)}")
    return "\n".join(lines) + "\n"


def build_authority(intent_path: Path) -> str:
    intent = tomllib.loads(intent_path.read_text(encoding="utf-8"))
    if intent.get("schema_version") != INTENT_SCHEMA:
        raise ValueError("unsupported C10 intent schema")
    if intent.get("state") != REVIEWED_INTENT_STATE:
        raise ValueError(
            "C10 intent is not human-reviewed for materialization; "
            f"state must be {REVIEWED_INTENT_STATE!r}"
        )
    if intent.get("portable_signatures_only") is not True:
        raise ValueError("C10 intent must remain portable-signatures-only")
    if intent.get("postgresql_materialization") is not False:
        raise ValueError("C10 intent must forbid PostgreSQL materialization")

    function_omissions = dict(intent["function_omissions"])
    expected_function_omissions = {
        "mode": "admit-explicit-vectorless-primary-descriptors",
        "allow_explicit_function_omissions": True,
        "max_explicit_function_omissions_per_asset": 1,
        "max_explicit_function_omission_rate_ppm": 100,
        "require_zero_unexplained_function_errors": True,
        "require_h2_round_trip_omission_identity": True,
    }
    if function_omissions != expected_function_omissions:
        raise ValueError("C10 function-omission policy is not the reviewed successor")

    sealed_inputs = dict(intent["sealed_inputs"])
    expected_sealed_inputs = {
        "mode": "fresh-sealed-object-import",
        "authority": "cell-seal-evidence-analysis-artifacts",
        "inventory_order": "cell-seal-semicolon-order",
        "digest_algorithm": "sha256",
        "rehash_before_import": True,
        "require_one_program_per_object": True,
        "retained_project_role": "comparison-only-optional",
        "project_creation": "isolated-clean-create",
    }
    if sealed_inputs != expected_sealed_inputs:
        raise ValueError(
            "C10 sealed-input contract is not the reviewed fresh-import method"
        )

    inherited = intent["inherit"]
    parent_path = _verified_path(
        inherited["profile_plan"], inherited["profile_plan_sha256"], "parent plan"
    )
    parent = tomllib.loads(parent_path.read_text(encoding="utf-8"))
    if parent.get("schema_version") != "fidb-bsim-backfill-plan/v1":
        raise ValueError("unsupported inherited BSim plan")

    population = dict(intent["source_population"])
    _verified_path(
        population["authority"], population["authority_sha256"], "C53 authority"
    )
    _verified_path(
        population["safeguard_receipt"],
        population["safeguard_receipt_sha256"],
        "C53 safeguard receipt",
    )
    _verified_path(
        population["ledger_snapshot"],
        population["ledger_snapshot_sha256"],
        "C53 ledger snapshot",
    )

    selection = dict(intent["selection"])
    source_path = _verified_path(
        selection["source_authority"],
        selection["source_authority_sha256"],
        "C10 source authority",
    )
    source = tomllib.loads(source_path.read_text(encoding="utf-8"))
    actual_order = [row["id"] for row in source.get("source", [])]
    if actual_order != selection["ordered_libraries"]:
        raise ValueError("C10 source order differs from the intent")
    if len(actual_order) != selection["expected_libraries"]:
        raise ValueError("C10 source count differs from the intent")

    bridge = dict(intent["analysis_policy_bridge"])
    _verified_path(bridge["path"], bridge["sha256"], "analysis-policy bridge")

    dispatch = dict(intent["dispatch"])
    dispatch_path = (PROJECT_ROOT / dispatch["path"]).resolve()
    dispatch["sha256"] = sha256_file(dispatch_path)
    dispatch_document = tomllib.loads(dispatch_path.read_text(encoding="utf-8"))
    if dispatch_document.get("schema_version") != "fidb-bsim-workload-dispatch/v1":
        raise ValueError("unsupported workload-dispatch schema")
    strata = dispatch_document.get("stratum", [])
    if [row.get("library_id") for row in strata] != actual_order:
        raise ValueError("workload dispatch does not exactly match C10 order")
    if dispatch_document.get("decision", {}).get("hard_max_workers") != 10:
        raise ValueError("workload dispatch must hard-cap workers at ten")
    for benchmark in dispatch_document.get("benchmark", []):
        _verified_path(
            benchmark["policy"], benchmark["policy_sha256"], "dispatch policy"
        )
        _verified_path(
            benchmark["result"], benchmark["result_sha256"], "dispatch benchmark"
        )

    code_paths = {
        "authority_generator": "scripts/materialize_bsim_c10_authority.py",
        "work_materializer": "scripts/plan_bsim_c10.py",
        "capture_driver": "scripts/capture_bsim_objects.py",
        "capture_support_driver": "scripts/capture_bsim_project.py",
        "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
        "sealed_object_module": "src/fidb_poc/bsim_sealed_objects.py",
        "ghidra_fid_module": "src/fidb_poc/ghidra_fid.py",
        "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
        "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
        "program_inventory_exporter": "scripts/bsim_program_inventory.py",
        "evidence_module": "src/fidb_poc/bsim_evidence.py",
        "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
        "coordinator_module": "src/fidb_poc/coordinator.py",
        "coordinator_config_module": "src/fidb_poc/coordinator_config.py",
        "plan_request_module": "src/fidb_poc/plan_request.py",
        "bsim_queue_module": "src/fidb_poc/bsim_queue.py",
        "bsim_queue_cli_module": "src/fidb_poc/bsim_queue_cli.py",
        "bsim_admission_module": "src/fidb_poc/bsim_admission.py",
        "bsim_preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
        "queue_service_module": "src/fidb_poc/queue_cli.py",
        "operations_policy_module": "src/fidb_poc/operations_policy.py",
        "application_cli_module": "src/fidb_poc/cli.py",
        "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
        "worker_service_template": "operations/fidb-bsim-worker@.service",
        "worker_environment_template": "operations/bsim-worker.env.example",
        "pipeline_module": "src/fidb_poc/pipeline.py",
        "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
        "source_pack_module": "src/fidb_poc/source_packs.py",
        "toolchain_cache_module": "src/fidb_poc/toolchain_cache.py",
    }
    code_identity: dict[str, Any] = {}
    for key, value in code_paths.items():
        path = PROJECT_ROOT / value
        if not path.is_file():
            raise ValueError(f"required C10 implementation is unavailable: {value}")
        code_identity[key] = value
        code_identity[f"{key}_sha256"] = sha256_file(path)

    qualification_code_paths = {
        "campaign_supervisor": "scripts/supervise_bsim_c10.py",
        "work_runner": "scripts/bsim_c10_work.py",
        "work_module": "src/fidb_poc/bsim_c10_work.py",
        "work_ledger_schema": "bsim/work-ledger-v2.sql",
        "hardware_worker_resolver": "scripts/resolve_bsim_c10_workers.py",
        "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
        "preflight_runner": "scripts/preflight_bsim_c10.py",
        "preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
        "capture_driver": "scripts/capture_bsim_objects.py",
    }
    qualification_execution: dict[str, Any] = {
        "production_workers": 10,
        "hard_max_workers": 10,
        "max_active_chunks": 1,
        "stop_on_first_failure": True,
        "outer_cell_timeout_seconds": intent["execution"]["outer_cell_timeout_seconds"],
        "resolver_timeout_seconds": intent["execution"]["resolver_timeout_seconds"],
        "supervisor_chunk_timeout_seconds": intent["execution"][
            "library_batch_timeout_seconds"
        ],
        "termination_grace_seconds": intent["execution"]["termination_grace_seconds"],
    }
    for key in (
        "historical_c53_work_ledger",
        "historical_c53_work_ledger_sha256",
        "historical_c53_campaign_id",
        "historical_c53_expected_plan_digest",
        "historical_c53_expected_manifest_digest",
        "historical_c53_expected_source_population_digest",
        "main_fid_work_ledger",
    ):
        qualification_execution[key] = intent["execution"][key]
    for key, value in qualification_code_paths.items():
        path = PROJECT_ROOT / value
        if not path.is_file():
            raise ValueError(
                f"required C10 qualification implementation is unavailable: {value}"
            )
        qualification_execution[key] = value
        qualification_execution[f"{key}_sha256"] = sha256_file(path)

    profile = dict(parent["profile"])
    bsim_launcher = Path(str(profile["ghidra_runtime_root"])).parent / "support/bsim"
    if (
        bsim_launcher.is_symlink()
        or not bsim_launcher.is_file()
        or not os.access(bsim_launcher, os.X_OK)
    ):
        raise ValueError(
            f"official BSim launcher is unavailable or unsafe: {bsim_launcher}"
        )
    profile["bsim_launcher"] = str(bsim_launcher.resolve())
    profile["bsim_launcher_sha256"] = sha256_file(bsim_launcher)
    if profile.get("exporter_sha256") != profile.get("bsim_jar_sha256"):
        raise ValueError("BSim exporter identity differs from the pinned BSim JAR")
    profile["semantic_normalizer_sha256"] = code_identity["evidence_module_sha256"]
    profile["inventory_reconciler_sha256"] = code_identity["evidence_module_sha256"]
    profile["semantic_normalizer_id"] = "fidb-bsim-semantic-core/v2"
    profile["inventory_reconciler_id"] = "fidb-bsim-program-function-reconciler/v2"
    profile["program_inventory_exporter_sha256"] = code_identity[
        "program_inventory_exporter_sha256"
    ]
    profile["capture_driver_sha256"] = code_identity["capture_driver_sha256"]
    profile["sealed_import_driver_sha256"] = code_identity[
        "sealed_import_driver_sha256"
    ]
    profile["sealed_object_module_sha256"] = code_identity[
        "sealed_object_module_sha256"
    ]
    profile["capture_verifier_sha256"] = code_identity["capture_verifier_sha256"]
    profile["semantic_normalizer_state"] = "successor-exact-path-qualification-required"
    profile["inventory_reconciler_state"] = (
        "successor-exact-path-qualification-required"
    )

    identity = {
        "program_inventory_schema": "fidb-bsim-program-inventory/v1",
        "sealed_object_inventory_schema": "fidb-bsim-sealed-object-inventory/v1",
        "sealed_object_population_schema": (
            "fidb-bsim-c10-sealed-object-population/v1"
        ),
        "sealed_object_digest_algorithm": "sha256",
        "sealed_object_order": "cell-seal-semicolon-order",
        "require_cell_seal_sha256": True,
        "require_every_object_sha256_rehash": True,
        "require_exact_object_count": True,
        "require_one_program_per_object": True,
        "preserve_ghidra_executable_md5": True,
        "sha256_remains_independent_evidence_identity": True,
        "retained_project_role": "comparison-only-optional",
    }

    execution = dict(intent["execution"])
    reviewed_execution = {
        "production_workers": 10,
        "hard_max_workers": 10,
        "max_active_library_batches": 1,
        "initial_production_admission": "first-library-only",
        "auto_advance": "disabled-explicit-library-admission",
        "stop_on_first_failure": True,
        "max_attempts_per_cell": 2,
        "retry_backoff_seconds": 60,
        "retry_backoff_max_seconds": 300,
    }
    for key, expected in reviewed_execution.items():
        if execution.get(key) != expected:
            raise ValueError(f"C10 execution.{key} must be {expected!r}")
    execution.update(code_identity)
    execution["mode"] = "fresh-sealed-object-portable-signature-generation"
    execution["project_open_mode"] = "isolated-clean-create"
    execution["input_authority"] = "cell-seal-evidence-analysis-artifacts"
    execution["retained_project_role"] = "comparison-only-optional"
    execution["outer_worker_unit"] = "one-independent-cell-capture-process"
    execution["jvm_active_processor_count_per_worker"] = 4
    execution["expected_ghidra_shared_pool_threads_per_worker"] = 5
    execution["workload_dispatch"] = dispatch["path"]
    execution["workload_dispatch_sha256"] = dispatch["sha256"]
    execution["campaign_root"] = intent["outputs"]["runtime_root"]
    execution["output_root"] = intent["outputs"]["runtime_root"]
    execution["coordinator_database"] = intent["outputs"]["coordinator_database"]
    execution["canary_root"] = intent["outputs"]["canary_root"]
    execution["production_root"] = intent["outputs"]["production_root"]
    execution["qualification_root"] = intent["outputs"]["qualification_root"]
    execution["worker_resolution_root"] = intent["outputs"]["worker_resolution_root"]
    execution["report_root"] = intent["outputs"]["report_root"]

    outputs = dict(parent["outputs"])
    outputs.update(intent["outputs"])
    if Path(str(outputs.get("coordinator_database"))).name != "coordinator.sqlite3":
        raise ValueError("C10 production state must use coordinator.sqlite3")
    if Path(str(outputs.get("work_ledger"))).name != "qualification-ledger.sqlite3":
        raise ValueError(
            "C10 canary qualification state must use qualification-ledger.sqlite3"
        )
    if outputs.get("coordinator_database") == outputs.get("work_ledger"):
        raise ValueError("C10 qualification and production state must be separate")
    runtime_root = str(intent["outputs"]["runtime_root"])
    outputs["object_root"] = f"{runtime_root}/objects/sha256"
    outputs["input_object_root"] = f"{runtime_root}/inputs/sha256"
    outputs["receipt_root"] = f"{runtime_root}/receipts"
    outputs["evidence_catalogue"] = f"{runtime_root}/catalogue.sqlite3"
    outputs["database_generation_catalogue_root"] = "disabled"

    catalogue = dict(parent["catalogue"])
    evidence_schema = PROJECT_ROOT / str(catalogue["evidence_schema"])
    catalogue["evidence_schema_sha256"] = sha256_file(evidence_schema)
    catalogue["live_backend"] = "disabled-portable-signatures-only"
    catalogue["live_materialization_state"] = "not-authorized"
    catalogue["single_global_database_allowed"] = False
    catalogue["query_fanout_state"] = "not-in-scope"
    catalogue["portable_bundle_preserves_full_vectors"] = True
    catalogue["portable_bundle_binds_vector_sha256"] = True

    admission = {
        "require_runtime_manifest_materialized_in_cas": True,
        "require_input_objects_in_cas": True,
        "require_cell_seal_sha256": True,
        "require_sealed_object_sha256_rehash": True,
        "require_exact_sealed_object_order_and_count": True,
        "require_isolated_clean_project_create": True,
        "require_unambiguous_one_program_per_object_mapping": True,
        "require_expected_program_set_exact": True,
        "require_zero_signature_programs_explicit": True,
        "require_function_errors_zero": False,
        "allow_explicit_function_omissions": function_omissions[
            "allow_explicit_function_omissions"
        ],
        "max_explicit_function_omissions_per_asset": function_omissions[
            "max_explicit_function_omissions_per_asset"
        ],
        "max_explicit_function_omission_rate_ppm": function_omissions[
            "max_explicit_function_omission_rate_ppm"
        ],
        "require_zero_unexplained_function_errors": function_omissions[
            "require_zero_unexplained_function_errors"
        ],
        "require_h2_round_trip_omission_identity": function_omissions[
            "require_h2_round_trip_omission_identity"
        ],
        "require_function_timeouts_zero": True,
        "require_xml_parse": True,
        "require_semantic_normalizer_implemented_and_digest_bound": True,
        "require_inventory_reconciler_implemented_and_digest_bound": True,
        "require_bundle_reopen": True,
        "require_h2_round_trip_for_every_cell": True,
        "require_repeat_export_semantic_digest_for_canaries": True,
        "require_retained_project_semantic_comparison_when_available": True,
        "require_program_function_vector_count_reconciliation": True,
        "require_executable_md5_semantic_consistency_before_database_import": True,
        "require_vector_hash_full_content_uniqueness_before_database_import": True,
        "require_database_generation_cross_catalogue_verification": True,
        "require_output_sha256_and_provenance_verification": True,
    }

    retention = dict(intent["retention"])
    retention["bsim_alone_authorizes_source_attempt_prune"] = False
    worker_policy = dict(intent["worker_policy"])
    expected_worker_policy = {
        "global_hard_max_workers": 10,
        "fresh_concurrency_qualification_state": (
            "unavailable-pending-reviewed-concurrent-fresh-path-qualification"
        ),
        "openssl_max_workers": 10,
        "gmp_max_workers": 10,
        "large_unknown_timeout_sensitive_max_workers": 10,
        "small_medium_current_max_workers": 10,
        "small_medium_future_qualified_ceiling": 32,
        "future_raise_requires_reviewed_fresh_path_concurrent_qualification": True,
        "workers_parallelize_across_cells_only": True,
        "workers_within_one_cell": 1,
    }
    if worker_policy != expected_worker_policy:
        raise ValueError("C10 worker policy is not the reviewed fresh-path policy")
    chunking = dict(intent["chunking"])
    expected_chunking = {
        "mode": "library-granular",
        "canary_max_cells_per_chunk": 1,
        "production_cells_per_library": 222,
        "expected_canary_chunks": 10,
        "expected_production_chunks": 10,
        "canaries_are_scratch_qualifications": True,
        "canary_cells_excluded_from_production": False,
        "homogeneous_library_required": True,
        "oversized_single_cell_allowed": False,
    }
    if chunking != expected_chunking:
        raise ValueError(
            "C10 chunking must be the exact reviewed library-granular policy"
        )

    authorized_date = str(intent["authorized_local_start"]).partition("T")[0]
    if authorized_date != "2026-10-15":
        raise ValueError("C10 intent does not carry the scheduled 2026-10-15 authority")

    root = {
        "schema_version": PLAN_SCHEMA,
        "id": intent["id"],
        "label": intent["label"],
        "state": "approved-disarmed",
        "created_on": authorized_date,
        "authorized_local_start": intent["authorized_local_start"],
        "timezone": intent["timezone"],
        "portable_signatures_only": True,
        "postgresql_materialization": False,
    }
    generation = {
        "intent": intent_path.relative_to(PROJECT_ROOT).as_posix(),
        "intent_sha256": sha256_file(intent_path),
    }
    tables = [
        ("generation", generation),
        ("source_population", population),
        ("selection", selection),
        ("sealed_inputs", sealed_inputs),
        ("analysis_policy_bridge", bridge),
        ("dispatch", dispatch),
        ("profile", profile),
        ("identity", identity),
        ("execution", execution),
        ("qualification_execution", qualification_execution),
        ("worker_policy", worker_policy),
        ("chunking", chunking),
        ("qualification", dict(intent["qualification"])),
        ("outputs", outputs),
        ("catalogue", catalogue),
        ("admission", admission),
        ("retention", retention),
    ]
    rendered = render_plan(root, tables)
    # Parsing our own bytes is part of the deterministic generation boundary.
    tomllib.loads(rendered)
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--intent",
        type=Path,
        default=DEFAULT_INTENT,
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_PLAN)
    parser.add_argument(
        "--manifest-output",
        type=Path,
        default=DEFAULT_MANIFEST,
    )
    parser.add_argument(
        "--queue-output",
        type=Path,
        default=DEFAULT_QUEUE,
    )
    parser.add_argument(
        "--armed-queue-output",
        type=Path,
        default=DEFAULT_ARMED_QUEUE,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument(
        "--write-closed-set",
        action="store_true",
        help=(
            "create the generated plan, exact sealed-object manifest, and "
            "disarmed and armed standard queues; never creates or changes "
            "coordinator state"
        ),
    )
    mode.add_argument(
        "--check-closed-set",
        action="store_true",
        help="byte-check the generated plan, manifest, and both queue authorities",
    )
    args = parser.parse_args()
    intent_path = _project_output(args.intent, "C10 intent")
    output = _project_output(args.output, "C10 plan output")
    manifest_output = _project_output(args.manifest_output, "C10 manifest output")
    queue_output = _project_output(args.queue_output, "C10 queue output")
    armed_queue_output = _project_output(
        args.armed_queue_output, "C10 armed queue output"
    )
    rendered = build_authority(intent_path)
    closed_set = args.write_closed_set or args.check_closed_set
    check = args.check or args.check_closed_set
    manifest: dict[str, Any] | None = None
    if closed_set:
        generated = tomllib.loads(rendered)
        expected_manifest = manifest_output.relative_to(PROJECT_ROOT).as_posix()
        expected_queue = queue_output.relative_to(PROJECT_ROOT).as_posix()
        expected_armed_queue = armed_queue_output.relative_to(PROJECT_ROOT).as_posix()
        if generated["outputs"].get("materialized_manifest") != expected_manifest:
            raise SystemExit(
                "requested manifest output differs from the generated authority"
            )
        if generated["outputs"].get("queue_authority") != expected_queue:
            raise SystemExit(
                "requested queue output differs from the generated authority"
            )
        if generated["outputs"].get("armed_queue_authority") != expected_armed_queue:
            raise SystemExit(
                "requested armed queue output differs from the generated authority"
            )
        (
            build_manifest,
            render_armed_queue,
            render_disarmed_queue,
            render_manifest,
            write_closed_outputs,
        ) = _closed_set_api()
        if check:
            if not output.is_file() or output.read_text(encoding="utf-8") != rendered:
                raise SystemExit("generated C10 BSim authority is stale or absent")
            manifest = build_manifest(PROJECT_ROOT, output)
            manifest_rendered = render_manifest(manifest)
            queue_rendered = render_disarmed_queue(
                PROJECT_ROOT, manifest_output, manifest
            )
            armed_queue_rendered = render_armed_queue(
                PROJECT_ROOT, manifest_output, manifest
            )
            write_closed_outputs(
                manifest_output,
                manifest_rendered,
                queue_output,
                queue_rendered,
                check=True,
            )
            if (
                not armed_queue_output.is_file()
                or armed_queue_output.read_text(encoding="utf-8")
                != armed_queue_rendered
            ):
                raise SystemExit("generated armed C10 queue is stale or absent")
        else:
            for path in (output, manifest_output, queue_output, armed_queue_output):
                if path.exists() or path.is_symlink():
                    raise SystemExit(
                        f"refusing to overwrite closed C10 authority: {path}"
                    )
            staged: list[Path] = []
            committed: list[tuple[Path, str]] = []
            manifest_rendered = ""
            queue_rendered = ""
            armed_queue_rendered = ""
            try:
                staged_plan = _stage_text(output, rendered)
                staged.append(staged_plan)
                manifest = build_manifest(
                    PROJECT_ROOT,
                    staged_plan,
                    authority_plan_path=output,
                )
                manifest_rendered = render_manifest(manifest)
                queue_rendered = render_disarmed_queue(
                    PROJECT_ROOT, manifest_output, manifest
                )
                armed_queue_rendered = render_armed_queue(
                    PROJECT_ROOT, manifest_output, manifest
                )
                staged_manifest = _stage_text(manifest_output, manifest_rendered)
                staged.append(staged_manifest)
                staged_queue = _stage_text(queue_output, queue_rendered)
                staged.append(staged_queue)
                staged_armed_queue = _stage_text(
                    armed_queue_output, armed_queue_rendered
                )
                staged.append(staged_armed_queue)
                for temporary, destination, content in (
                    (staged_plan, output, rendered),
                    (staged_manifest, manifest_output, manifest_rendered),
                    (staged_queue, queue_output, queue_rendered),
                    (
                        staged_armed_queue,
                        armed_queue_output,
                        armed_queue_rendered,
                    ),
                ):
                    os.replace(temporary, destination)
                    staged.remove(temporary)
                    committed.append((destination, content))
                    _fsync_parent(destination)
            except BaseException:
                for temporary in staged:
                    temporary.unlink(missing_ok=True)
                for destination, content in reversed(committed):
                    _unlink_exact(destination, content)
                raise
    elif check:
        if not output.is_file() or output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("generated C10 BSim authority is stale or absent")
    else:
        _replace_text(output, rendered, create_only=False)
    print(
        json.dumps(
            {
                "output": str(output.relative_to(PROJECT_ROOT)),
                "sha256": hashlib.sha256(rendered.encode()).hexdigest(),
                "status": "current" if check else "written",
                "closed_set": closed_set,
                "manifest_output": (
                    str(manifest_output.relative_to(PROJECT_ROOT))
                    if closed_set
                    else None
                ),
                "queue_output": (
                    str(queue_output.relative_to(PROJECT_ROOT)) if closed_set else None
                ),
                "armed_queue_output": (
                    str(armed_queue_output.relative_to(PROJECT_ROOT))
                    if closed_set
                    else None
                ),
                "selected_cells": (
                    manifest["counts"]["selected_cells"]
                    if manifest is not None
                    else None
                ),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
