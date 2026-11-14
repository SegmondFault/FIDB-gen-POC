#!/usr/bin/env python3
"""Deterministically materialize the reviewed C10 BSim execution authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import tomllib
import types
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INTENT_SCHEMA = "fidb-bsim-c10-generation-intent/v1"
PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
REVIEWED_INTENT_STATE = "user-approved-awaiting-gates"
CURRENT_GENERATION = "v38"
CURRENT_CAMPAIGN_ID = f"c10-bsim-fresh-sealed-generation-{CURRENT_GENERATION}"
DEFAULT_INTENT = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.intent.toml")
DEFAULT_PLAN = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.toml")
DEFAULT_MANIFEST = Path(f"var/fidb-bsim/{CURRENT_CAMPAIGN_ID}/materialized-plan.json")
DEFAULT_QUEUE = Path(f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.queue.toml")
DEFAULT_ARMED_QUEUE = Path(
    f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.armed.queue.toml"
)
DEFAULT_TYPED_CANARY_QUEUE = Path(
    f"bsim/backfill-c10-fresh-{CURRENT_GENERATION}.typed-canary.queue.toml"
)
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
REVIEWED_GIT_SHA256 = "6ecf9d07e5243c833b603e1d4c9684b7f337b0db314c4ca5833db2dfea29e7a8"
SCRIPT_NAMESPACE_REQUIRED_ABSENT_PATHS = (
    "scripts.py",
    "scripts/__init__.py",
)
SUCCESSOR_POPULATION_DOMAIN = b"fidb-bsim-successor-population\x00v1\x00"


def _omission_functions(addresses: tuple[int, ...]) -> list[dict[str, str]]:
    return [
        {
            "name": f"FUN_{address:08x}",
            "address": f"{address:016x}",
        }
        for address in addresses
    ]


def _expected_function_omission_exceptions() -> list[dict[str, Any]]:
    shared = (
        0x11498,
        0x114F8,
        0x11740,
        0x11770,
        0x117AC,
    )
    tail = (
        0x1181C,
        0x1182C,
        0x11878,
        0x11888,
        0x118BC,
        0x118F4,
        0x11910,
        0x1192C,
    )
    common = {
        "domain_path": "/1061-libssl-lib-quic_port.o",
        "name": "1061-libssl-lib-quic_port.o",
        "language_id": "PowerPC:BE:32:default",
        "compiler_spec_id": "default",
        "functions_eligible": 239,
    }
    return [
        {
            "exception_id": ("openssl-3.5.8-powerpc32-be-gcc-12-fpo-quic-port-v1"),
            "source_cell_id": (
                "job-db7214af0c396d622bda50dcd0ec4bc24035c7e456bdb25b18f2eee1931c0da9/attempt-1"
            ),
            "exact_identity": (
                "openssl@3.5.8:linux-powerpc32-be-gcc-12:frame_pointer_omitted"
            ),
            "cell_seal_sha256": (
                "be8d895ca61601b6e623a2ebfc287d5135db7c4fd847c04d6cb81e423d73548d"
            ),
            "input_sha256": (
                "cb705c9a3f08197076c5335c5514adca5a63bb1a7312db9342bd9e8b9017366c"
            ),
            "executable_md5": "773f89e7f8b9edf7c5ef4bb77f9f395e",
            **common,
            "explicit_function_omissions": _omission_functions(
                (*shared, 0x11800, 0x11808, *tail)
            ),
        },
        {
            "exception_id": ("openssl-3.5.8-powerpc32-be-gcc-13-fpo-quic-port-v1"),
            "source_cell_id": (
                "job-05d8c3c8e862e9b36988f605101629c14631003edd1eed6ffde146df4e2b3118/attempt-1"
            ),
            "exact_identity": (
                "openssl@3.5.8:linux-powerpc32-be-gcc-13:frame_pointer_omitted"
            ),
            "cell_seal_sha256": (
                "4a187be8ac4f77b4a99a47e595a82fae8fc3e8ae4d3df6e08351e63f79008ece"
            ),
            "input_sha256": (
                "959a1e2e645ea7fcadb4b83718c20f09816d300471a5d2d615af84d41eabf31f"
            ),
            "executable_md5": "926d02b0ad7d7520bf2a0cb9d4575f36",
            **common,
            "explicit_function_omissions": _omission_functions(
                (*shared, 0x117FC, 0x11804, *tail)
            ),
        },
    ]


def _successor_population_sha256(document: Mapping[str, Any]) -> str:
    core = dict(document)
    core.pop("population_sha256", None)
    payload = json.dumps(
        core, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(SUCCESSOR_POPULATION_DOMAIN + payload).hexdigest()


def _require_isolated_entry() -> None:
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.flags.optimize != 0
        or sys.pycache_prefix != PYCACHE_PREFIX
        or Path(sys.executable) != PROJECT_ROOT / ".venv/bin/python"
    ):
        raise SystemExit(
            "C10 materializer requires exact .venv Python with -I -S -B, "
            "no optimization, and the sealed pycache prefix"
        )
    injected_loader = sorted(
        name
        for name, value in os.environ.items()
        if value and name.startswith(("LD_", "DYLD_"))
    )
    if injected_loader:
        raise SystemExit(
            "C10 materializer rejects loader overrides: " + ", ".join(injected_loader)
        )
    os.environ.clear()
    os.environ.update(
        {
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "TZ": "UTC",
        }
    )


def _require_scripts_namespace_anchor_absent() -> None:
    for relative in SCRIPT_NAMESPACE_REQUIRED_ABSENT_PATHS:
        candidate = PROJECT_ROOT / relative
        if candidate.exists() or candidate.is_symlink():
            raise ValueError(f"scripts namespace anchor must be absent: {relative}")


def _bootstrap_git(*arguments: str) -> subprocess.CompletedProcess[str]:
    executable = Path("/usr/bin/git")
    if (
        not executable.is_file()
        or executable.is_symlink()
        or hashlib.sha256(executable.read_bytes()).hexdigest() != REVIEWED_GIT_SHA256
    ):
        raise ValueError("exact /usr/bin/git bootstrap is unavailable")
    result = subprocess.run(
        [str(executable), "-c", "core.excludesFile=/dev/null", *arguments],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env={
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "TZ": "UTC",
        },
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "git failed"
        raise ValueError(f"could not verify materializer bootstrap: {detail}")
    return result


def _verified_head_payload(relative: str) -> tuple[Path, bytes]:
    spelling = PurePosixPath(relative)
    if spelling.is_absolute() or any(
        part in {"", ".", ".."} for part in spelling.parts
    ):
        raise ValueError("materializer bootstrap path is unsafe")
    path = PROJECT_ROOT
    for part in spelling.parts:
        path /= part
        if path.is_symlink():
            raise ValueError(f"materializer bootstrap traverses a symlink: {relative}")
    if not path.is_file():
        raise ValueError(f"materializer bootstrap is unavailable: {relative}")
    rows = [
        row
        for row in _bootstrap_git(
            "ls-tree", "-z", "--full-tree", "HEAD", "--", relative
        ).stdout.split("\0")
        if row
    ]
    if len(rows) != 1:
        raise ValueError(f"materializer bootstrap is not one HEAD blob: {relative}")
    metadata, separator, observed = rows[0].partition("\t")
    fields = metadata.split()
    if (
        not separator
        or observed != relative
        or len(fields) != 3
        or fields[0] not in {"100644", "100755"}
        or fields[1] != "blob"
    ):
        raise ValueError(f"materializer bootstrap HEAD entry is unsafe: {relative}")
    object_format = _bootstrap_git("rev-parse", "--show-object-format").stdout.strip()
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("materializer bootstrap Git object format is unsupported")
    payload = path.read_bytes()
    digest = hashlib.new(object_format)
    digest.update(f"blob {len(payload)}\0".encode("ascii"))
    digest.update(payload)
    if digest.hexdigest() != fields[2]:
        raise ValueError(f"materializer bootstrap differs from HEAD: {relative}")
    return path, payload


def _load_verified_module(relative: str, name: str):
    path, payload = _verified_head_payload(relative)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(path), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _require_isolated_typed_canary_root(outputs: dict[str, Any]) -> None:
    runtime = PurePosixPath(str(outputs.get("runtime_root")))
    typed = PurePosixPath(str(outputs.get("typed_canary_root")))
    if typed != runtime / "typed-canary":
        raise ValueError(
            "C10 typed-canary root must use the exact isolated runtime path"
        )
    for key in (
        "work_ledger",
        "coordinator_database",
        "materialized_manifest",
        "canary_root",
        "production_root",
        "qualification_root",
        "worker_resolution_root",
        "object_root",
        "input_object_root",
        "receipt_root",
        "evidence_catalogue",
    ):
        value = outputs.get(key)
        if not isinstance(value, str) or not value:
            continue
        other = PurePosixPath(value)
        if typed == other or typed in other.parents or other in typed.parents:
            raise ValueError(f"C10 typed-canary root overlaps outputs.{key}")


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


def _seal_closed_set_import_path(profile: Mapping[str, Any]) -> None:
    """Admit only the reviewed application and third-party import roots.

    ``build_authority`` validates the complete runtime profile before this
    boundary is reached.  Reuse the worker launcher's reviewed path seal and
    site-packages tree verifier before the planner can import third-party code.
    """

    _require_isolated_entry()
    source_root = PROJECT_ROOT / "src"
    site_packages = PROJECT_ROOT / ".venv/lib/python3.14/site-packages"
    if profile.get("python_project_source") != "src":
        raise ValueError("closed-set planner python_project_source differs from v38")
    if profile.get("python_site_packages") != ".venv/lib/python3.14/site-packages":
        raise ValueError("closed-set planner python_site_packages differs from v38")
    expected_observed = [
        "/usr/lib/python314.zip",
        "/usr/lib/python3.14",
        "/usr/lib/python3.14/lib-dynload",
        str(source_root),
    ]
    if sys.path != expected_observed:
        raise ValueError("closed-set planner retained an unexpected import path")

    # The reviewed launcher requires the standard-library-only path on entry.
    # Removing the already authenticated source root is safe only after the
    # complete observed path has matched the exact expected sequence above.
    sys.path.pop()
    isolated = _load_verified_module(
        "scripts/bsim_isolated_cli.py",
        "_fidb_verified_bsim_isolated_closed_set_import",
    )
    isolated._seal_import_path(source_root, site_packages)
    isolated._verify_tree_authority(
        project_root=PROJECT_ROOT,
        profile=profile,
        prefix="python_site_packages_manifest",
        schema="fidb-python-site-packages-regular-file-sha256sum-manifest/v1",
        root=site_packages,
        excluded_paths=(),
        excluded_directory_names=(),
    )
    if sys.path != [
        "/usr/lib/python3.14",
        "/usr/lib/python3.14/lib-dynload",
        str(source_root),
        str(site_packages),
    ]:
        raise ValueError(
            "closed-set planner did not establish the reviewed import path"
        )


def _closed_set_api(
    profile: Mapping[str, Any],
) -> tuple[Any, Any, Any, Any, Any, Any]:
    """Load the sibling planner under the sealed reviewed import boundary."""

    _require_scripts_namespace_anchor_absent()
    _seal_closed_set_import_path(profile)
    planner = _load_verified_module(
        "scripts/plan_bsim_c10.py", "_fidb_verified_plan_bsim_c10"
    )

    return (
        planner.build_manifest,
        planner.render_armed_queue,
        planner.render_disarmed_queue,
        planner.render_manifest,
        planner.render_typed_canary_queue,
        planner.write_closed_outputs,
    )


def _require_cli_source_authority(intent_path: Path) -> dict[str, str]:
    """Apply the Git cleanliness/revision gate only to production CLI modes."""

    try:
        _require_scripts_namespace_anchor_absent()
        helper = _load_verified_module(
            "scripts/materialize_bsim_runtime_manifests.py",
            "_fidb_verified_runtime_manifest_materializer",
        )
        intent = tomllib.loads(intent_path.read_text(encoding="utf-8"))
        runtime = intent.get("runtime")
        if not isinstance(runtime, dict):
            raise ValueError("v38 intent lacks its runtime authority")
        return helper.require_clean_source_authority(
            PROJECT_ROOT,
            intent_path=intent_path,
            runtime=runtime,
        )
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError) as error:
        raise SystemExit(f"v38 source-authority gate failed: {error}") from error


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
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("TOML inline-table keys must be strings")
        return (
            "{ "
            + ", ".join(f"{key} = {_toml_value(item)}" for key, item in value.items())
            + " }"
        )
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


def build_authority(
    intent_path: Path, *, source_revision: Mapping[str, str] | None = None
) -> str:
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
        "explicit_function_omission_exceptions": (
            _expected_function_omission_exceptions()
        ),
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

    continuation = dict(intent["continuation"])
    expected_continuation_keys = {
        "mode",
        "predecessor_campaign",
        "predecessor_batch",
        "population_manifest",
        "population_manifest_sha256",
        "population_sha256",
        "expected_predecessor_jobs",
        "expected_recovery_cells",
        "included_predecessor_states",
        "selected_predecessor_state",
        "unselected_predecessor_role",
    }
    if set(continuation) != expected_continuation_keys:
        raise ValueError("C10 continuation contract keys are not exact")
    if (
        continuation["mode"] != "quarantined-cells-after-reviewed-cutover"
        or continuation["predecessor_campaign"]
        != "c10-bsim-fresh-sealed-generation-v30"
        or continuation["predecessor_batch"] != "c10-openssl"
        or continuation["expected_predecessor_jobs"] != 222
        or continuation["expected_recovery_cells"] != 6
        or continuation["included_predecessor_states"] != ["quarantined"]
        or continuation["selected_predecessor_state"] != "quarantined"
        or continuation["unselected_predecessor_role"] != "external-successor-evidence"
    ):
        raise ValueError("C10 continuation is not the reviewed v30-to-v38 boundary")
    continuation_path = _verified_path(
        continuation["population_manifest"],
        continuation["population_manifest_sha256"],
        "predecessor terminal population",
    )
    continuation_document = json.loads(continuation_path.read_text(encoding="utf-8"))
    predecessor = continuation_document.get("predecessor", {})
    counts = continuation_document.get("counts", {})
    cells = continuation_document.get("cells")
    valid_counts = (
        isinstance(counts, dict)
        and set(counts) == {"complete", "quarantined", "unfinished"}
        and all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in counts.values()
        )
    )
    if (
        continuation_document.get("schema_version")
        != "fidb-bsim-successor-population/v1"
        or continuation_document.get("population_sha256")
        != continuation["population_sha256"]
        or _successor_population_sha256(continuation_document)
        != continuation["population_sha256"]
        or predecessor.get("campaign_id") != continuation["predecessor_campaign"]
        or predecessor.get("batch_id") != continuation["predecessor_batch"]
        or predecessor.get("final_event_id") != 7181
        or predecessor.get("cutover_authority_sha256")
        != "4bd139b52610eb4a67a8b675770376c620788c36ba4826ed0ebc8f2635634472"
        or not valid_counts
        or sum(counts.values()) != continuation["expected_predecessor_jobs"]
        or counts.get("complete") != 116
        or counts.get("quarantined") != continuation["expected_recovery_cells"]
        or counts.get("unfinished") != 100
        or not isinstance(cells, list)
        or len(cells) != continuation["expected_predecessor_jobs"]
    ):
        raise ValueError("predecessor cutover population differs from the intent")
    _verified_path(
        str(predecessor["cutover_receipt"]),
        str(predecessor["cutover_receipt_sha256"]),
        "predecessor cutover receipt",
    )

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
        "runtime_manifest_materializer": (
            "scripts/materialize_bsim_runtime_manifests.py"
        ),
        "work_materializer": "scripts/plan_bsim_c10.py",
        "isolated_cli_launcher": "scripts/bsim_isolated_cli.py",
        "typed_terminal_recorder": "scripts/record_bsim_typed_terminal_v38.py",
        "capture_driver": "scripts/capture_bsim_objects.py",
        "capture_support_driver": "scripts/capture_bsim_project.py",
        "catalogue_builder": "scripts/build_bsim_capture_catalogue.py",
        "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
        "sealed_object_module": "src/fidb_poc/bsim_sealed_objects.py",
        "ghidra_fid_module": "src/fidb_poc/ghidra_fid.py",
        "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
        "runtime_module": "src/fidb_poc/bsim_runtime.py",
        "collision_index_module": "src/fidb_poc/bsim_collision_index.py",
        "program_inventory_exporter": "scripts/bsim_program_inventory.py",
        "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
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
        "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
        "worker_service_template": "operations/fidb-bsim-worker@.service",
        "typed_canary_service_template": (
            "operations/fidb-bsim-typed-canary-v38.service"
        ),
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
        "campaign_supervisor": "scripts/supervise_bsim_c10_v38.py",
        "legacy_campaign_supervisor": "scripts/supervise_bsim_c10.py",
        "work_runner": "scripts/bsim_c10_work_v38.py",
        "legacy_work_runner": "scripts/bsim_c10_work.py",
        "work_module": "src/fidb_poc/bsim_c10_work.py",
        "work_ledger_schema": "bsim/work-ledger-v2.sql",
        "hardware_worker_resolver": "scripts/resolve_bsim_c10_workers.py",
        "hardware_worker_module": "src/fidb_poc/bsim_c10_resources.py",
        "preflight_runner": "scripts/preflight_bsim_c10.py",
        "preflight_module": "src/fidb_poc/bsim_c10_preflight.py",
        "capture_driver": "scripts/capture_bsim_objects.py",
        "capture_support_driver": "scripts/capture_bsim_project.py",
        "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
        "program_inventory_exporter": "scripts/bsim_program_inventory.py",
        "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
        "qualification_service_template": (
            "operations/fidb-bsim-qualification-v38.service"
        ),
        "qualification_terminal_recorder": (
            "scripts/record_bsim_qualification_terminal_v38.py"
        ),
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
        "qualification_systemd_unit": intent["qualification"]["systemd_unit"],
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

    runtime = dict(intent["runtime"])
    expected_runtime_root = (
        PROJECT_ROOT / "var/runtime/bsim-v38/ghidra_12.2_PUBLIC"
    ).resolve()
    expected_ghidra_root = expected_runtime_root / "Ghidra"
    expected_java_home = (PROJECT_ROOT / "var/runtime/bsim-v34/jdk-25.0.5+8").resolve()
    expected_runtime = {
        "ghidra_execution_root": str(expected_runtime_root),
        "ghidra_execution_manifest_schema": (
            "fidb-ghidra-regular-file-sha256sum-manifest/v1"
        ),
        "ghidra_execution_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "ghidra_execution_manifest_path_spelling": (
            "dot-slash-prefixed-posix-relative-paths"
        ),
        "ghidra_execution_manifest_symlink_policy": (
            "reject-all-symlinks-and-special-files"
        ),
        "ghidra_execution_manifest_sha256": runtime.get(
            "ghidra_execution_manifest_sha256"
        ),
        "ghidra_execution_manifest_object_key": runtime.get(
            "ghidra_execution_manifest_object_key"
        ),
        "ghidra_execution_manifest_state": "materialized-and-sha256-verified",
        "ghidra_patch_id": "ghidra-12.2-software-modeling-cache-init-sync-v1",
        "ghidra_patch_file": "patches/ghidra-12.2-bsim-cache-race.patch",
        "ghidra_patch_file_sha256": (
            "f771f91ac09f879aa7e706c7904511ce86788faff4ffb5a856b2e247495e6ebd"
        ),
        "ghidra_original_software_modeling_jar_sha256": (
            "9bf753732d1bee51d0be655cbbfb55095a21b4d4ff9ddc965ee5c4c57faf50df"
        ),
        "ghidra_patched_software_modeling_jar_sha256": (
            "537f4e462b524083bba237989ded7a3574aa25184bfc6c0442f7e774161aa132"
        ),
        "ghidra_patched_software_modeling_source_zip_sha256": (
            "4c678f475978278b0621850693b0503ffc5c0cc226ef2ad44568b0c439149ad0"
        ),
        "ghidra_profile_id": "ghidra-12.2-public-medium-nosize-callgraph-v1",
        "ghidra_version": "12.2 PUBLIC",
        "ghidra_build": "2026-Oct-16 1220 UTC",
        "ghidra_application_properties": str(
            expected_ghidra_root / "application.properties"
        ),
        "ghidra_application_properties_sha256": runtime.get(
            "ghidra_application_properties_sha256"
        ),
        "ghidra_runtime_root": str(expected_ghidra_root),
        "ghidra_runtime_manifest_schema": (
            "fidb-ghidra-regular-file-sha256sum-manifest/v1"
        ),
        "ghidra_runtime_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "ghidra_runtime_manifest_path_spelling": (
            "dot-slash-prefixed-posix-relative-paths"
        ),
        "ghidra_runtime_manifest_symlink_policy": (
            "reject-all-symlinks-and-special-files"
        ),
        "ghidra_runtime_manifest_sha256": runtime.get("ghidra_runtime_manifest_sha256"),
        "ghidra_runtime_manifest_object_key": runtime.get(
            "ghidra_runtime_manifest_object_key"
        ),
        "ghidra_runtime_manifest_state": "materialized-and-sha256-verified",
        "bsim_jar": str(expected_ghidra_root / "Features/BSim/lib/BSim.jar"),
        "bsim_jar_sha256": runtime.get("bsim_jar_sha256"),
        "generic_jar": str(expected_ghidra_root / "Framework/Generic/lib/Generic.jar"),
        "generic_jar_sha256": runtime.get("generic_jar_sha256"),
        "decompiler_jar": str(
            expected_ghidra_root / "Features/Decompiler/lib/Decompiler.jar"
        ),
        "decompiler_jar_sha256": runtime.get("decompiler_jar_sha256"),
        "software_modeling_jar": str(
            expected_ghidra_root / "Framework/SoftwareModeling/lib/SoftwareModeling.jar"
        ),
        "software_modeling_jar_sha256": runtime.get("software_modeling_jar_sha256"),
        "base_jar": str(expected_ghidra_root / "Features/Base/lib/Base.jar"),
        "base_jar_sha256": runtime.get("base_jar_sha256"),
        "native_decompiler": str(
            expected_ghidra_root / "Features/Decompiler/os/linux_x86_64/decompile"
        ),
        "native_decompiler_sha256": runtime.get("native_decompiler_sha256"),
        "configuration_path": str(
            expected_ghidra_root / "Features/BSim/data/medium_nosize.xml"
        ),
        "configuration_sha256": runtime.get("configuration_sha256"),
        "weights_path": str(
            expected_ghidra_root / "Features/BSim/data/lshweights_nosize.xml"
        ),
        "weights_sha256": runtime.get("weights_sha256"),
        "decompiler_signature_minor": 2,
        "exporter_id": "ghidra-bsim-generatesigs-12.2-public",
        "exporter_sha256": runtime.get("exporter_sha256"),
        "java_home": str(expected_java_home),
        "java_home_manifest_schema": (
            "fidb-java-home-regular-file-sha256sum-manifest/v1"
        ),
        "java_home_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "java_home_manifest_path_spelling": ("dot-slash-prefixed-posix-relative-paths"),
        "java_home_manifest_symlink_policy": (
            "follow-symlinks-to-regular-files-and-directories-"
            "reject-broken-special-and-cycles"
        ),
        "java_home_manifest_excluded_paths": ["./man"],
        "java_home_manifest_sha256": runtime.get("java_home_manifest_sha256"),
        "java_home_manifest_object_key": runtime.get("java_home_manifest_object_key"),
        "java_home_manifest_state": "materialized-and-sha256-verified",
        "java_executable": str(expected_java_home / "bin/java"),
        "java_executable_sha256": runtime.get("java_executable_sha256"),
        "java_runtime_version": "25.0.5+8-LTS",
        "java_tool_options": "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4",
        "java_vm_args": [],
        "java_active_processor_count": 4,
        "python_executable": ".venv/bin/python",
        "python_resolved_executable": "/usr/bin/python3.14",
        "python_executable_sha256": (
            "d9dad2d9dee7b8fa6c69901b706e4f17c6a122da10bb60ce15a8f2ad9c06cc55"
        ),
        "native_runtime_libraries": [
            {
                "role": "libpython",
                "path": "/usr/lib/libpython3.14.so.1.0",
                "sha256": (
                    "34ffee480e8d3ba6799908fdc2384568c45ae660c7cef3f21b156d789d992f77"
                ),
            },
            {
                "role": "libsqlite3",
                "path": "/usr/lib/libsqlite3.so.3.54.0",
                "sha256": (
                    "deb24fc9ed7a4ba2b60d6806bdef485358992c33736324e2b729dee963779c12"
                ),
            },
            {
                "role": "libcrypto",
                "path": "/usr/lib/libcrypto.so.3",
                "sha256": (
                    "03526e3c2a358fb04de4297e0e89ac96af9d825c609c4ad752bde75adf64604b"
                ),
            },
            {
                "role": "libzstd",
                "path": "/usr/lib/libzstd.so.1.5.7",
                "sha256": (
                    "c60355be9fecd6434fdf19b824d4fd6758191e19277fd8618f0e255196384e53"
                ),
            },
        ],
        "python_stdlib_root": "/usr/lib/python3.14",
        "python_stdlib_manifest_schema": (
            "fidb-python-stdlib-regular-file-sha256sum-manifest/v1"
        ),
        "python_stdlib_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "python_stdlib_manifest_path_spelling": (
            "dot-slash-prefixed-posix-relative-paths"
        ),
        "python_stdlib_manifest_symlink_policy": (
            "reject-all-symlinks-and-special-files"
        ),
        "python_stdlib_manifest_excluded_paths": ["./site-packages"],
        "python_stdlib_manifest_sha256": (
            "e65fb7286421e0eacb465d5514b3f7b83c194bf46e67a0be65f217a589daf92d"
        ),
        "python_stdlib_manifest_object_key": (
            "artifacts/bsim/profiles/sha256/e6/"
            "e65fb7286421e0eacb465d5514b3f7b83c194bf46e67a0be65f217a589daf92d.manifest"
        ),
        "python_stdlib_manifest_state": "materialized-and-sha256-verified",
        "python_stdlib_required_absent_paths": ["/usr/lib/python314.zip"],
        "python_pycache_prefix": "/proc/fidb-bsim-disabled-pycache",
        "python_venv_config": ".venv/pyvenv.cfg",
        "python_venv_config_sha256": (
            "f2caf4647503dbc2496a3067f9db09f509b76a5ba8e076b124e5d9ab62ef3b9e"
        ),
        "python_site_packages": ".venv/lib/python3.14/site-packages",
        "python_site_packages_manifest_schema": (
            "fidb-python-site-packages-regular-file-sha256sum-manifest/v1"
        ),
        "python_site_packages_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "python_site_packages_manifest_path_spelling": (
            "dot-slash-prefixed-posix-relative-paths"
        ),
        "python_site_packages_manifest_symlink_policy": (
            "reject-all-symlinks-and-special-files"
        ),
        "python_site_packages_manifest_sha256": runtime.get(
            "python_site_packages_manifest_sha256"
        ),
        "python_site_packages_manifest_object_key": runtime.get(
            "python_site_packages_manifest_object_key"
        ),
        "python_site_packages_manifest_state": "materialized-and-sha256-verified",
        # Pure rendering remains usable for deterministic fixtures while the
        # reviewed intent is being advanced through its clean-tree update
        # cycle.  The CLI supplies ``source_revision`` and therefore accepts
        # only the complete import root; it can never materialize the legacy
        # package-only spelling.
        "python_project_source": (
            "src"
            if source_revision is not None
            else runtime.get("python_project_source")
        ),
        "python_project_source_manifest_schema": (
            "fidb-python-project-source-regular-file-sha256sum-manifest/v1"
        ),
        "python_project_source_manifest_algorithm": (
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
        ),
        "python_project_source_manifest_path_spelling": (
            "dot-slash-prefixed-posix-relative-paths"
        ),
        "python_project_source_manifest_symlink_policy": (
            "reject-all-symlinks-and-special-files"
        ),
        "python_project_source_manifest_excluded_directory_names": ["__pycache__"],
        # The complete source tree changes whenever reviewed implementation
        # changes.  Its supported materializer updates the intent and CAS;
        # validation below independently recomputes and verifies both fields.
        "python_project_source_manifest_sha256": runtime.get(
            "python_project_source_manifest_sha256"
        ),
        "python_project_source_manifest_object_key": runtime.get(
            "python_project_source_manifest_object_key"
        ),
        "python_project_source_manifest_state": "materialized-and-sha256-verified",
        "zstd_executable": "/usr/bin/zstd",
        "zstd_executable_sha256": (
            "416fe8c3624588f798c5141b69f603920eedb96495df9529ded27dd6f5714815"
        ),
        "zstd_version": "1.5.7",
        "zstd_shared_library_soname": "/usr/lib/libzstd.so.1",
        "host_os_tcb_residual": [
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
        ],
        "require_worker_cgroup_evidence": True,
    }
    generation_java_keys = {
        "java_generation_tool_options",
        "java_generation_active_processor_count",
        "java_generation_thread_pool_size",
    }
    present_generation_java_keys = generation_java_keys.intersection(runtime)
    if present_generation_java_keys:
        if present_generation_java_keys != generation_java_keys:
            raise ValueError("C10 generation Java authority is incomplete")
        if (
            runtime["java_generation_tool_options"]
            != ("-Xms256m -Xmx4g -XX:ActiveProcessorCount=1 " "-Dcpu.core.override=1")
            or runtime["java_generation_active_processor_count"] != 1
            or runtime["java_generation_thread_pool_size"] != 1
        ):
            raise ValueError("C10 generation Java authority is not reviewed")
        expected_runtime["java_generation_tool_options"] = runtime[
            "java_generation_tool_options"
        ]
        expected_runtime["java_generation_active_processor_count"] = runtime[
            "java_generation_active_processor_count"
        ]
        expected_runtime["java_generation_thread_pool_size"] = runtime[
            "java_generation_thread_pool_size"
        ]
    if "source_git_commit" in runtime:
        raise ValueError("C10 intent must not pin self-referential source_git_commit")
    source_tree = runtime.get("source_git_tree")
    if source_tree is not None:
        if (
            not isinstance(source_tree, str)
            or len(source_tree) not in {40, 64}
            or any(character not in "0123456789abcdef" for character in source_tree)
        ):
            raise ValueError("C10 runtime source_git_tree is malformed")
        expected_runtime["source_git_tree"] = source_tree
    if source_revision is not None:
        if runtime.get("python_project_source") != "src":
            raise ValueError(
                "production C10 materialization requires the complete src manifest"
            )
        if set(source_revision) != {"source_git_commit", "source_git_tree"}:
            raise ValueError("C10 generated source revision is incomplete")
        for key, value in source_revision.items():
            if (
                not isinstance(value, str)
                or len(value) not in {40, 64}
                or any(character not in "0123456789abcdef" for character in value)
            ):
                raise ValueError(f"C10 generated {key} is malformed")
        if source_tree != source_revision["source_git_tree"]:
            raise ValueError("C10 intent source tree differs from clean HEAD:src")
    tool_paths = (
        ("source_revision", "/usr/bin/git"),
        ("hardware_sensors", "/usr/bin/sensors"),
        ("systemctl", "/usr/bin/systemctl"),
    )
    tool_keys = {
        key
        for role, _path in tool_paths
        for key in (f"{role}_executable", f"{role}_executable_sha256")
    }
    present_tool_keys = tool_keys.intersection(runtime)
    if present_tool_keys:
        if present_tool_keys != tool_keys:
            raise ValueError("C10 sealed tool executable authority is incomplete")
        for role, path in tool_paths:
            if runtime[f"{role}_executable"] != path:
                raise ValueError(f"C10 sealed {role} executable path changed")
            digest = runtime[f"{role}_executable_sha256"]
            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
            ):
                raise ValueError(f"C10 sealed {role} executable digest is malformed")
            expected_runtime[f"{role}_executable"] = path
            expected_runtime[f"{role}_executable_sha256"] = digest
    if source_revision is not None and present_tool_keys != tool_keys:
        raise ValueError(
            "production C10 materialization requires sealed tool executables"
        )
    if runtime != expected_runtime:
        raise ValueError("C10 runtime identity is not the reviewed v38 boundary")
    execution_root = Path(str(runtime["ghidra_execution_root"])).resolve()
    execution_manifest_object = _verified_path(
        runtime["ghidra_execution_manifest_object_key"],
        runtime["ghidra_execution_manifest_sha256"],
        "Ghidra execution-root manifest",
    )
    runtime_manifest_object = _verified_path(
        runtime["ghidra_runtime_manifest_object_key"],
        runtime["ghidra_runtime_manifest_sha256"],
        "Ghidra runtime-root manifest",
    )
    source_root = str(PROJECT_ROOT / "src")
    if source_root not in sys.path:
        sys.path.append(source_root)
    from fidb_poc.bsim_evidence import (  # pylint: disable=import-outside-toplevel
        materialize_runtime_manifest,
    )
    from fidb_poc.bsim_runtime import (  # pylint: disable=import-outside-toplevel
        minimal_probe_environment,
        validate_sealed_runtime_profile,
    )

    sealed_runtime = validate_sealed_runtime_profile(
        runtime,
        PROJECT_ROOT,
        require_current_python=False,
        require_isolated_python=False,
    )
    if sealed_runtime is None:
        raise ValueError("reviewed sealed runtime identity is unavailable")

    with tempfile.TemporaryDirectory(prefix="fidb-bsim-runtime-") as temporary:
        observed_manifest = Path(temporary) / "ghidra-execution.manifest"
        observed = materialize_runtime_manifest(execution_root, observed_manifest)
        if (
            observed["manifest"]["sha256"]
            != runtime["ghidra_execution_manifest_sha256"]
            or observed_manifest.read_bytes() != execution_manifest_object.read_bytes()
        ):
            raise ValueError("Ghidra execution root differs from its reviewed manifest")
        observed_runtime_manifest = Path(temporary) / "ghidra-runtime.manifest"
        observed_runtime = materialize_runtime_manifest(
            Path(str(runtime["ghidra_runtime_root"])), observed_runtime_manifest
        )
        if (
            observed_runtime["manifest"]["sha256"]
            != runtime["ghidra_runtime_manifest_sha256"]
            or observed_runtime_manifest.read_bytes()
            != runtime_manifest_object.read_bytes()
        ):
            raise ValueError("Ghidra runtime root differs from its reviewed manifest")

    for digest_key, path_key in (
        ("ghidra_application_properties_sha256", "ghidra_application_properties"),
        ("bsim_jar_sha256", "bsim_jar"),
        ("generic_jar_sha256", "generic_jar"),
        ("decompiler_jar_sha256", "decompiler_jar"),
        ("software_modeling_jar_sha256", "software_modeling_jar"),
        ("base_jar_sha256", "base_jar"),
        ("native_decompiler_sha256", "native_decompiler"),
        ("configuration_sha256", "configuration_path"),
        ("weights_sha256", "weights_path"),
    ):
        path = Path(str(runtime[path_key]))
        digest = runtime[digest_key]
        if (
            path.is_symlink()
            or not path.is_file()
            or not isinstance(digest, str)
            or len(digest) != 64
            or sha256_file(path) != digest
        ):
            raise ValueError(f"reviewed Ghidra runtime identity changed: {path_key}")
    if runtime["exporter_sha256"] != runtime["bsim_jar_sha256"]:
        raise ValueError("reviewed BSim exporter differs from its JAR")

    java = Path(str(runtime["java_executable"]))
    if (
        java != Path(str(runtime["java_home"])) / "bin/java"
        or not java.is_file()
        or java.is_symlink()
        or sha256_file(java) != runtime["java_executable_sha256"]
    ):
        raise ValueError("reviewed Java executable identity changed")
    with tempfile.TemporaryDirectory(prefix="fidb-bsim-probes-") as temporary:
        probe_root = Path(temporary)
        java_settings = subprocess.run(
            [str(java), "-XshowSettings:properties", "-version"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=minimal_probe_environment(java, temp_root=probe_root / "java"),
        ).stdout
    if f"java.runtime.version = {runtime['java_runtime_version']}" not in java_settings:
        raise ValueError("reviewed Java runtime version changed")

    python_executable = (PROJECT_ROOT / str(runtime["python_executable"])).resolve()
    python_resolved = Path(str(runtime["python_resolved_executable"])).resolve()
    if (
        python_executable != python_resolved
        or not python_resolved.is_file()
        or python_resolved.is_symlink()
        or sha256_file(python_resolved) != runtime["python_executable_sha256"]
        or sha256_file(PROJECT_ROOT / str(runtime["python_venv_config"]))
        != runtime["python_venv_config_sha256"]
        or not (PROJECT_ROOT / str(runtime["python_site_packages"])).is_dir()
    ):
        raise ValueError("reviewed isolated Python identity changed")

    zstd = Path(str(runtime["zstd_executable"])).resolve()
    if (
        not zstd.is_file()
        or zstd.is_symlink()
        or sha256_file(zstd) != runtime["zstd_executable_sha256"]
    ):
        raise ValueError("reviewed zstd executable identity changed")
    with tempfile.TemporaryDirectory(prefix="fidb-bsim-probes-") as temporary:
        zstd_version = subprocess.run(
            [str(zstd), "--version"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=minimal_probe_environment(zstd, temp_root=Path(temporary) / "zstd"),
        ).stdout
    if f"v{runtime['zstd_version']}" not in zstd_version:
        raise ValueError("reviewed zstd version changed")

    profile = dict(parent["profile"])
    profile.update(runtime)
    profile["id"] = str(profile.pop("ghidra_profile_id"))
    if source_revision is not None:
        profile.update(source_revision)
    bsim_launcher = execution_root / "support/bsim"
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
    profile_code_aliases = {
        "semantic_normalizer_sha256": "evidence_module_sha256",
        "inventory_reconciler_sha256": "evidence_module_sha256",
        "program_inventory_exporter_sha256": "program_inventory_exporter_sha256",
        "capture_driver_sha256": "capture_driver_sha256",
        "catalogue_builder_sha256": "catalogue_builder_sha256",
        "sealed_import_driver_sha256": "sealed_import_driver_sha256",
        "sealed_object_module_sha256": "sealed_object_module_sha256",
        "capture_verifier_sha256": "capture_verifier_sha256",
    }
    for profile_key, code_identity_key in profile_code_aliases.items():
        profile[profile_key] = code_identity[code_identity_key]
    profile["semantic_normalizer_id"] = "fidb-bsim-semantic-core/v2"
    profile["inventory_reconciler_id"] = "fidb-bsim-program-function-reconciler/v2"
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
        "stop_on_first_failure": False,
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
    execution["typed_canary_root"] = intent["outputs"]["typed_canary_root"]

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
    _require_isolated_typed_canary_root(outputs)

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
        "require_execution_root_manifest_materialized_in_cas": True,
        "require_exact_isolated_python_identity": True,
        "require_exact_java_identity_and_options": True,
        "require_exact_zstd_identity": True,
        "require_worker_cgroup_evidence": True,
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
        "explicit_function_omission_exceptions": function_omissions[
            "explicit_function_omission_exceptions"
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

    qualification = dict(intent["qualification"])
    expected_qualification = {
        "canary_selection": "p95-sealed-object-bytes-per-exact-library-stratum",
        "expected_canary_chunks": 10,
        "require_h2_round_trip": True,
        "require_exact_scheduled_path": True,
        "require_all_strata_before_arm": True,
        "systemd_unit": "fidb-bsim-qualification-v38.service",
    }
    if qualification != expected_qualification:
        raise ValueError("C10 qualification is not the reviewed systemd contract")

    typed_canary = dict(intent["typed_canary"])
    expected_typed_canary = {
        "mode": "isolated-one-cell-prearm",
        "selection": "minimum-program-count-among-exact-p95-canary-chunks",
        "chunk_id": "canary-02-sqlite",
        "library_id": "sqlite",
        "workload_stratum_id": "c10-sqlite",
        "expected_cells": 1,
        "expected_programs": 1,
        "max_workers": 1,
        "require_h2_round_trip": True,
        "required_before_production_arm": True,
        "counts_toward_stratum_qualification": False,
        "require_terminal_evidence": True,
        "systemd_unit": "fidb-bsim-typed-canary-v38.service",
    }
    if typed_canary != expected_typed_canary:
        raise ValueError("C10 typed canary is not the reviewed one-cell contract")

    authorized_date = str(intent["authorized_local_start"]).partition("T")[0]
    if authorized_date != "2026-11-12":
        raise ValueError("C10 intent does not carry the scheduled 2026-11-12 authority")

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
    if source_revision is not None:
        generation.update(source_revision)
    tables = [
        ("generation", generation),
        ("source_population", population),
        ("selection", selection),
        ("continuation", continuation),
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
        ("typed_canary", typed_canary),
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
    _require_isolated_entry()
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
    parser.add_argument(
        "--typed-canary-queue-output",
        type=Path,
        default=DEFAULT_TYPED_CANARY_QUEUE,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument(
        "--write-closed-set",
        action="store_true",
        help=(
            "create the generated plan, exact sealed-object manifest, and "
            "disarmed and armed standard queues plus the armed one-cell typed "
            "canary queue; never creates or changes "
            "coordinator state"
        ),
    )
    mode.add_argument(
        "--check-closed-set",
        action="store_true",
        help="byte-check the generated plan, manifest, and three queue authorities",
    )
    args = parser.parse_args()
    intent_path = _project_output(args.intent, "C10 intent")
    output = _project_output(args.output, "C10 plan output")
    manifest_output = _project_output(args.manifest_output, "C10 manifest output")
    queue_output = _project_output(args.queue_output, "C10 queue output")
    armed_queue_output = _project_output(
        args.armed_queue_output, "C10 armed queue output"
    )
    typed_canary_queue_output = _project_output(
        args.typed_canary_queue_output, "C10 typed-canary queue output"
    )
    source_revision = _require_cli_source_authority(intent_path)
    rendered = build_authority(intent_path, source_revision=source_revision)
    closed_set = args.write_closed_set or args.check_closed_set
    check = args.check or args.check_closed_set
    manifest: dict[str, Any] | None = None
    if closed_set:
        generated = tomllib.loads(rendered)
        expected_manifest = manifest_output.relative_to(PROJECT_ROOT).as_posix()
        expected_queue = queue_output.relative_to(PROJECT_ROOT).as_posix()
        expected_armed_queue = armed_queue_output.relative_to(PROJECT_ROOT).as_posix()
        expected_typed_canary_queue = typed_canary_queue_output.relative_to(
            PROJECT_ROOT
        ).as_posix()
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
        if (
            generated["outputs"].get("typed_canary_queue_authority")
            != expected_typed_canary_queue
        ):
            raise SystemExit(
                "requested typed-canary queue output differs from the generated authority"
            )
        profile = generated.get("profile")
        if not isinstance(profile, dict):
            raise SystemExit("generated C10 authority lacks its runtime profile")
        (
            build_manifest,
            render_armed_queue,
            render_disarmed_queue,
            render_manifest,
            render_typed_canary_queue,
            write_closed_outputs,
        ) = _closed_set_api(profile)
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
            typed_canary_queue_rendered = render_typed_canary_queue(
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
            if (
                not typed_canary_queue_output.is_file()
                or typed_canary_queue_output.read_text(encoding="utf-8")
                != typed_canary_queue_rendered
            ):
                raise SystemExit("generated typed-canary queue is stale or absent")
        else:
            for path in (
                output,
                manifest_output,
                queue_output,
                armed_queue_output,
                typed_canary_queue_output,
            ):
                if path.exists() or path.is_symlink():
                    raise SystemExit(
                        f"refusing to overwrite closed C10 authority: {path}"
                    )
            staged: list[Path] = []
            committed: list[tuple[Path, str]] = []
            manifest_rendered = ""
            queue_rendered = ""
            armed_queue_rendered = ""
            typed_canary_queue_rendered = ""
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
                typed_canary_queue_rendered = render_typed_canary_queue(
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
                staged_typed_canary_queue = _stage_text(
                    typed_canary_queue_output, typed_canary_queue_rendered
                )
                staged.append(staged_typed_canary_queue)
                for temporary, destination, content in (
                    (staged_plan, output, rendered),
                    (staged_manifest, manifest_output, manifest_rendered),
                    (staged_queue, queue_output, queue_rendered),
                    (
                        staged_armed_queue,
                        armed_queue_output,
                        armed_queue_rendered,
                    ),
                    (
                        staged_typed_canary_queue,
                        typed_canary_queue_output,
                        typed_canary_queue_rendered,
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
                "typed_canary_queue_output": (
                    str(typed_canary_queue_output.relative_to(PROJECT_ROOT))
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
