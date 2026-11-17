#!/usr/bin/env python3
"""Capture portable BSim evidence from a copied, already-analysed project.

This is the bounded portable-signature capture entry point.  It never updates
the FID coordinator, a reviewed source authority, or a live BSim database.  The
official Ghidra exporter and the inventory helper both open only the copied
project created below.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import time
import tomllib
from typing import Callable, Mapping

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

from fidb_poc.bsim_evidence import (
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
from fidb_poc.bsim_runtime import (
    BSimRuntimeError,
    isolated_python_command,
    minimal_capture_environment,
    validate_recorded_execution_environment,
    validate_sealed_runtime_profile,
)
from fidb_poc.pipeline import find_ghidra, ghidra_environment, ghidra_identity

RESULT_SCHEMA = "fidb-bsim-project-capture-result/v1"
PLAN_SCHEMAS = {
    "fidb-bsim-backfill-plan/v1",
    "fidb-bsim-backfill-plan/v2",
}
POLICY_BRIDGE_SCHEMA = "fidb-bsim-analysis-policy-bridge/v1"
DEFAULT_TERMINATION_GRACE_SECONDS = 30.0
DEFAULT_KILL_REAP_SECONDS = 5.0
EXTERNAL_TERMINATION_GRACE_SECONDS = 1.0
EXTERNAL_KILL_REAP_SECONDS = 1.0
DEFAULT_TERMINAL_RECEIPT_POLL_SECONDS = 1.0
DEFAULT_TERMINAL_RECEIPT_EXIT_GRACE_SECONDS = 2.0
DEFAULT_TERMINAL_RECEIPT_TERMINATION_GRACE_SECONDS = 1.0
DEFAULT_TERMINAL_RECEIPT_KILL_REAP_SECONDS = 1.0
TERMINAL_RECEIPT_FAILURE_RETURN_CODE = 2
TERMINAL_RECEIPT_INVALID_RETURN_CODE = 125


class _CaptureTerminationRequested(Exception):
    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(f"capture received signal {signum}")


def _load_plan(path: Path) -> dict[str, object]:
    try:
        plan = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise BSimEvidenceError(f"could not read BSim plan: {path}") from error
    schema_version = plan.get("schema_version")
    if schema_version not in PLAN_SCHEMAS:
        raise BSimEvidenceError("unsupported BSim plan schema")
    execution = plan.get("execution")
    if not isinstance(execution, dict):
        raise BSimEvidenceError("BSim plan lacks execution policy")
    if schema_version == "fidb-bsim-backfill-plan/v1":
        if plan.get("state") != "proposed-disarmed":
            raise BSimEvidenceError("v1 capture requires the disarmed proposal")
        if execution.get("production_workers") != 0:
            raise BSimEvidenceError("v1 BSim production must remain at zero workers")
    else:
        if plan.get("state") != "approved-disarmed":
            raise BSimEvidenceError("v2 capture requires approved-disarmed intent")
        if (
            plan.get("portable_signatures_only") is not True
            or plan.get("postgresql_materialization") is not False
        ):
            raise BSimEvidenceError("v2 capture must be portable-signatures-only")
        workers = execution.get("production_workers")
        hard_max = execution.get("hard_max_workers")
        if not isinstance(workers, int) or not 0 < workers <= 10:
            raise BSimEvidenceError("v2 production workers must be in 1..10")
        if not isinstance(hard_max, int) or not 0 < hard_max <= 10:
            raise BSimEvidenceError("v2 hard worker maximum must be in 1..10")
    return plan


def _safe_project_name(value: str) -> str:
    if not value or Path(value).name != value or value in {".", ".."}:
        raise BSimEvidenceError("project name must be one safe path element")
    return value


def _inside(path: Path, root: Path, label: str) -> None:
    try:
        path.relative_to(root)
    except ValueError as error:
        raise BSimEvidenceError(
            f"{label} escapes the sealed attempt: {path}"
        ) from error


def _bridge_analysis_policy(
    plan: dict[str, object],
    *,
    source_cell_id: str,
    exact_identity: str,
    seal_sha256: str,
    analysis: dict[str, object],
) -> tuple[str, dict[str, object]]:
    project_root = Path(__file__).resolve().parents[1]
    specification = plan.get("analysis_policy_bridge")
    if not isinstance(specification, dict):
        raise BSimEvidenceError("cell seal does not identify one analysis policy")
    bridge_path = (project_root / str(specification.get("path", ""))).resolve()
    bridge_identity = file_identity(bridge_path)
    if bridge_identity["sha256"] != specification.get("sha256"):
        raise BSimEvidenceError("analysis-policy bridge digest differs from the plan")
    try:
        bridge = json.loads(bridge_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BSimEvidenceError("analysis-policy bridge is unreadable") from error
    if bridge.get("schema_version") != POLICY_BRIDGE_SCHEMA or bridge.get(
        "entry_count"
    ) != specification.get("entry_count"):
        raise BSimEvidenceError("analysis-policy bridge schema/count mismatch")
    matches = [
        entry
        for entry in bridge.get("entries", [])
        if entry.get("source_cell_id") == source_cell_id
        and entry.get("exact_identity") == exact_identity
        and entry.get("cell_seal_sha256") == seal_sha256
        and entry.get("analysis_profile") == analysis.get("analysis_profile")
        and entry.get("language_id") == analysis.get("ghidra_language")
        and entry.get("compiler_spec_id") == analysis.get("ghidra_compiler_spec")
    ]
    if len(matches) != 1:
        raise BSimEvidenceError("cell is not an exact analysis-policy bridge member")
    return str(matches[0]["analysis_policy_id"]), bridge_identity


def _bind_source_cell(
    plan: dict[str, object],
    cell_seal_path: Path,
    source_parent: Path,
    input_root: Path,
) -> dict[str, object]:
    project_root = Path(__file__).resolve().parents[1]
    source_population = plan.get("source_population")
    if not isinstance(source_population, dict):
        raise BSimEvidenceError("plan lacks a source population")
    receipt_path = (
        project_root / str(source_population.get("safeguard_receipt", ""))
    ).resolve()
    if sha256_file(receipt_path) != source_population.get("safeguard_receipt_sha256"):
        raise BSimEvidenceError("C53 safeguard receipt digest differs from the plan")
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        seal = json.loads(cell_seal_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BSimEvidenceError("source receipt or cell seal is unreadable") from error
    if receipt.get("population_sha256") != source_population.get("population_sha256"):
        raise BSimEvidenceError("C53 safeguard population digest differs from the plan")
    ledger = receipt.get("ledger_snapshot")
    if not isinstance(ledger, dict) or ledger.get("sha256") != source_population.get(
        "ledger_snapshot_sha256"
    ):
        raise BSimEvidenceError("C53 ledger snapshot binding differs from the plan")
    try:
        relative_seal = cell_seal_path.relative_to(project_root).as_posix()
    except ValueError as error:
        raise BSimEvidenceError("cell seal is outside the project") from error
    seal_sha256 = sha256_file(cell_seal_path)
    matches = [
        row
        for row in receipt.get("artifacts", [])
        if row.get("seal_path") == relative_seal
        and row.get("seal_sha256") == seal_sha256
    ]
    if len(matches) != 1:
        raise BSimEvidenceError("cell seal is not an exact member of frozen C53")
    safeguard_row = matches[0]
    attempt_root = cell_seal_path.parent.parent.resolve()
    _inside(source_parent, attempt_root, "source project")
    _inside(input_root, attempt_root, "input root")
    job_id = attempt_root.parent.name
    attempt_name = attempt_root.name
    if job_id != safeguard_row.get("job_id") or not attempt_name.startswith("attempt-"):
        raise BSimEvidenceError("cell-seal path disagrees with safeguard identity")
    try:
        attempt_ordinal = int(attempt_name.removeprefix("attempt-"))
    except ValueError as error:
        raise BSimEvidenceError("invalid attempt ordinal in cell-seal path") from error
    if seal.get("schema_version") != "fidb-cell-seal/v1":
        raise BSimEvidenceError("unsupported cell-seal schema")
    pins = seal.get("pins")
    cell = seal.get("cell")
    evidence = seal.get("evidence")
    if not all(isinstance(value, dict) for value in (pins, cell, evidence)):
        raise BSimEvidenceError("cell seal lacks required identity sections")
    recipe = pins.get("recipe")
    toolchain = pins.get("toolchain")
    build = pins.get("build")
    analysis = pins.get("analysis")
    pipeline_manifest = evidence.get("pipeline_manifest")
    if not all(
        isinstance(value, dict)
        for value in (recipe, toolchain, build, analysis, pipeline_manifest)
    ):
        raise BSimEvidenceError("cell seal lacks required pins")
    exact_identity = (
        f"{recipe['name']}@{recipe['version']}:"
        f"{toolchain['route']}:{build['treatment']}"
    )
    if exact_identity != safeguard_row.get("identity"):
        raise BSimEvidenceError("cell pins disagree with safeguard exact identity")
    selection = plan.get("selection")
    if isinstance(selection, dict):
        source_authority_path = (
            project_root / str(selection.get("source_authority", ""))
        ).resolve()
        if sha256_file(source_authority_path) != selection.get(
            "source_authority_sha256"
        ):
            raise BSimEvidenceError("C10 source authority digest differs from the plan")
        try:
            source_authority = tomllib.loads(
                source_authority_path.read_text(encoding="utf-8")
            )
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise BSimEvidenceError("C10 source authority is unreadable") from error
        selected_sources = {
            (str(row.get("id")), str(row.get("version")))
            for row in source_authority.get("source", [])
            if isinstance(row, dict)
        }
        if (str(recipe["name"]), str(recipe["version"])) not in selected_sources:
            raise BSimEvidenceError("cell is outside the exact C10 source authority")
        ordered_libraries = selection.get("ordered_libraries")
        if not isinstance(ordered_libraries, list) or recipe["name"] not in set(
            ordered_libraries
        ):
            raise BSimEvidenceError("cell library is outside the frozen C10 order")
    manifest_path = (attempt_root / str(pipeline_manifest.get("path", ""))).resolve()
    _inside(manifest_path, attempt_root, "pipeline manifest")
    if sha256_file(manifest_path) != pipeline_manifest.get("sha256"):
        raise BSimEvidenceError("sealed pipeline manifest digest changed")
    analysis_policies = {
        str(span.get("metrics", {}).get("analysis_policy"))
        for span in seal.get("timing", {}).get("spans", [])
        if span.get("stage") == "ghidra-import-analysis"
        and isinstance(span.get("metrics"), dict)
        and span["metrics"].get("analysis_policy")
    }
    source_cell_id = f"{job_id}/{attempt_name}"
    policy_bridge = None
    if len(analysis_policies) == 1:
        analysis_policy_id = next(iter(analysis_policies))
        analysis_policy_source = "sealed-timing"
    elif not analysis_policies:
        analysis_policy_id, policy_bridge = _bridge_analysis_policy(
            plan,
            source_cell_id=source_cell_id,
            exact_identity=exact_identity,
            seal_sha256=seal_sha256,
            analysis=analysis,
        )
        analysis_policy_source = "explicit-compatibility-bridge"
    else:
        raise BSimEvidenceError("cell seal identifies multiple analysis policies")
    policy_path = project_root / "performance/fid-build-analysis.toml"
    result = {
        "source_cell_id": source_cell_id,
        "exact_identity": exact_identity,
        "job_id": job_id,
        "attempt_ordinal": attempt_ordinal,
        "cell_seal": file_identity(cell_seal_path),
        "resolved_cell_sha256": cell["resolved_cell_sha256"],
        "pipeline_manifest_sha256": pipeline_manifest["sha256"],
        "library_id": recipe["name"],
        "library_version": recipe["version"],
        "route_id": toolchain["route"],
        "treatment_id": build["treatment"],
        "reference_form": "archive-object-programs",
        "language_id": analysis["ghidra_language"],
        "compiler_spec_id": analysis["ghidra_compiler_spec"],
        "analysis_policy_id": analysis_policy_id,
        "analysis_policy_source": analysis_policy_source,
        "analysis_policy_authority": file_identity(policy_path),
        "safeguard": {
            "receipt": file_identity(receipt_path),
            "artifact": safeguard_row,
        },
    }
    if policy_bridge is not None:
        result["analysis_policy_bridge"] = policy_bridge
    return result


def _validate_profile(
    plan: dict[str, object],
    headless: Path,
    install_dir: Path,
) -> dict[str, object]:
    profile = plan.get("profile")
    if not isinstance(profile, dict):
        raise BSimEvidenceError("plan lacks a profile")
    identity = ghidra_identity(headless, install_dir)
    expected_identity = {
        "version": profile.get("ghidra_version"),
        "build": profile.get("ghidra_build"),
        "properties_sha256": profile.get("ghidra_application_properties_sha256"),
    }
    actual_identity = {
        "version": " ".join(
            part for part in (identity.version, identity.release) if part
        ),
        "build": identity.build,
        "properties_sha256": identity.properties_sha256,
    }
    if actual_identity != expected_identity:
        raise BSimEvidenceError(
            f"Ghidra identity differs from the plan: {actual_identity!r}"
        )
    pinned_files = {
        "bsim_jar": "bsim_jar_sha256",
        "generic_jar": "generic_jar_sha256",
        "decompiler_jar": "decompiler_jar_sha256",
        "software_modeling_jar": "software_modeling_jar_sha256",
        "base_jar": "base_jar_sha256",
        "native_decompiler": "native_decompiler_sha256",
        "configuration_path": "configuration_sha256",
        "weights_path": "weights_sha256",
    }
    observed_files = {}
    for path_key, digest_key in pinned_files.items():
        candidate = Path(str(profile.get(path_key, "")))
        if not candidate.is_file() or candidate.is_symlink():
            raise BSimEvidenceError(f"profile file is unavailable: {candidate}")
        observed = sha256_file(candidate)
        expected = profile.get(digest_key)
        if observed != expected:
            raise BSimEvidenceError(
                f"profile digest mismatch for {path_key}: {observed}"
            )
        observed_files[path_key] = file_identity(candidate)
    bsim_launcher = install_dir / "support/bsim"
    if not bsim_launcher.is_file() or not os.access(bsim_launcher, os.X_OK):
        raise BSimEvidenceError(
            f"official BSim launcher is unavailable: {bsim_launcher}"
        )
    return {
        "profile_id": profile.get("id"),
        "ghidra": {**actual_identity, "release": identity.release},
        "files": observed_files,
        "bsim_launcher": str(bsim_launcher.resolve()),
    }


def _validate_manifest_authority(
    profile: dict[str, object], manifest_path: Path, *, prefix: str
) -> dict[str, object]:
    if profile.get(f"{prefix}_manifest_state") != ("materialized-and-sha256-verified"):
        raise BSimEvidenceError(f"Ghidra {prefix} manifest state differs")
    spelling = profile.get(f"{prefix}_manifest_object_key")
    if not isinstance(spelling, str) or not spelling or "\\" in spelling:
        raise BSimEvidenceError(f"Ghidra {prefix} manifest object key is unsafe")
    candidate = PROJECT_ROOT / spelling
    try:
        candidate.resolve().relative_to(PROJECT_ROOT.resolve())
    except ValueError as error:
        raise BSimEvidenceError(
            f"Ghidra {prefix} manifest object escapes the project"
        ) from error
    if candidate.is_symlink() or not candidate.is_file():
        raise BSimEvidenceError(f"Ghidra {prefix} manifest object is unavailable")
    expected = profile.get(f"{prefix}_manifest_sha256")
    if (
        sha256_file(candidate) != expected
        or candidate.read_bytes() != manifest_path.read_bytes()
    ):
        raise BSimEvidenceError(f"Ghidra {prefix} manifest object differs")
    return file_identity(candidate)


def _run_logged(
    command: list[str],
    *,
    environment: dict[str, str],
    log_path: Path,
    timeout_seconds: int,
    termination_grace_seconds: float = DEFAULT_TERMINATION_GRACE_SECONDS,
    kill_reap_seconds: float = DEFAULT_KILL_REAP_SECONDS,
    external_termination_grace_seconds: float = EXTERNAL_TERMINATION_GRACE_SECONDS,
    external_kill_reap_seconds: float = EXTERNAL_KILL_REAP_SECONDS,
    terminal_receipt_path: Path | None = None,
    terminal_receipt_schema: str | None = None,
    terminal_receipt_poll_seconds: float = DEFAULT_TERMINAL_RECEIPT_POLL_SECONDS,
    terminal_receipt_exit_grace_seconds: float = (
        DEFAULT_TERMINAL_RECEIPT_EXIT_GRACE_SECONDS
    ),
    terminal_receipt_termination_grace_seconds: float = (
        DEFAULT_TERMINAL_RECEIPT_TERMINATION_GRACE_SECONDS
    ),
    terminal_receipt_kill_reap_seconds: float = (
        DEFAULT_TERMINAL_RECEIPT_KILL_REAP_SECONDS
    ),
) -> dict[str, object]:
    """Run a stage and clean its process group at any terminal boundary.

    When a create-only terminal receipt is configured, its validated ``pass``
    or ``failed`` state ends useful waiting even if embedded JVM shutdown is
    stuck.  The receipt determines the logical result while the observed
    process return code and any forced cleanup remain separately recorded.
    """

    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if termination_grace_seconds <= 0:
        raise ValueError("termination_grace_seconds must be positive")
    if kill_reap_seconds <= 0:
        raise ValueError("kill_reap_seconds must be positive")
    if external_termination_grace_seconds <= 0:
        raise ValueError("external_termination_grace_seconds must be positive")
    if external_kill_reap_seconds <= 0:
        raise ValueError("external_kill_reap_seconds must be positive")
    if (terminal_receipt_path is None) != (terminal_receipt_schema is None):
        raise ValueError(
            "terminal receipt path and schema must be configured together"
        )
    if terminal_receipt_path is not None and (
        terminal_receipt_path.exists() or terminal_receipt_path.is_symlink()
    ):
        raise ValueError("terminal receipt path must be previously absent")
    if terminal_receipt_schema is not None and not terminal_receipt_schema:
        raise ValueError("terminal receipt schema must be non-empty")
    if terminal_receipt_poll_seconds <= 0:
        raise ValueError("terminal_receipt_poll_seconds must be positive")
    if terminal_receipt_exit_grace_seconds <= 0:
        raise ValueError("terminal_receipt_exit_grace_seconds must be positive")
    if terminal_receipt_termination_grace_seconds <= 0:
        raise ValueError(
            "terminal_receipt_termination_grace_seconds must be positive"
        )
    if terminal_receipt_kill_reap_seconds <= 0:
        raise ValueError("terminal_receipt_kill_reap_seconds must be positive")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    timed_out = False
    term_sent = False
    kill_sent = False
    cleanup_confirmed = True
    cleanup_note = "not-required"
    external_signal: int | None = None
    used_termination_grace_seconds = termination_grace_seconds
    used_kill_reap_seconds = kill_reap_seconds
    receipt_path = (
        terminal_receipt_path.absolute()
        if terminal_receipt_path is not None
        else None
    )
    terminal_receipt: dict[str, object] | None = None
    terminal_receipt_triggered_cleanup = False
    process = subprocess.Popen(
        command,
        env=environment,
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    process_group_id = process.pid

    def text_output(value: str | bytes | None) -> str:
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return value or ""

    def group_exists() -> bool:
        try:
            os.killpg(process_group_id, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def signal_group(signum: signal.Signals) -> bool:
        try:
            os.killpg(process_group_id, signum)
        except ProcessLookupError:
            return False
        return True

    def wait_for_group_exit(seconds: float) -> bool:
        deadline = time.monotonic() + seconds
        while group_exists() and time.monotonic() < deadline:
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        return not group_exists()

    def read_terminal_receipt() -> dict[str, object] | None:
        if receipt_path is None:
            return None
        if not receipt_path.exists() and not receipt_path.is_symlink():
            return None
        observed: dict[str, object] = {
            "path": str(receipt_path),
            "expected_schema_version": terminal_receipt_schema,
            "valid": False,
            "schema_version": None,
            "status": None,
            "error": None,
            "validation_error": None,
        }
        try:
            if receipt_path.is_symlink() or not receipt_path.is_file():
                raise ValueError("terminal receipt is not one regular file")
            raw = receipt_path.read_bytes()
            document = json.loads(raw)
            if not isinstance(document, dict):
                raise ValueError("terminal receipt must be a JSON object")
            observed["identity"] = file_identity(receipt_path)
            observed["schema_version"] = document.get("schema_version")
            observed["status"] = document.get("status")
            if document.get("schema_version") != terminal_receipt_schema:
                raise ValueError("terminal receipt schema differs")
            if document.get("status") not in {"pass", "failed"}:
                raise ValueError("terminal receipt status is not terminal")
            if document["status"] == "failed":
                error = document.get("error")
                if (
                    not isinstance(error, dict)
                    or not isinstance(error.get("type"), str)
                    or not error["type"]
                    or not isinstance(error.get("message"), str)
                ):
                    raise ValueError("failed terminal receipt lacks structured error")
                observed["error"] = {
                    "type": error["type"],
                    "message": error["message"],
                }
            observed["valid"] = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            observed["validation_error"] = str(error)
        return observed

    def terminate_process_group(
        initial_output: str, term_grace: float, kill_reap: float
    ) -> tuple[str, bool, bool, bool, str]:
        stage_output = initial_output
        stage_term_sent = signal_group(signal.SIGTERM)
        stage_cleanup_note = (
            "sigterm" if stage_term_sent else "group-exited-before-sigterm"
        )
        term_deadline = time.monotonic() + term_grace
        try:
            completed_output, _ = process.communicate(timeout=term_grace)
            stage_output = text_output(completed_output) or stage_output
        except subprocess.TimeoutExpired as term_error:
            stage_output = text_output(term_error.stdout) or stage_output
        if process.poll() is not None and group_exists():
            wait_for_group_exit(max(0.0, term_deadline - time.monotonic()))

        stage_kill_sent = False
        if process.poll() is None or group_exists():
            stage_kill_sent = signal_group(signal.SIGKILL)
            stage_cleanup_note = (
                "sigkill" if stage_kill_sent else "group-exited-before-sigkill"
            )
            kill_deadline = time.monotonic() + kill_reap
            try:
                completed_output, _ = process.communicate(timeout=kill_reap)
                stage_output = text_output(completed_output) or stage_output
            except subprocess.TimeoutExpired as kill_error:
                stage_output = text_output(kill_error.stdout) or stage_output
                stage_cleanup_note = "sigkill-reap-timeout"
            stage_cleanup_confirmed = wait_for_group_exit(
                max(0.0, kill_deadline - time.monotonic())
            )
        else:
            stage_cleanup_confirmed = True
        return (
            stage_output,
            stage_term_sent,
            stage_kill_sent,
            stage_cleanup_confirmed,
            stage_cleanup_note,
        )

    termination_requested = False

    def request_termination(signum: int, _frame: object) -> None:
        nonlocal termination_requested
        if termination_requested:
            return
        termination_requested = True
        raise _CaptureTerminationRequested(signum)

    previous_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, request_termination)
    try:
        try:
            output = ""
            deadline = started + timeout_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    termination_requested = True
                    returncode = 124
                    (
                        output,
                        term_sent,
                        kill_sent,
                        cleanup_confirmed,
                        cleanup_note,
                    ) = terminate_process_group(
                        output,
                        termination_grace_seconds,
                        kill_reap_seconds,
                    )
                    break
                wait_seconds = remaining
                if receipt_path is not None:
                    wait_seconds = min(wait_seconds, terminal_receipt_poll_seconds)
                try:
                    completed_output, _ = process.communicate(timeout=wait_seconds)
                except subprocess.TimeoutExpired as wait_error:
                    output = text_output(wait_error.stdout) or output
                    observed_receipt = read_terminal_receipt()
                    if observed_receipt is None:
                        continue
                    terminal_receipt = observed_receipt
                    terminal_receipt["detected_after_seconds"] = (
                        time.monotonic() - started
                    )
                    terminal_receipt["exit_grace_seconds"] = (
                        terminal_receipt_exit_grace_seconds
                    )
                    termination_requested = True
                    if terminal_receipt["valid"] is not True:
                        returncode = TERMINAL_RECEIPT_INVALID_RETURN_CODE
                    elif terminal_receipt["status"] == "failed":
                        returncode = TERMINAL_RECEIPT_FAILURE_RETURN_CODE
                    else:
                        returncode = 0
                    try:
                        completed_output, _ = process.communicate(
                            timeout=terminal_receipt_exit_grace_seconds
                        )
                        output = text_output(completed_output) or output
                        cleanup_confirmed = not group_exists()
                        cleanup_note = "terminal-receipt-process-exited"
                    except subprocess.TimeoutExpired as receipt_wait_error:
                        output = text_output(receipt_wait_error.stdout) or output
                        cleanup_confirmed = False
                    if not cleanup_confirmed:
                        terminal_receipt_triggered_cleanup = True
                        used_termination_grace_seconds = (
                            terminal_receipt_termination_grace_seconds
                        )
                        used_kill_reap_seconds = terminal_receipt_kill_reap_seconds
                        (
                            output,
                            term_sent,
                            kill_sent,
                            cleanup_confirmed,
                            cleanup_note,
                        ) = terminate_process_group(
                            output,
                            terminal_receipt_termination_grace_seconds,
                            terminal_receipt_kill_reap_seconds,
                        )
                    if (
                        terminal_receipt["valid"] is True
                        and terminal_receipt["status"] == "pass"
                        and not terminal_receipt_triggered_cleanup
                        and process.returncode != 0
                    ):
                        terminal_receipt["validation_error"] = (
                            "pass receipt disagrees with process return code"
                        )
                        terminal_receipt["valid"] = False
                        returncode = TERMINAL_RECEIPT_INVALID_RETURN_CODE
                    break
                else:
                    output = text_output(completed_output)
                    returncode = int(process.returncode)
                    observed_receipt = read_terminal_receipt()
                    if observed_receipt is not None:
                        terminal_receipt = observed_receipt
                        terminal_receipt["detected_after_seconds"] = (
                            time.monotonic() - started
                        )
                        terminal_receipt["exit_grace_seconds"] = 0.0
                        if terminal_receipt["valid"] is not True:
                            returncode = TERMINAL_RECEIPT_INVALID_RETURN_CODE
                        elif terminal_receipt["status"] == "failed":
                            returncode = TERMINAL_RECEIPT_FAILURE_RETURN_CODE
                        elif returncode != 0:
                            terminal_receipt["validation_error"] = (
                                "pass receipt disagrees with process return code"
                            )
                            terminal_receipt["valid"] = False
                            returncode = TERMINAL_RECEIPT_INVALID_RETURN_CODE
                    break
        except _CaptureTerminationRequested as error:
            external_signal = error.signum
            returncode = 128 + error.signum
            used_termination_grace_seconds = external_termination_grace_seconds
            used_kill_reap_seconds = external_kill_reap_seconds
            (
                output,
                term_sent,
                kill_sent,
                cleanup_confirmed,
                cleanup_note,
            ) = terminate_process_group(
                "",
                external_termination_grace_seconds,
                external_kill_reap_seconds,
            )
        except BaseException as error:
            termination_requested = True
            (
                output,
                term_sent,
                kill_sent,
                cleanup_confirmed,
                cleanup_note,
            ) = terminate_process_group(
                "",
                external_termination_grace_seconds,
                external_kill_reap_seconds,
            )
            diagnostic = output
            if diagnostic and not diagnostic.endswith("\n"):
                diagnostic += "\n"
            diagnostic += (
                f"[capture] interrupted by {type(error).__name__}; "
                "cleaning active process group\n"
            )
            diagnostic += (
                "[capture] process-group cleanup confirmed\n"
                if cleanup_confirmed
                else "[capture] process-group cleanup could not be confirmed\n"
            )
            try:
                log_path.write_text(diagnostic, encoding="utf-8")
            except OSError:
                pass
            raise
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)

    if terminal_receipt is not None:
        if output and not output.endswith("\n"):
            output += "\n"
        if terminal_receipt["valid"] is True:
            output += (
                "[capture] terminal receipt detected: "
                f"status={terminal_receipt['status']} "
                f"after={terminal_receipt['detected_after_seconds']:.3f}s\n"
            )
        else:
            output += (
                "[capture] invalid terminal receipt detected: "
                f"{terminal_receipt['validation_error']}\n"
            )
    if timed_out or external_signal is not None or terminal_receipt_triggered_cleanup:
        if output and not output.endswith("\n"):
            output += "\n"
        if timed_out:
            output += f"[capture] timed out after {timeout_seconds} seconds\n"
        elif external_signal is not None:
            output += (
                f"[capture] received {signal.Signals(external_signal).name}; "
                "cleaning active process group\n"
            )
        else:
            output += (
                "[capture] terminal receipt ended useful waiting; "
                "cleaning active process group\n"
            )
        if term_sent:
            output += (
                "[capture] sent SIGTERM to process group "
                f"{process_group_id}; grace={used_termination_grace_seconds:g}s\n"
            )
        else:
            output += "[capture] process group exited before SIGTERM delivery\n"
        if kill_sent:
            output += (
                "[capture] sent SIGKILL to process group "
                f"{process_group_id}; reap_timeout={used_kill_reap_seconds:g}s\n"
            )
        output += (
            "[capture] process-group cleanup confirmed\n"
            if cleanup_confirmed
            else "[capture] process-group cleanup could not be confirmed\n"
        )
    log_path.write_text(output, encoding="utf-8")
    return {
        "command": command,
        "returncode": returncode,
        "observed_process_returncode": process.returncode,
        "timed_out": timed_out,
        "external_signal": (
            signal.Signals(external_signal).name
            if external_signal is not None
            else None
        ),
        "timeout_seconds": timeout_seconds,
        "terminal_receipt": terminal_receipt,
        "terminal_receipt_triggered_cleanup": terminal_receipt_triggered_cleanup,
        "process_group": {
            "id": process_group_id,
            "term_sent": term_sent,
            "kill_sent": kill_sent,
            "termination_grace_seconds": used_termination_grace_seconds,
            "kill_reap_seconds": used_kill_reap_seconds,
            "cleanup_confirmed": cleanup_confirmed,
            "cleanup_note": cleanup_note,
        },
        "wall_seconds": time.monotonic() - started,
        "log": file_identity(log_path),
    }


def _index_input_files(root: Path) -> dict[str, list[Path]]:
    if not root.is_dir() or root.is_symlink():
        raise BSimEvidenceError(f"input root is unavailable or unsafe: {root}")
    index: dict[str, list[Path]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: str(item).encode("utf-8")):
        if path.is_symlink():
            raise BSimEvidenceError(f"input root contains a symlink: {path}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise BSimEvidenceError(f"input root contains a special file: {path}")
        index.setdefault(sha256_file(path), []).append(path)
    if not index:
        raise BSimEvidenceError("input root contains no regular files")
    return index


def _retain_inputs(
    input_root: Path,
    inventory: dict[str, object],
    destination: Path,
) -> dict[str, object]:
    index = _index_input_files(input_root)
    wanted = sorted({str(program["input_sha256"]) for program in inventory["programs"]})
    missing = [digest for digest in wanted if digest not in index]
    if missing:
        raise BSimEvidenceError(
            "Program input bytes are absent from the supplied input root: "
            + ", ".join(missing)
        )
    objects = []
    for digest in wanted:
        source = index[digest][0]
        target = destination / digest[:2] / digest
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if sha256_file(target) != digest:
            raise BSimEvidenceError(f"retained input failed verification: {digest}")
        objects.append(
            {
                "sha256": digest,
                "bytes": target.stat().st_size,
                "object_key": target.relative_to(destination.parent).as_posix(),
                "source_aliases": [
                    path.relative_to(input_root).as_posix() for path in index[digest]
                ],
            }
        )
    return {"root": str(input_root), "objects": objects}


def _copy_bundle_content(
    signature_directory: Path,
    semantic_summary: dict[str, object],
    profile: dict[str, object],
    destination: Path,
) -> None:
    signatures = destination / "signatures"
    signatures.mkdir(parents=True)
    for source in sorted(signature_directory.iterdir(), key=lambda item: item.name):
        shutil.copy2(source, signatures / source.name)
    profile_root = destination / "profile"
    profile_root.mkdir()
    shutil.copy2(
        Path(str(profile["configuration_path"])),
        profile_root / "configuration.xml",
    )
    shutil.copy2(
        Path(str(profile["weights_path"])),
        profile_root / "weights.xml",
    )
    write_json_atomic(destination / "semantic-summary.json", semantic_summary)


def _h2_round_trip(
    launcher: Path,
    signature_directory: Path,
    normalized: dict[str, object],
    semantic_summary_path: Path,
    work_root: Path,
    environment: dict[str, str],
    timeout_seconds: int,
    configuration_name: str,
    ghidra_install_dir: Path,
    sealed_runtime: Mapping[str, object] | None,
    vm_args: list[str],
    before_run: Callable[[], None] | None = None,
) -> dict[str, object]:
    database_root = work_root / "database"
    database_root.mkdir(parents=True)
    dump_root = work_root / "dump"
    dump_root.mkdir()
    database_url = "file:" + str((database_root / "canary").resolve())
    runs = []
    commands = [
        [
            str(launcher),
            "createdatabase",
            database_url,
            configuration_name,
            "--name",
            "FIDB BSim capture canary",
        ],
        [
            str(launcher),
            "commitsigs",
            database_url,
            str(signature_directory),
        ],
    ]
    for ordinal, command in enumerate(commands, start=1):
        if before_run is not None:
            before_run()
        run = _run_logged(
            command,
            environment=environment,
            log_path=work_root.parent.parent
            / "logs"
            / "h2-round-trip"
            / f"{ordinal:02d}.log",
            timeout_seconds=timeout_seconds,
        )
        runs.append(run)
        if run["returncode"] != 0:
            raise BSimEvidenceError(
                f"H2 round-trip command failed with exit {run['returncode']}"
            )
    bulk_script = PROJECT_ROOT / "scripts/bsim_bulk_dumpsigs.py"
    bulk_arguments: list[object] = [
        database_url,
        semantic_summary_path,
        dump_root,
        "--ghidra-install-dir",
        ghidra_install_dir,
    ]
    if sealed_runtime is None:
        command = [sys.executable, str(bulk_script), *(str(v) for v in bulk_arguments)]
        for vm_argument in vm_args:
            command.append(f"--vm-arg={vm_argument}")
    else:
        python = sealed_runtime.get("python")
        if not isinstance(python, Mapping) or not isinstance(
            python.get("site_packages"), str
        ):
            raise BSimEvidenceError("sealed runtime lacks bulk-dump Python authority")
        command = isolated_python_command(
            sealed_runtime,
            bulk_script,
            *bulk_arguments,
            "--sealed-runtime",
            "--python-site-packages",
            python["site_packages"],
        )
    if before_run is not None:
        before_run()
    run = _run_logged(
        command,
        environment=environment,
        log_path=work_root.parent.parent / "logs/h2-round-trip/03-bulk-dump.log",
        timeout_seconds=timeout_seconds,
    )
    runs.append(run)
    if run["returncode"] != 0:
        raise BSimEvidenceError(f"H2 bulk dump failed with exit {run['returncode']}")
    dumped = profile_signature_directory(
        dump_root,
        expected_layout=int(
            normalized["programs"][0]["semantic"]["signature_version"]["layout"]
        ),
        expected_major=int(
            normalized["programs"][0]["semantic"]["signature_version"]["major"]
        ),
        expected_minor=int(
            normalized["programs"][0]["semantic"]["signature_version"]["minor"]
        ),
        expected_settings=str(
            normalized["programs"][0]["semantic"]["signature_version"]["settings"]
        ),
    )
    original_programs = {
        str(row["semantic"]["executable"]["executable_md5"]): str(
            row["semantic_sha256"]
        )
        for row in normalized["programs"]
    }
    dumped_programs = {
        str(row["semantic"]["executable"]["executable_md5"]): str(
            row["semantic_sha256"]
        )
        for row in dumped["programs"]
    }
    if dumped_programs != original_programs:
        raise BSimEvidenceError("H2 round-trip changed normalized Program semantics")
    if dumped["semantic_sha256"] != normalized["semantic_sha256"]:
        raise BSimEvidenceError("H2 round-trip changed aggregate semantic identity")
    return {
        "backend": "h2-canary",
        "dump_mode": "single-process-bulk-signatures",
        "dump_process_count": 1,
        "database_url": "file:$CAPTURE_WORK/h2-round-trip/database/canary",
        "commands": runs,
        "program_count": dumped["program_count"],
        "signature_count": dumped["signature_count"],
        "omitted_function_count": dumped["omitted_function_count"],
        "semantic_sha256": dumped["semantic_sha256"],
        "status": "pass",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Capture one copied-project BSim canary evidence set"
    )
    parser.add_argument("source_project_parent", type=Path)
    parser.add_argument("project_name")
    parser.add_argument("input_root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--cell-seal", required=True, type=Path)
    parser.add_argument(
        "--plan",
        type=Path,
        default=Path("bsim/backfill-c53-v1.toml"),
    )
    parser.add_argument("--timeout-seconds", required=True, type=int)
    parser.add_argument(
        "--expected-project-tree-sha256",
        help="digest frozen by the materialized successor manifest",
    )
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--java-tool-options")
    parser.add_argument("--vm-arg", action="append", default=[])
    parser.add_argument(
        "--h2-round-trip",
        action="store_true",
        help="commit to a scratch H2 database and compare per-MD5 dumps",
    )
    parser.add_argument(
        "--prune-work-after-pass",
        action="store_true",
        help="remove only the copied-project/signature staging tree after sealing",
    )
    arguments = parser.parse_args()

    source_parent = arguments.source_project_parent.expanduser().resolve()
    project_name = _safe_project_name(arguments.project_name)
    input_root = arguments.input_root.expanduser().resolve()
    cell_seal_path = arguments.cell_seal.expanduser().resolve()
    output = arguments.output.expanduser().resolve()
    plan_path = arguments.plan.expanduser().resolve()
    if output.exists():
        raise BSimEvidenceError(f"capture output already exists: {output}")
    if arguments.timeout_seconds <= 0:
        raise BSimEvidenceError("--timeout-seconds must be positive")
    plan = _load_plan(plan_path)
    profile = plan["profile"]
    assert isinstance(profile, dict)
    try:
        sealed_runtime = validate_sealed_runtime_profile(
            profile,
            PROJECT_ROOT,
            require_current_python=True,
            require_isolated_python=True,
        )
    except BSimRuntimeError as error:
        raise BSimEvidenceError(str(error)) from error
    if sealed_runtime is not None:
        if (
            arguments.java_home is not None
            or arguments.java_tool_options is not None
            or arguments.vm_arg
        ):
            raise BSimEvidenceError(
                "v12 capture rejects operator Java and JVM argument overrides"
            )
        java_home = Path(str(profile["java_home"]))
    else:
        java_home = (
            (arguments.java_home or Path("/usr/lib/jvm/java-21-openjdk"))
            .expanduser()
            .resolve()
        )
        if not (java_home / "bin/java").is_file():
            raise BSimEvidenceError(f"JAVA_HOME lacks bin/java: {java_home}")

    output.mkdir(parents=True)
    result_path = output / "capture-result.json"
    result: dict[str, object] = {
        "schema_version": RESULT_SCHEMA,
        "status": "failed",
        "created_at": datetime.now(UTC).isoformat(),
        "plan": file_identity(plan_path),
        "source": {"parent": str(source_parent), "project_name": project_name},
    }
    try:
        outputs = plan["outputs"]
        if sealed_runtime is not None:
            result["execution_environment"] = {"sealed_runtime": sealed_runtime}
        result["source_cell"] = _bind_source_cell(
            plan, cell_seal_path, source_parent, input_root
        )
        if sealed_runtime is None:
            headless, install_dir = find_ghidra()
        else:
            install_dir = Path(str(profile["ghidra_execution_root"])).resolve()
            headless = install_dir / "support/analyzeHeadless"
            if headless.is_symlink() or not headless.is_file():
                raise BSimEvidenceError(
                    "plan-pinned Ghidra headless launcher is unavailable or unsafe"
                )
        result["profile_validation"] = _validate_profile(plan, headless, install_dir)

        copied_parent = output / "work" / "project"
        source_snapshot, copied_snapshot = copy_frozen_project(
            source_parent, project_name, copied_parent
        )
        if arguments.expected_project_tree_sha256 is not None and (
            source_snapshot["sha256"] != arguments.expected_project_tree_sha256
        ):
            raise BSimEvidenceError(
                "source project differs from the materialized project digest"
            )
        if (
            plan.get("schema_version") == "fidb-bsim-backfill-plan/v2"
            and arguments.expected_project_tree_sha256 is None
        ):
            raise BSimEvidenceError(
                "v2 capture requires --expected-project-tree-sha256"
            )
        result["source"]["project_tree"] = source_snapshot
        result["copied_project_initial"] = copied_snapshot

        runtime_manifest_path = output / "profile" / "ghidra-runtime.manifest"
        runtime = materialize_runtime_manifest(
            Path(str(profile["ghidra_runtime_root"])), runtime_manifest_path
        )
        if runtime["manifest"]["sha256"] != profile["ghidra_runtime_manifest_sha256"]:
            raise BSimEvidenceError("Ghidra runtime manifest differs from the plan")
        result["runtime_manifest"] = runtime

        if sealed_runtime is not None:
            execution_manifest_path = output / "profile/ghidra-execution.manifest"
            execution_manifest = materialize_runtime_manifest(
                Path(str(profile["ghidra_execution_root"])),
                execution_manifest_path,
            )
            if execution_manifest["manifest"]["sha256"] != profile.get(
                "ghidra_execution_manifest_sha256"
            ):
                raise BSimEvidenceError(
                    "Ghidra execution-root manifest differs from the plan"
                )
            execution_manifest["authority_object"] = _validate_manifest_authority(
                profile,
                execution_manifest_path,
                prefix="ghidra_execution",
            )
            result["execution_manifest"] = execution_manifest

        if sealed_runtime is None:
            environment = ghidra_environment(output / "work" / "ghidra-user")
            environment["JAVA_HOME"] = str(java_home)
            java_tool_options = (
                arguments.java_tool_options
                or "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4"
            )
            environment["JAVA_TOOL_OPTIONS"] = " ".join(
                part
                for part in (
                    java_tool_options.strip(),
                    f"-Duser.home={(output / 'work' / 'ghidra-user').resolve()}",
                )
                if part
            )
            environment["GHIDRA_BSIM_MAXMEM"] = "4G"
        else:
            environment = minimal_capture_environment(
                profile, output / "work/ghidra-user"
            )

        signature_directory = output / "work" / "signatures"
        signature_directory.mkdir(parents=True)
        project_url = "ghidra:" + str((copied_parent / project_name).resolve())
        generate_command = [
            str(Path(str(result["profile_validation"]["bsim_launcher"]))),
            "generatesigs",
            project_url,
            str(signature_directory),
            "--config",
            str(profile["configuration_name"]),
            "--overwrite",
        ]
        generation = _run_logged(
            generate_command,
            environment=environment,
            log_path=output / "logs" / "generatesigs.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["generation"] = generation
        if generation["returncode"] != 0:
            raise BSimEvidenceError(
                f"official BSim exporter failed with exit {generation['returncode']}"
            )

        inventory_path = output / "evidence" / "program-inventory.json"
        inventory_arguments = [
            str(copied_parent),
            project_name,
            str(inventory_path),
        ]
        if sealed_runtime is None:
            inventory_command = [
                sys.executable,
                str(Path(__file__).with_name("bsim_program_inventory.py")),
                *inventory_arguments,
            ]
            for vm_argument in arguments.vm_arg:
                inventory_command.append(f"--vm-arg={vm_argument}")
        else:
            inventory_command = isolated_python_command(
                sealed_runtime,
                Path(__file__).with_name("bsim_program_inventory.py"),
                *inventory_arguments,
                "--sealed-runtime",
                "--python-site-packages",
                sealed_runtime["python"]["site_packages"],
            )
        inventory_run = _run_logged(
            inventory_command,
            environment=environment,
            log_path=output / "logs" / "program-inventory.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["inventory_run"] = inventory_run
        if inventory_run["returncode"] != 0:
            raise BSimEvidenceError(
                f"Program inventory failed with exit {inventory_run['returncode']}"
            )
        inventory = load_program_inventory(inventory_path)
        if sealed_runtime is not None:
            try:
                validate_recorded_execution_environment(
                    inventory.get("execution_environment"),
                    profile=profile,
                    project_root=PROJECT_ROOT,
                    outer_user_home=output / "work/ghidra-user",
                    stage_user_home=output / "evidence/inventory-ghidra-user",
                )
            except BSimRuntimeError as error:
                raise BSimEvidenceError(str(error)) from error

        normalized = profile_signature_directory(
            signature_directory,
            expected_layout=int(profile["xml_layout_version"]),
            expected_major=int(profile["decompiler_signature_major"]),
            expected_minor=int(profile["decompiler_signature_minor"]),
            expected_settings=str(profile["settings"]),
        )
        semantic_summary = semantic_profile_summary(normalized)
        normalized_path = output / "evidence" / "semantic-summary.json"
        write_json_atomic(normalized_path, semantic_summary)
        vector_index_path = output / "evidence" / "vector-index.bin"
        vector_index = write_vector_index(vector_index_path, normalized)
        reconciliation = reconcile_profile(normalized, inventory)
        admitted_reconciliation = reconciliation_admission(
            reconciliation,
            plan["admission"],
            source_cell=dict(result["source_cell"]),
        )
        reconciliation_path = output / "evidence" / "reconciliation.json"
        write_json_atomic(reconciliation_path, reconciliation)
        result["normalized"] = {
            "evidence": file_identity(normalized_path),
            "semantic_sha256": normalized["semantic_sha256"],
            "program_count": normalized["program_count"],
            "signature_count": normalized["signature_count"],
            "omitted_function_count": normalized["omitted_function_count"],
            "unique_vector_count": normalized["unique_vector_count"],
            "vector_hash_collision_count": normalized["vector_hash_collision_count"],
        }
        result["vector_index"] = vector_index
        result["reconciliation"] = {
            "evidence": file_identity(reconciliation_path),
            "status": reconciliation["status"],
            "sha256": reconciliation["reconciliation_sha256"],
            "totals": reconciliation["totals"],
            "admission": admitted_reconciliation,
        }

        if arguments.h2_round_trip:
            result["h2_round_trip"] = _h2_round_trip(
                Path(str(result["profile_validation"]["bsim_launcher"])),
                signature_directory,
                normalized,
                normalized_path,
                output / "work" / "h2-round-trip",
                environment,
                arguments.timeout_seconds,
                str(profile["configuration_name"]),
                install_dir,
                sealed_runtime,
                list(arguments.vm_arg),
            )

        result["input_objects"] = _retain_inputs(
            input_root, inventory, output / "inputs" / "sha256"
        )

        bundle_staging = output / "work" / "bundle-content"
        _copy_bundle_content(
            signature_directory, semantic_summary, profile, bundle_staging
        )
        bundle = package_content_bundle(
            bundle_staging,
            output / "objects" / "bsim-signatures.tar.zst",
            zstd_level=int(outputs["proposed_zstd_level"]),
            zstd_threads=int(outputs["zstd_threads"]),
            scratch_root=output / "work/package-tmp",
            **(
                {
                    "zstd_executable": Path(str(profile["zstd_executable"])),
                    "expected_zstd_sha256": str(profile["zstd_executable_sha256"]),
                    "expected_zstd_version": str(profile["zstd_version"]),
                }
                if sealed_runtime is not None
                else {}
            ),
        )
        retained_content_manifest = output / "evidence" / "bundle-content-manifest.json"
        shutil.copy2(
            Path(str(bundle["content_manifest"]["path"])),
            retained_content_manifest,
        )
        bundle["content_manifest"] = file_identity(retained_content_manifest)
        result["bundle"] = bundle
        result["copied_project_final"] = project_tree_snapshot(
            copied_parent, project_name
        )
        source_final = project_tree_snapshot(source_parent, project_name)
        result["source"]["project_tree_final"] = source_final
        if source_final != source_snapshot:
            raise BSimEvidenceError("source project changed during capture")
        pass_receipt_path = output / "evidence" / "capture-pass-before-cleanup.json"
        write_json_atomic(
            pass_receipt_path,
            {
                "schema_version": "fidb-bsim-capture-pass-before-cleanup/v1",
                "status": "pass",
                "plan": result["plan"],
                "source_cell": result["source_cell"],
                "source_project": result["source"],
                "copied_project": result["copied_project_final"],
                "runtime_manifest": result["runtime_manifest"],
                "execution_manifest": result.get("execution_manifest"),
                "execution_environment": result.get("execution_environment"),
                "normalized": result["normalized"],
                "vector_index": result["vector_index"],
                "reconciliation": result["reconciliation"],
                "h2_round_trip": result.get("h2_round_trip"),
                "input_objects": result["input_objects"],
                "bundle": result["bundle"],
            },
        )
        result["pre_cleanup_pass_receipt"] = file_identity(pass_receipt_path)
        if arguments.prune_work_after_pass:
            work = output / "work"
            if work.parent != output or work.name != "work" or not work.is_dir():
                raise BSimEvidenceError("refusing unsafe capture work cleanup")
            shutil.rmtree(work)
            result["work_cleanup"] = {
                "status": "pruned-after-pass",
                "relative_path": "work",
                "exists_after": work.exists(),
                "copied_project_sha256": copied_snapshot["sha256"],
            }
        else:
            result["work_cleanup"] = {"status": "retained-diagnostic"}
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
