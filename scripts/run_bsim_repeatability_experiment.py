#!/usr/bin/env python3
"""Run a prospective fixed-project BSim repeatability experiment.

The experiment deliberately starts after Ghidra analysis.  Each trial copies
one frozen analysed project, runs the official ``bsim generatesigs`` command in
a fresh process, and records exact per-function reconciliation evidence.  It
does not publish a BSim cell or change any coordinator state.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tomllib
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP_SITE_PACKAGES = (
    PROJECT_ROOT
    / ".venv"
    / "lib"
    / f"python{sys.version_info.major}.{sys.version_info.minor}"
    / "site-packages"
)
for bootstrap_path in (PROJECT_ROOT / "src", BOOTSTRAP_SITE_PACKAGES):
    if str(bootstrap_path) not in sys.path:
        sys.path.append(str(bootstrap_path))

from fidb_poc.bsim_evidence import (  # noqa: E402
    BSimEvidenceError,
    copy_frozen_project,
    file_identity,
    load_program_inventory,
    profile_signature_directory,
    project_tree_snapshot,
    reconcile_profile,
    semantic_profile_summary,
    sha256_file,
    write_json_atomic,
)
from fidb_poc.bsim_runtime import (  # noqa: E402
    BSimRuntimeError,
    minimal_capture_environment,
    validate_sealed_runtime_profile,
)

PLAN_SCHEMA = "fidb-bsim-repeatability-experiment-plan/v1"
TRIAL_SCHEMA = "fidb-bsim-repeatability-trial/v1"
SUMMARY_SCHEMA = "fidb-bsim-repeatability-summary/v1"
DEFAULT_TRIALS_PER_ARM = 5
DEFAULT_SEED = "openssl-bsim-fixed-project-v35-v36-2026-11-14"


def _capture_support_module():
    path = PROJECT_ROOT / "scripts/capture_bsim_project.py"
    spec = importlib.util.spec_from_file_location("_fidb_bsim_capture_support", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"capture support module is unavailable: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_run_logged = _capture_support_module()._run_logged


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimEvidenceError(f"{label} is unreadable: {path}") from error
    if not isinstance(value, dict):
        raise BSimEvidenceError(f"{label} is not a JSON object: {path}")
    return value


def _load_profile_plan(
    path: Path, *, ghidra_root_override: Path | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        plan = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BSimEvidenceError(f"profile plan is unreadable: {path}") from error
    if plan.get("schema_version") != "fidb-bsim-backfill-plan/v2":
        raise BSimEvidenceError("repeatability experiment requires a v2 BSim plan")
    profile = plan.get("profile")
    if not isinstance(profile, dict):
        raise BSimEvidenceError("profile plan lacks its BSim profile")
    profile = dict(profile)
    plan["profile"] = profile
    if ghidra_root_override is not None:
        override = ghidra_root_override.expanduser()
        if not override.is_absolute():
            raise BSimEvidenceError("Ghidra root override must be absolute")
        override = override.resolve()
        if override.is_symlink() or not override.is_dir():
            raise BSimEvidenceError("Ghidra root override is unavailable or unsafe")
        profile["ghidra_runtime_root"] = str(override)
        profile["ghidra_execution_root"] = str(override)
    try:
        runtime = validate_sealed_runtime_profile(
            profile,
            PROJECT_ROOT,
            require_current_python=True,
            require_isolated_python=True,
        )
    except BSimRuntimeError as error:
        raise BSimEvidenceError(str(error)) from error
    if runtime is None:
        raise BSimEvidenceError("repeatability experiment requires a sealed runtime")
    return plan, runtime


def require_read_only_runtime(profile: Mapping[str, Any]) -> None:
    """Require the execution tree to be mounted read-only for each trial."""

    root = Path(str(profile["ghidra_execution_root"])).resolve()
    if os.statvfs(root).f_flag & os.ST_RDONLY == 0:
        raise BSimEvidenceError(
            "repeatability trial requires a read-only Ghidra execution mount"
        )


def build_schedule(
    arm_ids: list[str], *, trials_per_arm: int, seed: str
) -> list[dict[str, object]]:
    """Return deterministic randomized complete blocks with one trial per arm."""

    if len(arm_ids) < 2 or len(set(arm_ids)) != len(arm_ids):
        raise ValueError("experiment requires at least two distinct arms")
    if trials_per_arm < 1:
        raise ValueError("trials_per_arm must be positive")
    generator = random.Random(seed)
    rows: list[dict[str, object]] = []
    ordinal = 0
    for block in range(1, trials_per_arm + 1):
        block_arms = list(arm_ids)
        generator.shuffle(block_arms)
        for position, arm_id in enumerate(block_arms, start=1):
            ordinal += 1
            rows.append(
                {
                    "ordinal": ordinal,
                    "trial_id": f"trial-{ordinal:02d}-{arm_id}",
                    "block": block,
                    "position_within_block": position,
                    "arm_id": arm_id,
                }
            )
    return rows


def _explicit_omissions(reconciliation: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    programs = reconciliation.get("programs")
    if not isinstance(programs, list):
        raise BSimEvidenceError("reconciliation lacks Programs")
    for program in programs:
        if not isinstance(program, Mapping):
            raise BSimEvidenceError("reconciliation Program is malformed")
        omissions = program.get("explicit_function_omissions")
        if not isinstance(omissions, list):
            raise BSimEvidenceError("reconciliation Program omissions are malformed")
        for omission in omissions:
            if not isinstance(omission, Mapping):
                raise BSimEvidenceError("function omission is malformed")
            rows.append(
                {
                    "program": str(program.get("name")),
                    "domain_path": str(program.get("domain_path")),
                    "executable_md5": str(program.get("executable_md5")),
                    "name": str(omission.get("name")),
                    "address": str(omission.get("address")),
                }
            )
    return sorted(
        rows,
        key=lambda row: (
            row["domain_path"],
            row["executable_md5"],
            row["address"],
            row["name"],
        ),
    )


def _observation(
    normalized: Mapping[str, Any], reconciliation: Mapping[str, Any]
) -> dict[str, Any]:
    omissions = _explicit_omissions(reconciliation)
    omission_payload = json.dumps(
        omissions, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return {
        "semantic_sha256": str(normalized["semantic_sha256"]),
        "program_count": int(normalized["program_count"]),
        "signature_count": int(normalized["signature_count"]),
        "unique_vector_count": int(normalized["unique_vector_count"]),
        "omitted_function_count": int(normalized["omitted_function_count"]),
        "reconciliation_sha256": str(reconciliation["reconciliation_sha256"]),
        "explicit_omissions_sha256": hashlib.sha256(omission_payload).hexdigest(),
        "explicit_omissions": omissions,
    }


def _semantic_identity(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Return the function/vector identity without raw reconciliation bytes."""

    return {
        key: value
        for key, value in observation.items()
        if key != "reconciliation_sha256"
    }


def _arm_from_capture(
    arm_id: str,
    capture_root: Path,
    profile: Mapping[str, Any],
    experiment_root: Path,
) -> dict[str, Any]:
    capture_root = capture_root.resolve()
    capture_result_path = capture_root / "capture-result.json"
    capture = _load_json(capture_result_path, f"{arm_id} capture result")
    generation = capture.get("generation")
    if not isinstance(generation, Mapping):
        raise BSimEvidenceError(f"{arm_id} capture lacks generation evidence")
    command = generation.get("command")
    if not isinstance(command, list) or len(command) < 3:
        raise BSimEvidenceError(f"{arm_id} capture generation command is malformed")
    project_url = str(command[2])
    prefix = "ghidra:"
    if not project_url.startswith(prefix):
        raise BSimEvidenceError(f"{arm_id} capture project URL is malformed")
    project_path = Path(project_url.removeprefix(prefix)).resolve()
    project_name = project_path.name
    project_parent = project_path.parent
    expected_parent = (capture_root / "work/project").resolve()
    if project_parent != expected_parent:
        raise BSimEvidenceError(f"{arm_id} capture points outside its project root")
    source_snapshot = project_tree_snapshot(project_parent, project_name)

    inventory_path = capture_root / "evidence/program-inventory.json"
    inventory = load_program_inventory(inventory_path)
    signatures = capture_root / "work/signatures"
    normalized = profile_signature_directory(
        signatures,
        expected_layout=int(profile["xml_layout_version"]),
        expected_major=int(profile["decompiler_signature_major"]),
        expected_minor=int(profile["decompiler_signature_minor"]),
        expected_settings=str(profile["settings"]),
    )
    reconciliation = reconcile_profile(normalized, inventory)
    baseline_root = experiment_root / "baselines" / arm_id
    baseline_root.mkdir(parents=True, exist_ok=False)
    summary_path = baseline_root / "semantic-summary.json"
    reconciliation_path = baseline_root / "reconciliation.json"
    write_json_atomic(summary_path, semantic_profile_summary(normalized))
    write_json_atomic(reconciliation_path, reconciliation)
    return {
        "arm_id": arm_id,
        "capture_root": str(capture_root),
        "capture_result": file_identity(capture_result_path),
        "source_project_parent": str(project_parent),
        "project_name": project_name,
        "source_project": source_snapshot,
        "program_inventory": file_identity(inventory_path),
        "baseline_semantic_summary": file_identity(summary_path),
        "baseline_reconciliation": file_identity(reconciliation_path),
        "baseline_observation": _observation(normalized, reconciliation),
    }


def _git_identity() -> dict[str, str]:
    def git(*arguments: str) -> str:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=PROJECT_ROOT,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return completed.stdout.strip()

    return {
        "commit": git("rev-parse", "HEAD"),
        "src_tree": git("rev-parse", "HEAD:src"),
    }


def prepare_experiment(arguments: argparse.Namespace) -> int:
    output = arguments.output.expanduser().resolve()
    if output.exists():
        raise BSimEvidenceError(f"experiment output already exists: {output}")
    output.mkdir(parents=True)
    profile_plan_path = arguments.profile_plan.expanduser().resolve()
    ghidra_root_override = arguments.ghidra_root_override
    profile_plan, runtime = _load_profile_plan(
        profile_plan_path, ghidra_root_override=ghidra_root_override
    )
    profile = profile_plan["profile"]
    assert isinstance(profile, dict)
    arms = [
        _arm_from_capture("v35", arguments.v35_capture, profile, output),
        _arm_from_capture("v36", arguments.v36_capture, profile, output),
    ]
    schedule = build_schedule(
        [str(arm["arm_id"]) for arm in arms],
        trials_per_arm=arguments.trials_per_arm,
        seed=arguments.seed,
    )
    plan = {
        "schema_version": PLAN_SCHEMA,
        "status": "prepared",
        "created_at": datetime.now(UTC).isoformat(),
        "purpose": (
            "Separate frozen analysed-project state from BSim signature-generation "
            "repeatability before changing omission authority or resuming production."
        ),
        "profile_plan": file_identity(profile_plan_path),
        "runtime_override": (
            str(ghidra_root_override.expanduser().resolve())
            if ghidra_root_override is not None
            else None
        ),
        "runtime": runtime,
        "source_git": _git_identity(),
        "code_identity": {
            "runner": file_identity(Path(__file__).resolve()),
            "capture_support": file_identity(
                PROJECT_ROOT / "scripts/capture_bsim_project.py"
            ),
            "evidence_module": file_identity(
                PROJECT_ROOT / "src/fidb_poc/bsim_evidence.py"
            ),
            "runtime_module": file_identity(
                PROJECT_ROOT / "src/fidb_poc/bsim_runtime.py"
            ),
        },
        "design": {
            "type": "randomized-complete-block-fixed-project-repeatability-screen",
            "seed": arguments.seed,
            "blocks": arguments.trials_per_arm,
            "trials_per_arm": arguments.trials_per_arm,
            "total_trials": len(schedule),
            "active_processor_count": arguments.active_processor_count,
            "ghidra_thread_pool_size": arguments.ghidra_thread_pool_size,
            "decision_rule": (
                "Compare exact per-function observations within each frozen-project "
                "arm and against its retained baseline; do not select a passing repeat "
                "for production and do not change omission authority from this screen."
            ),
        },
        "arms": arms,
        "schedule": schedule,
    }
    write_json_atomic(output / "experiment-plan.json", plan)
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


def _load_experiment_plan(path: Path) -> dict[str, Any]:
    plan = _load_json(path, "experiment plan")
    if plan.get("schema_version") != PLAN_SCHEMA:
        raise BSimEvidenceError("unsupported experiment-plan schema")
    return plan


def run_trial(arguments: argparse.Namespace) -> int:
    plan_path = arguments.experiment_plan.expanduser().resolve()
    plan = _load_experiment_plan(plan_path)
    matches = [
        row
        for row in plan.get("schedule", [])
        if row.get("trial_id") == arguments.trial_id
    ]
    if len(matches) != 1:
        raise BSimEvidenceError("trial ID is not an exact schedule member")
    schedule_row = matches[0]
    arm_id = str(schedule_row["arm_id"])
    arms = [row for row in plan.get("arms", []) if row.get("arm_id") == arm_id]
    if len(arms) != 1:
        raise BSimEvidenceError("trial arm is not an exact experiment member")
    arm = arms[0]
    output_root = plan_path.parent / "trials" / arguments.trial_id
    if output_root.exists():
        raise BSimEvidenceError(f"trial output already exists: {output_root}")
    output_root.mkdir(parents=True)
    result_path = output_root / "trial-result.json"
    result: dict[str, Any] = {
        "schema_version": TRIAL_SCHEMA,
        "status": "failed",
        "created_at": datetime.now(UTC).isoformat(),
        "experiment_plan": file_identity(plan_path),
        "schedule": schedule_row,
        "arm_id": arm_id,
    }
    try:
        profile_plan_path = Path(str(plan["profile_plan"]["path"]))
        runtime_override_value = plan.get("runtime_override")
        runtime_override = (
            Path(runtime_override_value)
            if isinstance(runtime_override_value, str)
            else None
        )
        profile_plan, runtime = _load_profile_plan(
            profile_plan_path, ghidra_root_override=runtime_override
        )
        if runtime != plan.get("runtime"):
            raise BSimEvidenceError("sealed runtime differs from experiment plan")
        profile = profile_plan["profile"]
        assert isinstance(profile, dict)
        require_read_only_runtime(profile)
        source_parent = Path(str(arm["source_project_parent"]))
        project_name = str(arm["project_name"])
        expected_source = arm["source_project"]
        if project_tree_snapshot(source_parent, project_name) != expected_source:
            raise BSimEvidenceError("frozen source project changed after planning")
        copied_parent = output_root / "work/project"
        source_before, copied_before = copy_frozen_project(
            source_parent, project_name, copied_parent
        )
        result["source_project"] = source_before
        result["copied_project_initial"] = copied_before
        signature_directory = output_root / "work/signatures"
        signature_directory.mkdir(parents=True)
        treatment_profile = dict(profile)
        active_processor_count = int(plan["design"]["active_processor_count"])
        ghidra_thread_pool_size = plan["design"].get("ghidra_thread_pool_size")
        pool_option = (
            f" -Dcpu.core.override={int(ghidra_thread_pool_size)}"
            if ghidra_thread_pool_size is not None
            else ""
        )
        treatment_profile["java_active_processor_count"] = active_processor_count
        treatment_profile["java_tool_options"] = (
            f"-Xms256m -Xmx4g -XX:ActiveProcessorCount={active_processor_count}"
            f"{pool_option}"
        )
        environment = minimal_capture_environment(
            treatment_profile, output_root / "work/ghidra-user"
        )
        result["treatment"] = {
            "active_processor_count": active_processor_count,
            "ghidra_thread_pool_size": ghidra_thread_pool_size,
            "java_tool_options": treatment_profile["java_tool_options"],
            "ghidra_execution_root": profile["ghidra_execution_root"],
            "runtime_mount_read_only": True,
        }
        launcher = Path(str(profile["ghidra_execution_root"])) / "support/bsim"
        command = [
            str(launcher.resolve()),
            "generatesigs",
            "ghidra:" + str((copied_parent / project_name).resolve()),
            str(signature_directory.resolve()),
            "--config",
            str(profile["configuration_name"]),
            "--overwrite",
        ]
        generation = _run_logged(
            command,
            environment=environment,
            log_path=output_root / "logs/generatesigs.log",
            timeout_seconds=arguments.timeout_seconds,
        )
        result["generation"] = generation
        result["copied_project_final"] = project_tree_snapshot(
            copied_parent, project_name
        )
        source_final = project_tree_snapshot(source_parent, project_name)
        result["source_project_final"] = source_final
        if source_final != source_before:
            raise BSimEvidenceError("frozen source project changed during trial")
        post_plan, post_runtime = _load_profile_plan(
            profile_plan_path, ghidra_root_override=runtime_override
        )
        if post_runtime != runtime or post_plan["profile"] != profile:
            raise BSimEvidenceError("sealed runtime changed during trial")
        if generation["returncode"] != 0:
            raise BSimEvidenceError(
                f"official BSim exporter failed with exit {generation['returncode']}"
            )
        inventory_path = Path(str(arm["program_inventory"]["path"]))
        if sha256_file(inventory_path) != arm["program_inventory"]["sha256"]:
            raise BSimEvidenceError("arm Program inventory changed after planning")
        inventory = load_program_inventory(inventory_path)
        normalized = profile_signature_directory(
            signature_directory,
            expected_layout=int(profile["xml_layout_version"]),
            expected_major=int(profile["decompiler_signature_major"]),
            expected_minor=int(profile["decompiler_signature_minor"]),
            expected_settings=str(profile["settings"]),
        )
        reconciliation = reconcile_profile(normalized, inventory)
        semantic_summary_path = output_root / "evidence/semantic-summary.json"
        reconciliation_path = output_root / "evidence/reconciliation.json"
        write_json_atomic(semantic_summary_path, semantic_profile_summary(normalized))
        write_json_atomic(reconciliation_path, reconciliation)
        result["semantic_summary"] = file_identity(semantic_summary_path)
        result["reconciliation"] = file_identity(reconciliation_path)
        result["observation"] = _observation(normalized, reconciliation)
        result["matches_arm_baseline"] = _semantic_identity(
            result["observation"]
        ) == _semantic_identity(arm["baseline_observation"])
        result["status"] = "pass"
        write_json_atomic(result_path, result)
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        write_json_atomic(result_path, result)
        raise
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def summarize_trials(
    plan: Mapping[str, Any], trials: list[Mapping[str, Any]]
) -> dict[str, Any]:
    schedule = plan.get("schedule")
    arms = plan.get("arms")
    if not isinstance(schedule, list) or not isinstance(arms, list):
        raise BSimEvidenceError("experiment plan lacks arms or schedule")
    expected_ids = {str(row["trial_id"]) for row in schedule}
    observed_ids = {str(row.get("schedule", {}).get("trial_id")) for row in trials}
    if observed_ids != expected_ids or len(trials) != len(schedule):
        raise BSimEvidenceError("trial population does not equal the planned schedule")
    arm_summaries = []
    any_variation = False
    all_match = True
    all_pass = True
    all_semantic_fingerprints: set[str] = set()
    for arm in arms:
        arm_id = str(arm["arm_id"])
        rows = [row for row in trials if row.get("arm_id") == arm_id]
        pass_rows = [row for row in rows if row.get("status") == "pass"]
        observations = [row.get("observation") for row in pass_rows]
        fingerprints = {
            json.dumps(_semantic_identity(value), sort_keys=True, separators=(",", ":"))
            for value in observations
        }
        all_semantic_fingerprints.update(fingerprints)
        arm_match = (
            bool(pass_rows)
            and len(pass_rows) == len(rows)
            and all(row.get("matches_arm_baseline") is True for row in pass_rows)
        )
        arm_variation = len(fingerprints) > 1
        arm_pass = len(pass_rows) == len(rows)
        any_variation = any_variation or arm_variation
        all_match = all_match and arm_match
        all_pass = all_pass and arm_pass
        arm_summaries.append(
            {
                "arm_id": arm_id,
                "trials": len(rows),
                "passed": len(pass_rows),
                "failed": len(rows) - len(pass_rows),
                "distinct_observations": len(fingerprints),
                "within_arm_variation": arm_variation,
                "all_match_retained_baseline": arm_match,
                "observations": observations,
            }
        )
    if not all_pass:
        classification = "incomplete-or-failed-trials"
    elif any_variation:
        classification = "within-arm-signature-generation-nonrepeatability"
    elif len(all_semantic_fingerprints) == 1:
        classification = "stable-within-and-between-frozen-project-arms"
    elif all_match:
        classification = "stable-within-arm-and-reproduces-retained-baselines"
    else:
        classification = "stable-within-arm-but-differs-from-retained-baseline"
    return {
        "schema_version": SUMMARY_SCHEMA,
        "status": "complete" if all_pass else "failed",
        "classification": classification,
        "trial_count": len(trials),
        "distinct_cross_arm_semantic_observations": len(all_semantic_fingerprints),
        "arms": arm_summaries,
        "decision": (
            "This screen may localize variation but does not authorize selecting a "
            "passing repeat, increasing omission limits, or publishing production cells."
        ),
    }


def summarize_experiment(arguments: argparse.Namespace) -> int:
    plan_path = arguments.experiment_plan.expanduser().resolve()
    plan = _load_experiment_plan(plan_path)
    trials = []
    for row in plan["schedule"]:
        trial_path = plan_path.parent / "trials" / row["trial_id"] / "trial-result.json"
        trials.append(_load_json(trial_path, str(row["trial_id"])))
    summary = summarize_trials(plan, trials)
    summary["created_at"] = datetime.now(UTC).isoformat()
    summary["experiment_plan"] = file_identity(plan_path)
    output = plan_path.parent / "experiment-summary.json"
    if output.exists():
        raise BSimEvidenceError(f"experiment summary already exists: {output}")
    write_json_atomic(output, summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--profile-plan", required=True, type=Path)
    prepare.add_argument("--v35-capture", required=True, type=Path)
    prepare.add_argument("--v36-capture", required=True, type=Path)
    prepare.add_argument("--output", required=True, type=Path)
    prepare.add_argument("--ghidra-root-override", type=Path)
    prepare.add_argument("--active-processor-count", type=int, default=4)
    prepare.add_argument("--ghidra-thread-pool-size", type=int)
    prepare.add_argument("--trials-per-arm", type=int, default=DEFAULT_TRIALS_PER_ARM)
    prepare.add_argument("--seed", default=DEFAULT_SEED)
    prepare.set_defaults(function=prepare_experiment)

    trial = subparsers.add_parser("trial")
    trial.add_argument("--experiment-plan", required=True, type=Path)
    trial.add_argument("--trial-id", required=True)
    trial.add_argument("--timeout-seconds", type=int, default=3600)
    trial.set_defaults(function=run_trial)

    summarize = subparsers.add_parser("summarize")
    summarize.add_argument("--experiment-plan", required=True, type=Path)
    summarize.set_defaults(function=summarize_experiment)

    arguments = parser.parse_args()
    if getattr(arguments, "trials_per_arm", 1) < 1:
        raise BSimEvidenceError("--trials-per-arm must be positive")
    if not 1 <= getattr(arguments, "active_processor_count", 1) <= 32:
        raise BSimEvidenceError("--active-processor-count must be in 1..32")
    thread_pool_size = getattr(arguments, "ghidra_thread_pool_size", None)
    if thread_pool_size is not None and not 1 <= thread_pool_size <= 32:
        raise BSimEvidenceError("--ghidra-thread-pool-size must be in 1..32")
    if getattr(arguments, "timeout_seconds", 1) < 1:
        raise BSimEvidenceError("--timeout-seconds must be positive")
    return int(arguments.function(arguments))


if __name__ == "__main__":
    raise SystemExit(main())
