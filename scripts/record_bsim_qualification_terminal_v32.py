#!/usr/bin/env python3
"""Record durable terminal evidence for the v32 BSim qualification service."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN_ID = "c10-bsim-fresh-sealed-generation-v32"
PLAN_PATH = PROJECT_ROOT / "bsim/backfill-c10-fresh-v32.toml"
RUNTIME_ROOT = PROJECT_ROOT / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v32"
MANIFEST_PATH = RUNTIME_ROOT / "materialized-plan.json"
REPORT_ROOT = PROJECT_ROOT / "var/fidb-bsim/scheduled-c10-20261112-v32"
PROGRESS_ROOT = REPORT_ROOT / "supervisor-progress"
RUNTIME_EVIDENCE_PATH = (
    RUNTIME_ROOT / "qualification-worker-runtime/runtime-evidence.json"
)
OUTPUT_PATH = RUNTIME_ROOT / "qualification-terminal-evidence.json"
UNIT = "fidb-bsim-qualification-v32.service"
REVIEWED_UNIT_FRAGMENT = PROJECT_ROOT / "operations" / UNIT
UNIT_FRAGMENT = Path("/home/grayadmin/.config/systemd/user") / UNIT
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
SCHEMA = "fidb-bsim-qualification-terminal-evidence/v1"
DOMAIN = "fidb-bsim-qualification-terminal-evidence-v1"
RUNTIME_SCHEMA = "fidb-bsim-worker-runtime/v1"
SANDBOX_SCHEMA = "fidb-bsim-qualification-systemd-sandbox/v1"
PROGRESS_SCHEMA = "fidb-bsim-c10-supervisor-progress/v1"
QUALIFICATION_CANARIES = 1
QUALIFICATION_PRODUCTION_CHUNKS = 1
QUALIFICATION_JOBS = 222
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class QualificationTerminalEvidenceError(ValueError):
    """The qualification terminal recorder left its reviewed boundary."""


def _canonical_sha256(value: object) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _reject_symlink_components(path: Path, label: str) -> None:
    if not path.is_absolute():
        raise QualificationTerminalEvidenceError(f"{label} is not absolute")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise QualificationTerminalEvidenceError(
                f"{label} traverses a symlink: {current}"
            )


def _stable_reference(
    path: Path, *, relative_to: Path | None
) -> dict[str, object] | None:
    _reject_symlink_components(path, f"evidence file {path}")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            return None
        digest = hashlib.sha256()
        size = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError:
        return None

    def identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )

    if (
        identity(before) != identity(after)
        or identity(after) != identity(current)
        or size != after.st_size
    ):
        return None
    resolved = path.resolve()
    spelling = str(resolved)
    if relative_to is not None:
        try:
            spelling = resolved.relative_to(relative_to.resolve()).as_posix()
        except ValueError:
            return None
    return {"path": spelling, "bytes": size, "sha256": digest.hexdigest()}


def _load_json(path: Path) -> Mapping[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_create_only_atomic(path: Path, document: dict[str, Any]) -> None:
    _reject_symlink_components(path, "qualification terminal evidence")
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise QualificationTerminalEvidenceError(
            "qualification evidence directory is unavailable"
        )
    body = (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".qualification-terminal-evidence.", suffix=".part", dir=parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError as error:
            raise QualificationTerminalEvidenceError(
                "refusing to replace existing qualification terminal evidence"
            ) from error
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--progress-root", type=Path, required=True)
    parser.add_argument("--runtime-evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--unit", required=True)
    parser.add_argument("--unit-fragment", type=Path, required=True)
    return parser


def _exact_path(candidate: Path, expected: Path, label: str) -> Path:
    if not candidate.is_absolute() or candidate != expected:
        raise QualificationTerminalEvidenceError(
            f"{label} differs from the v32 authority"
        )
    _reject_symlink_components(candidate, label)
    return candidate


def _authority_binding(
    reference: Mapping[str, object] | None,
) -> dict[str, object] | None:
    if reference is None:
        return None
    return {"path": reference.get("path"), "sha256": reference.get("sha256")}


def _progress_is_complete(
    progress: Mapping[str, Any],
    *,
    plan: Mapping[str, object],
    manifest: Mapping[str, object],
) -> bool:
    if (
        progress.get("schema_version") != PROGRESS_SCHEMA
        or progress.get("event") != "canaries-complete"
        or progress.get("campaign_id") != CAMPAIGN_ID
        or progress.get("campaign_state") != "disarmed"
        or progress.get("plan") != plan
        or progress.get("manifest") != manifest
    ):
        return False
    ledger = progress.get("ledger_status")
    snapshot = ledger.get("snapshot") if isinstance(ledger, Mapping) else None
    if not isinstance(snapshot, Mapping):
        return False
    campaign = snapshot.get("campaign")
    chunks = snapshot.get("chunks")
    jobs = snapshot.get("jobs")
    next_chunk = snapshot.get("next_chunk")
    qualifications = snapshot.get("qualifications")
    if (
        not isinstance(campaign, Mapping)
        or campaign.get("campaign_id") != CAMPAIGN_ID
        or campaign.get("state") != "disarmed"
        or campaign.get("plan_sha256") != plan.get("sha256")
        or campaign.get("manifest_sha256") != manifest.get("sha256")
        or not isinstance(chunks, Mapping)
        or chunks.get("complete") != QUALIFICATION_CANARIES
        or chunks.get("planned") != QUALIFICATION_PRODUCTION_CHUNKS
        or set(chunks) != {"complete", "planned"}
        or not isinstance(jobs, Mapping)
        or jobs.get("complete") != QUALIFICATION_CANARIES
        or jobs.get("planned") != QUALIFICATION_JOBS - QUALIFICATION_CANARIES
        or set(jobs) != {"complete", "planned"}
        or not isinstance(next_chunk, Mapping)
        or next_chunk.get("chunk_id") != "qualification-production-01-openssl"
        or next_chunk.get("kind") != "production"
        or next_chunk.get("library_id") != "openssl"
        or next_chunk.get("state") != "planned"
        or not isinstance(qualifications, list)
        or len(qualifications) != QUALIFICATION_CANARIES
        or any(
            not isinstance(row, Mapping)
            or row.get("state") != "qualified"
            or not isinstance(row.get("receipt_sha256"), str)
            or _SHA256.fullmatch(str(row.get("receipt_sha256"))) is None
            for row in qualifications
        )
        or snapshot.get("running_chunks") != []
    ):
        return False
    return True


def record(argv: list[str] | None = None) -> dict[str, Any]:
    arguments = _parser().parse_args(argv)
    root = _exact_path(arguments.project_root, PROJECT_ROOT, "project root")
    plan_path = _exact_path(arguments.plan, PLAN_PATH, "generated plan")
    manifest_path = _exact_path(
        arguments.manifest, MANIFEST_PATH, "materialized manifest"
    )
    progress_root = _exact_path(
        arguments.progress_root, PROGRESS_ROOT, "supervisor progress root"
    )
    runtime_path = _exact_path(
        arguments.runtime_evidence,
        RUNTIME_EVIDENCE_PATH,
        "qualification runtime evidence",
    )
    output = _exact_path(arguments.output, OUTPUT_PATH, "terminal evidence output")
    installed_path = _exact_path(
        arguments.unit_fragment, UNIT_FRAGMENT, "installed unit fragment"
    )
    if arguments.unit != UNIT:
        raise QualificationTerminalEvidenceError(
            "systemd unit differs from the v32 authority"
        )
    if root.is_symlink() or not root.is_dir():
        raise QualificationTerminalEvidenceError(
            "project root is unavailable or unsafe"
        )

    service_result = os.environ.get("SERVICE_RESULT", "")
    exit_code = os.environ.get("EXIT_CODE", "")
    exit_status = os.environ.get("EXIT_STATUS", "")
    invocation_id = os.environ.get("INVOCATION_ID", "")
    failures: list[str] = []
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        failures.append("python-isolation")
    if service_result != "success":
        failures.append("service-result")
    if exit_code != "exited":
        failures.append("exit-code")
    if exit_status != "0":
        failures.append("exit-status")
    if _INVOCATION_ID.fullmatch(invocation_id) is None:
        failures.append("invocation-id")

    plan_reference = _stable_reference(plan_path, relative_to=root)
    manifest_reference = _stable_reference(manifest_path, relative_to=root)
    plan_binding = _authority_binding(plan_reference)
    manifest_binding = _authority_binding(manifest_reference)
    recorder_reference = _stable_reference(Path(__file__).resolve(), relative_to=root)
    reviewed_reference = _stable_reference(REVIEWED_UNIT_FRAGMENT, relative_to=root)
    installed_reference = _stable_reference(installed_path, relative_to=None)
    runtime_reference = _stable_reference(runtime_path, relative_to=root)
    plan_document: Mapping[str, Any] | None = None
    if plan_reference is None:
        failures.append("plan")
    else:
        try:
            value = tomllib.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            value = None
        if not isinstance(value, dict) or value.get("id") != CAMPAIGN_ID:
            failures.append("plan")
        else:
            plan_document = value
    qualification = (
        plan_document.get("qualification_execution")
        if isinstance(plan_document, Mapping)
        else None
    )
    if not isinstance(qualification, Mapping):
        failures.append("qualification-authority")
    else:
        expected_recorder_digest = qualification.get(
            "qualification_terminal_recorder_sha256"
        )
        expected_service_digest = qualification.get(
            "qualification_service_template_sha256"
        )
        if (
            qualification.get("qualification_terminal_recorder")
            != "scripts/record_bsim_qualification_terminal_v32.py"
            or recorder_reference is None
            or recorder_reference.get("sha256") != expected_recorder_digest
        ):
            failures.append("recorder")
        if (
            qualification.get("qualification_service_template")
            != "operations/fidb-bsim-qualification-v32.service"
            or qualification.get("qualification_systemd_unit") != UNIT
            or reviewed_reference is None
            or installed_reference is None
            or reviewed_reference.get("sha256") != expected_service_digest
            or installed_reference.get("sha256") != expected_service_digest
            or reviewed_reference.get("bytes") != installed_reference.get("bytes")
        ):
            failures.append("unit-fragment")
        elif REVIEWED_UNIT_FRAGMENT.read_bytes() != installed_path.read_bytes():
            failures.append("unit-fragment")

    manifest_document = _load_json(manifest_path)
    if (
        manifest_reference is None
        or manifest_document is None
        or manifest_document.get("schema_version")
        != "fidb-bsim-c10-materialized-work-plan/v1"
        or manifest_document.get("campaign_id") != CAMPAIGN_ID
        or manifest_document.get("state") != "materialized-disarmed"
        or manifest_document.get("plan") != plan_binding
    ):
        failures.append("manifest")

    runtime_document = _load_json(runtime_path)
    runtime_sandbox = (
        runtime_document.get("sandbox")
        if isinstance(runtime_document, Mapping)
        else None
    )
    if (
        runtime_reference is None
        or runtime_document is None
        or runtime_document.get("schema_version") != RUNTIME_SCHEMA
        or runtime_document.get("status") != "pass"
        or runtime_document.get("unit") != UNIT
        or runtime_document.get("invocation_id") != invocation_id
        or not isinstance(runtime_sandbox, Mapping)
        or runtime_sandbox.get("schema_version") != SANDBOX_SCHEMA
        or runtime_sandbox.get("status") != "pass"
        or runtime_sandbox.get("unit") != UNIT
        or runtime_sandbox.get("invocation_id") != invocation_id
        or runtime_sandbox.get("plan") != plan_reference
        or runtime_sandbox.get("manifest") != manifest_reference
        or runtime_sandbox.get("reviewed_fragment") != reviewed_reference
        or runtime_sandbox.get("fragment") != installed_reference
    ):
        failures.append("runtime-evidence")

    progress_reference: dict[str, object] | None = None
    progress_document: Mapping[str, Any] | None = None
    if progress_root.is_dir() and not progress_root.is_symlink():
        candidates = sorted(progress_root.glob("*-canaries-complete.json"))
        if len(candidates) == 1:
            progress_reference = _stable_reference(candidates[0], relative_to=root)
            progress_document = _load_json(candidates[0])
    if (
        progress_reference is None
        or progress_document is None
        or plan_binding is None
        or manifest_binding is None
        or not _progress_is_complete(
            progress_document,
            plan=plan_binding,
            manifest=manifest_binding,
        )
    ):
        failures.append("canaries-complete-progress")

    core: dict[str, Any] = {
        "schema_version": SCHEMA,
        "status": "pass" if not failures else "fail",
        "recorded_at": datetime.now(UTC).isoformat(),
        "systemd_unit": UNIT,
        "invocation_id": invocation_id,
        "service_result": service_result,
        "exit_code": exit_code,
        "exit_status": exit_status,
        "plan": plan_reference,
        "manifest": manifest_reference,
        "qualification_runtime_evidence": runtime_reference,
        "canaries_complete_progress": progress_reference,
        "recorder": recorder_reference,
        "reviewed_unit_fragment": reviewed_reference,
        "unit_fragment": installed_reference,
        "failures": failures,
    }
    document = {
        **core,
        "evidence_id": _canonical_sha256({"domain": DOMAIN, "evidence": core}),
    }
    _write_create_only_atomic(output, document)
    return document


def main(argv: list[str] | None = None) -> int:
    try:
        document = record(argv)
    except (OSError, QualificationTerminalEvidenceError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(document, indent=2, sort_keys=True))
    # Retain a non-pass tuple without replacing the main service result.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
