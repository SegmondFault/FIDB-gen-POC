#!/usr/bin/env python3
"""Preserve an init-only BSim qualification ledger before authority replacement."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fidb_poc.bsim_c10_work import ledger_status, status_sha256  # noqa: E402

SCHEMA = "fidb-bsim-empty-qualification-archive/v1"
_SAFE_REASON = re.compile(r"[^\x00-\x1f\x7f]{8,500}\Z")


class EmptyQualificationArchiveError(ValueError):
    """The ledger is not an exact, evidence-free initialization."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _inside(root: Path, path: Path, label: str) -> Path:
    path = path.resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise EmptyQualificationArchiveError(f"{label} escapes the project") from error
    return path


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EmptyQualificationArchiveError(f"{label} is not an object")
    return value


def _validate_empty(status: Mapping[str, Any]) -> None:
    campaign = _mapping(status.get("campaign"), "ledger campaign")
    chunks = _mapping(status.get("chunks"), "ledger chunks")
    jobs = _mapping(status.get("jobs"), "ledger jobs")
    qualifications = status.get("qualifications")
    if (
        campaign.get("state") != "disarmed"
        or campaign.get("preflight_receipt_sha256") is not None
        or campaign.get("armed_at") is not None
        or campaign.get("blocked_at") is not None
        or campaign.get("completed_at") is not None
        or set(chunks) != {"planned"}
        or chunks.get("planned") != campaign.get("expected_chunks")
        or set(jobs) != {"planned"}
        or jobs.get("planned") != campaign.get("expected_jobs")
        or status.get("running_chunks") != []
        or not isinstance(qualifications, list)
        or len(qualifications) != campaign.get("expected_libraries")
        or any(
            not isinstance(row, Mapping)
            or row.get("state") != "pending"
            or row.get("receipt_sha256") is not None
            or row.get("qualified_at") is not None
            for row in qualifications
        )
        or status.get("vectors") != {"mappings": 0, "occurrences": 0}
        or status.get("events") != 1
    ):
        raise EmptyQualificationArchiveError(
            "qualification ledger is not an exact init-only state"
        )


def _write_create_only(path: Path, document: Mapping[str, Any]) -> None:
    body = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".part", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise EmptyQualificationArchiveError(
                f"archive receipt already exists: {path}"
            ) from error
    finally:
        temporary.unlink(missing_ok=True)


def archive(
    *, project_root: Path, ledger: Path, archive_root: Path, reason: str, execute: bool
) -> dict[str, Any]:
    root = project_root.resolve()
    ledger = _inside(root, ledger, "qualification ledger")
    archive_root = _inside(root, archive_root, "archive root")
    if not execute:
        raise EmptyQualificationArchiveError("refusing archive without --execute")
    if _SAFE_REASON.fullmatch(reason) is None:
        raise EmptyQualificationArchiveError("archive reason is not bounded text")
    if ledger.is_symlink() or not ledger.is_file():
        raise EmptyQualificationArchiveError("qualification ledger is unavailable")
    for suffix in ("-wal", "-shm"):
        if Path(f"{ledger}{suffix}").exists():
            raise EmptyQualificationArchiveError(
                "qualification ledger has live sidecars"
            )

    status = ledger_status(ledger)
    _validate_empty(status)
    digest = _sha256_file(ledger)
    size = ledger.stat().st_size
    archive_root.mkdir(parents=True, exist_ok=True)
    destination = archive_root / f"{digest}.sqlite3"
    receipt = archive_root / f"{digest}.json"
    if destination.exists() or receipt.exists():
        raise EmptyQualificationArchiveError("content-addressed archive already exists")

    os.link(ledger, destination)
    try:
        if _sha256_file(destination) != digest or destination.stat().st_size != size:
            raise EmptyQualificationArchiveError("archived ledger bytes changed")
        document = {
            "schema_version": SCHEMA,
            "archived_at": datetime.now(UTC).isoformat(),
            "reason": reason,
            "source_path": ledger.relative_to(root).as_posix(),
            "archive_path": destination.relative_to(root).as_posix(),
            "bytes": size,
            "sha256": digest,
            "ledger_status_sha256": status_sha256(dict(status)),
            "campaign": dict(_mapping(status.get("campaign"), "ledger campaign")),
        }
        _write_create_only(receipt, document)
        ledger.unlink()
    except BaseException:
        if ledger.exists():
            destination.unlink(missing_ok=True)
            receipt.unlink(missing_ok=True)
        raise
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--archive-root", type=Path, required=True)
    parser.add_argument("--reason", required=True)
    parser.add_argument("--execute", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        document = archive(
            project_root=arguments.project_root,
            ledger=arguments.ledger,
            archive_root=arguments.archive_root,
            reason=arguments.reason,
            execute=arguments.execute,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
