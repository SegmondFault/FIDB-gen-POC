#!/usr/bin/env python3
"""Content-address and preserve a superseded generated BSim closed set."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "fidb-bsim-generated-authority-archive/v1"


class GeneratedAuthorityArchiveError(ValueError):
    """The requested generated authority cannot be archived safely."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_create_only(path: Path, document: dict[str, Any]) -> None:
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
            raise GeneratedAuthorityArchiveError(
                f"archive receipt already exists: {path}"
            ) from error
    finally:
        temporary.unlink(missing_ok=True)


def archive(
    *,
    project_root: Path,
    archive_root: Path,
    authorities: list[Path],
    reason: str,
    execute: bool,
) -> dict[str, Any]:
    root = project_root.resolve()
    archive_root = archive_root.resolve()
    try:
        archive_root.relative_to(root)
    except ValueError as error:
        raise GeneratedAuthorityArchiveError(
            "archive root escapes the project"
        ) from error
    if not execute:
        raise GeneratedAuthorityArchiveError("refusing archive without --execute")
    if len(reason) < 8 or len(reason) > 500 or any(ord(char) < 32 for char in reason):
        raise GeneratedAuthorityArchiveError("archive reason is not bounded text")
    if not authorities or len(authorities) != len(set(authorities)):
        raise GeneratedAuthorityArchiveError("authority paths are empty or repeated")

    references = []
    resolved: list[Path] = []
    for candidate in authorities:
        path = candidate.resolve()
        try:
            relative = path.relative_to(root)
        except ValueError as error:
            raise GeneratedAuthorityArchiveError(
                "generated authority escapes the project"
            ) from error
        if candidate.is_symlink() or not candidate.is_file():
            raise GeneratedAuthorityArchiveError(
                f"generated authority is unavailable: {candidate}"
            )
        resolved.append(path)
        references.append(
            {
                "path": relative.as_posix(),
                "bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )
    authority_id = hashlib.sha256(
        json.dumps(references, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()
    destination_root = archive_root / authority_id
    if destination_root.exists() or destination_root.is_symlink():
        raise GeneratedAuthorityArchiveError("content-addressed archive already exists")
    destination_root.mkdir(parents=True)
    destinations: list[Path] = []
    try:
        for source, reference in zip(resolved, references, strict=True):
            destination = destination_root / "files" / str(reference["path"])
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, destination)
            if (
                destination.stat().st_size != reference["bytes"]
                or _sha256_file(destination) != reference["sha256"]
            ):
                raise GeneratedAuthorityArchiveError("archived authority bytes changed")
            destinations.append(destination)
        document = {
            "schema_version": SCHEMA,
            "authority_id": authority_id,
            "archived_at": datetime.now(UTC).isoformat(),
            "reason": reason,
            "files": references,
        }
        _write_create_only(destination_root / "receipt.json", document)
        for source in resolved:
            source.unlink()
    except BaseException:
        if all(source.exists() for source in resolved):
            for destination in reversed(destinations):
                destination.unlink(missing_ok=True)
            (destination_root / "receipt.json").unlink(missing_ok=True)
        raise
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--archive-root", type=Path, required=True)
    parser.add_argument("--authority", type=Path, action="append", required=True)
    parser.add_argument("--reason", required=True)
    parser.add_argument("--execute", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        result = archive(
            project_root=arguments.project_root,
            archive_root=arguments.archive_root,
            authorities=arguments.authority,
            reason=arguments.reason,
            execute=arguments.execute,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
