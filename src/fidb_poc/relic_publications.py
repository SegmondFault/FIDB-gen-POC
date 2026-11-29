"""Track RELIC publication receipts without modifying FIDB execution ledgers.

The local database is an operational sidecar.  It records what this checkout
attempted to publish and what RELIC subsequently admitted; it is not evidence
that an object exists on every RELIC server and it never suppresses a future
submission automatically.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Iterable, Mapping
import uuid

SCHEMA_VERSION = 1
STORE_PROTOCOL = "relic-publication-store-v1"
STATES = ("staged", "admitted", "rejected", "revoked")
DEFAULT_DATABASE = Path("var/relic-publications.sqlite3")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_OBJECT_TYPE = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


class RelicPublicationError(ValueError):
    """Raised when local publication state is invalid or inconsistent."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_database_path(path: Path) -> Path:
    database = path.expanduser().resolve(strict=False)
    if path.is_symlink() or (database.exists() and database.is_symlink()):
        raise RelicPublicationError("publication database cannot be a symlink")
    database.parent.mkdir(parents=True, exist_ok=True)
    if not database.parent.is_dir():
        raise RelicPublicationError("publication database parent is not a directory")
    return database


def _connect(path: Path) -> sqlite3.Connection:
    database = _validate_database_path(path)
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = FULL")
    return connection


def initialise_database(path: Path = DEFAULT_DATABASE) -> Path:
    """Create or validate the local RELIC publication sidecar."""

    database = _validate_database_path(path)
    with _connect(database) as connection:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version not in (0, SCHEMA_VERSION):
            raise RelicPublicationError(
                f"unsupported publication database schema version {version}"
            )
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS relic_publication (
                local_publication_id TEXT PRIMARY KEY,
                object_type TEXT NOT NULL,
                object_sha256 TEXT NOT NULL,
                server_url TEXT NOT NULL,
                submission_id TEXT,
                remote_object_id TEXT,
                state TEXT NOT NULL CHECK (
                    state IN ('staged', 'admitted', 'rejected', 'revoked')
                ),
                posted_at TEXT NOT NULL,
                confirmed_at TEXT,
                last_checked_at TEXT NOT NULL,
                integrity_id INTEGER CHECK (integrity_id IS NULL OR integrity_id > 0),
                error TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS relic_publication_submission
                ON relic_publication(server_url, submission_id)
                WHERE submission_id IS NOT NULL;

            CREATE INDEX IF NOT EXISTS relic_publication_content
                ON relic_publication(server_url, object_type, object_sha256);

            CREATE INDEX IF NOT EXISTS relic_publication_state
                ON relic_publication(state, last_checked_at);

            CREATE VIEW IF NOT EXISTS relic_posting_status AS
                SELECT
                    local_publication_id,
                    object_type,
                    object_sha256,
                    server_url,
                    submission_id,
                    remote_object_id,
                    state,
                    CASE WHEN state IN ('admitted', 'revoked') THEN 1 ELSE 0 END
                        AS posted,
                    CASE WHEN state = 'admitted' THEN 1 ELSE 0 END AS active,
                    posted_at,
                    confirmed_at,
                    last_checked_at,
                    integrity_id,
                    error
                FROM relic_publication;
            """)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    os.chmod(database, 0o600)
    return database


def _validate_record(
    *,
    object_type: str,
    object_sha256: str,
    server_url: str,
    state: str,
    integrity_id: int | None,
) -> tuple[str, str, str, str]:
    normalized_type = object_type.strip().lower()
    normalized_sha256 = object_sha256.strip().lower()
    normalized_server = server_url.strip().rstrip("/")
    normalized_state = state.strip().lower()
    if not _OBJECT_TYPE.fullmatch(normalized_type):
        raise RelicPublicationError("object type must be a lowercase token")
    if not _SHA256.fullmatch(normalized_sha256):
        raise RelicPublicationError(
            "object SHA-256 must be 64 lowercase hex characters"
        )
    if not normalized_server:
        raise RelicPublicationError("server URL must not be empty")
    if normalized_state not in STATES:
        raise RelicPublicationError(f"state must be one of: {', '.join(STATES)}")
    if integrity_id is not None and integrity_id <= 0:
        raise RelicPublicationError("integrity ID must be positive")
    return normalized_type, normalized_sha256, normalized_server, normalized_state


def record_publication(
    path: Path,
    *,
    object_type: str,
    object_sha256: str,
    server_url: str,
    state: str,
    local_publication_id: str | None = None,
    submission_id: str | None = None,
    remote_object_id: str | None = None,
    integrity_id: int | None = None,
    error: str | None = None,
    checked_at: str | None = None,
) -> str:
    """Insert or update one local posting attempt and return its local ID.

    Repeating content is deliberately permitted.  Supplying the returned local
    ID updates that exact attempt as it progresses from staging to admission.
    """

    object_type, object_sha256, server_url, state = _validate_record(
        object_type=object_type,
        object_sha256=object_sha256,
        server_url=server_url,
        state=state,
        integrity_id=integrity_id,
    )
    identifier = local_publication_id or str(uuid.uuid4())
    try:
        identifier = str(uuid.UUID(identifier))
    except ValueError as exc:
        raise RelicPublicationError("local publication ID must be a UUID") from exc
    timestamp = checked_at or _utc_now()
    database = initialise_database(path)
    with _connect(database) as connection:
        existing = connection.execute(
            "SELECT * FROM relic_publication WHERE local_publication_id = ?",
            (identifier,),
        ).fetchone()
        if existing is None:
            connection.execute(
                """
                INSERT INTO relic_publication (
                    local_publication_id, object_type, object_sha256, server_url,
                    submission_id, remote_object_id, state, posted_at,
                    confirmed_at, last_checked_at, integrity_id, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    identifier,
                    object_type,
                    object_sha256,
                    server_url,
                    submission_id,
                    remote_object_id,
                    state,
                    timestamp,
                    timestamp if state in ("admitted", "revoked") else None,
                    timestamp,
                    integrity_id,
                    error,
                ),
            )
        else:
            identity = (
                existing["object_type"],
                existing["object_sha256"],
                existing["server_url"],
            )
            if identity != (object_type, object_sha256, server_url):
                raise RelicPublicationError(
                    "an existing publication attempt cannot change object or "
                    "server identity"
                )
            allowed_transitions = {
                "staged": {"staged", "admitted", "rejected"},
                "admitted": {"admitted", "revoked"},
                "rejected": {"rejected"},
                "revoked": {"revoked"},
            }
            if state not in allowed_transitions[existing["state"]]:
                raise RelicPublicationError(
                    f"invalid publication transition {existing['state']} -> {state}; "
                    "start a new attempt for a retry"
                )
            connection.execute(
                """
                UPDATE relic_publication
                SET submission_id = COALESCE(?, submission_id),
                    remote_object_id = COALESCE(?, remote_object_id),
                    state = ?,
                    confirmed_at = CASE
                        WHEN ? IN ('admitted', 'revoked')
                        THEN COALESCE(confirmed_at, ?)
                        ELSE confirmed_at
                    END,
                    last_checked_at = ?,
                    integrity_id = COALESCE(?, integrity_id),
                    error = ?
                WHERE local_publication_id = ?
                """,
                (
                    submission_id,
                    remote_object_id,
                    state,
                    state,
                    timestamp,
                    timestamp,
                    integrity_id,
                    error,
                    identifier,
                ),
            )
    return identifier


def list_publications(
    path: Path,
    *,
    local_publication_id: str | None = None,
    object_type: str | None = None,
    object_sha256: str | None = None,
    server_url: str | None = None,
    submission_id: str | None = None,
    state: str | None = None,
) -> list[dict[str, object]]:
    """Return local posting attempts, newest check first."""

    database = initialise_database(path)
    clauses: list[str] = []
    values: list[str] = []
    if local_publication_id is not None:
        try:
            local_publication_id = str(uuid.UUID(local_publication_id))
        except ValueError as exc:
            raise RelicPublicationError("local publication ID must be a UUID") from exc
        clauses.append("local_publication_id = ?")
        values.append(local_publication_id)
    if object_type is not None:
        clauses.append("object_type = ?")
        values.append(object_type.strip().lower())
    if object_sha256 is not None:
        normalized = object_sha256.strip().lower()
        if not _SHA256.fullmatch(normalized):
            raise RelicPublicationError(
                "object SHA-256 must be 64 lowercase hex characters"
            )
        clauses.append("object_sha256 = ?")
        values.append(normalized)
    if server_url is not None:
        clauses.append("server_url = ?")
        values.append(server_url.strip().rstrip("/"))
    if submission_id is not None:
        clauses.append("submission_id = ?")
        values.append(submission_id)
    if state is not None:
        normalized_state = state.strip().lower()
        if normalized_state not in STATES:
            raise RelicPublicationError(f"state must be one of: {', '.join(STATES)}")
        clauses.append("state = ?")
        values.append(normalized_state)
    query = "SELECT * FROM relic_posting_status"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY last_checked_at DESC, local_publication_id"
    with _connect(database) as connection:
        return [dict(row) for row in connection.execute(query, values).fetchall()]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Track this checkout's RELIC publication receipts locally"
    )
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create or validate the local sidecar")
    commands.add_parser(
        "provider", help="serve the RELIClient JSON-lines backend protocol"
    )

    record = commands.add_parser("record", help="record or update one posting attempt")
    record.add_argument("--local-publication-id")
    record.add_argument("--object-type", required=True)
    record.add_argument("--sha256", required=True)
    record.add_argument("--server", required=True)
    record.add_argument("--state", choices=STATES, required=True)
    record.add_argument("--submission-id")
    record.add_argument("--remote-object-id")
    record.add_argument("--integrity-id", type=int)
    record.add_argument("--error")

    status = commands.add_parser("status", help="show locally recorded postings")
    status.add_argument("--object-type")
    status.add_argument("--sha256")
    status.add_argument("--server")
    return parser


def _provider_response(
    request_id: str,
    *,
    records: list[dict[str, object]] | None = None,
    error: str | None = None,
) -> dict[str, object]:
    return {
        "protocol": STORE_PROTOCOL,
        "request_id": request_id,
        "ok": error is None,
        "records": records or [],
        "error": error,
    }


def _optional_string(payload: Mapping[str, object], name: str) -> str | None:
    value = payload.get(name)
    if value is not None and not isinstance(value, str):
        raise RelicPublicationError(f"{name} must be a string or null")
    return value


def _handle_provider_request(
    path: Path, request: Mapping[str, object]
) -> dict[str, object]:
    request_id = str(request.get("request_id", ""))
    if request.get("protocol") != STORE_PROTOCOL:
        return _provider_response(request_id, error="unsupported store protocol")
    try:
        request_id = str(uuid.UUID(request_id))
    except ValueError:
        return _provider_response(request_id, error="request_id must be a UUID")
    operation = request.get("operation")
    payload = request.get("payload")
    if not isinstance(payload, Mapping):
        return _provider_response(request_id, error="payload must be an object")
    try:
        if operation == "initialise":
            initialise_database(path)
            return _provider_response(request_id)
        if operation == "lookup":
            rows = list_publications(
                path,
                local_publication_id=_optional_string(payload, "local_publication_id"),
                object_type=_optional_string(payload, "object_type"),
                object_sha256=_optional_string(payload, "object_sha256"),
                server_url=_optional_string(payload, "server_url"),
                submission_id=_optional_string(payload, "submission_id"),
                state=_optional_string(payload, "state"),
            )
            return _provider_response(request_id, records=rows)
        if operation == "record":
            required = ("object_type", "object_sha256", "server_url", "state")
            missing = [
                name for name in required if not isinstance(payload.get(name), str)
            ]
            if missing:
                raise RelicPublicationError(
                    "record payload is missing: " + ", ".join(missing)
                )
            identifier = record_publication(
                path,
                local_publication_id=_optional_string(payload, "local_publication_id"),
                object_type=payload["object_type"],
                object_sha256=payload["object_sha256"],
                server_url=payload["server_url"],
                state=payload["state"],
                submission_id=_optional_string(payload, "submission_id"),
                remote_object_id=_optional_string(payload, "remote_object_id"),
                integrity_id=payload.get("integrity_id"),
                error=_optional_string(payload, "error"),
                checked_at=_optional_string(payload, "last_checked_at"),
            )
            rows = list_publications(path, local_publication_id=identifier)
            return _provider_response(request_id, records=rows)
        return _provider_response(request_id, error=f"unknown operation: {operation}")
    except (OSError, sqlite3.Error, RelicPublicationError, TypeError) as error:
        return _provider_response(request_id, error=str(error))


def run_provider(path: Path) -> int:
    """Serve the versioned publication-store protocol on stdin/stdout."""

    for line in sys.stdin:
        try:
            request = json.loads(line)
            if not isinstance(request, Mapping):
                raise ValueError("request must be an object")
            response = _handle_provider_request(path, request)
        except (json.JSONDecodeError, ValueError) as error:
            print(f"error: invalid provider request: {error}", file=sys.stderr)
            return 1
        print(json.dumps(response, sort_keys=True), flush=True)
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "provider":
            return run_provider(arguments.database)
        if arguments.command == "init":
            database = initialise_database(arguments.database)
            print(
                json.dumps(
                    {"database": str(database), "schema_version": SCHEMA_VERSION}
                )
            )
        elif arguments.command == "record":
            identifier = record_publication(
                arguments.database,
                object_type=arguments.object_type,
                object_sha256=arguments.sha256,
                server_url=arguments.server,
                state=arguments.state,
                local_publication_id=arguments.local_publication_id,
                submission_id=arguments.submission_id,
                remote_object_id=arguments.remote_object_id,
                integrity_id=arguments.integrity_id,
                error=arguments.error,
            )
            rows = list_publications(arguments.database)
            row = next(row for row in rows if row["local_publication_id"] == identifier)
            print(json.dumps(row, sort_keys=True))
        else:
            rows = list_publications(
                arguments.database,
                object_type=arguments.object_type,
                object_sha256=arguments.sha256,
                server_url=arguments.server,
            )
            print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    except (OSError, sqlite3.Error, RelicPublicationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
