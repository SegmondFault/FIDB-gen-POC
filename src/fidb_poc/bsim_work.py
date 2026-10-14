"""Supported mutable work-ledger operations for bounded BSim capture chunks."""

from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import tomllib
from typing import Any

SCHEMA_VERSION = "fidb-bsim-work-ledger/v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def verify_execution_authority(
    manifest_path: Path, *, schema: Path | None = None
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    plan_path = Path(manifest["plan"]["path"])
    if sha256_file(plan_path) != manifest["plan"]["sha256"]:
        raise ValueError("materialized manifest plan digest is stale")
    plan = tomllib.loads(plan_path.read_text(encoding="utf-8"))
    execution = plan["execution"]
    project_root = plan_path.parent.parent
    required = (
        ("work_ledger_schema", "work_ledger_schema_sha256"),
        ("work_runner", "work_runner_sha256"),
        ("work_module", "work_module_sha256"),
    )
    for path_key, hash_key in required:
        authority_path = (project_root / execution[path_key]).resolve()
        if sha256_file(authority_path) != execution[hash_key]:
            raise ValueError(f"execution authority digest mismatch: {path_key}")
        if path_key == "work_ledger_schema" and schema is not None:
            if authority_path != schema.resolve():
                raise ValueError("requested work-ledger schema differs from the plan")
    return {"manifest": manifest, "plan": plan}


def initialize_ledger(
    ledger: Path,
    schema: Path,
    manifest_path: Path,
    campaign_id: str,
) -> dict[str, Any]:
    if ledger.exists():
        raise ValueError(f"work ledger already exists: {ledger}")
    authority = verify_execution_authority(manifest_path, schema=schema)
    manifest = authority["manifest"]
    work_items = {item["source_cell_id"]: item for item in manifest["work_items"]}
    chunk_rows: list[tuple[str, dict[str, Any]]] = []
    for kind, key in (("canary", "canary_chunks"), ("production", "production_chunks")):
        chunk_rows.extend((kind, row) for row in manifest["chunks"][key])
    selected_cells = [cell for _, row in chunk_rows for cell in row["source_cell_ids"]]
    if len(selected_cells) != len(set(selected_cells)) or set(selected_cells) != set(
        work_items
    ):
        raise ValueError("chunks do not partition the materialized work population")

    ledger.parent.mkdir(parents=True, exist_ok=True)
    connection = connect(ledger)
    try:
        connection.executescript(schema.read_text(encoding="utf-8"))
        with connection:
            connection.execute(
                "INSERT INTO campaign VALUES (?,?,?,?,?,?,?)",
                (
                    campaign_id,
                    SCHEMA_VERSION,
                    manifest["plan"]["sha256"],
                    sha256_file(manifest_path),
                    manifest["source_population_sha256"],
                    "disarmed",
                    utc_now(),
                ),
            )
            for kind, row in chunk_rows:
                ordinal = int(row["chunk_id"].rsplit("-", 1)[1])
                connection.execute(
                    "INSERT INTO chunk VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        row["chunk_id"],
                        kind,
                        ordinal,
                        "planned",
                        row["cell_count"],
                        row["project_apparent_bytes"],
                        row["fid_attempted_functions"],
                        int(row["oversized_single_cell"]),
                        None,
                        None,
                        None,
                    ),
                )
                for job_ordinal, source_cell_id in enumerate(
                    row["source_cell_ids"], start=1
                ):
                    item = work_items[source_cell_id]
                    connection.execute(
                        "INSERT INTO job "
                        "(source_cell_id,chunk_id,ordinal,exact_identity,state) "
                        "VALUES (?,?,?,?,?)",
                        (
                            source_cell_id,
                            row["chunk_id"],
                            job_ordinal,
                            item["exact_identity"],
                            "planned",
                        ),
                    )
            connection.execute(
                "INSERT INTO event(created_at,event_type,detail_json) VALUES (?,?,?)",
                (
                    utc_now(),
                    "ledger-initialized",
                    json.dumps({"chunks": len(chunk_rows)}),
                ),
            )
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except BaseException:
        connection.close()
        for candidate in (ledger, Path(f"{ledger}-wal"), Path(f"{ledger}-shm")):
            if candidate.exists():
                candidate.unlink()
        raise
    finally:
        try:
            connection.close()
        except Exception:
            pass
    return ledger_status(ledger)


def ledger_status(ledger: Path) -> dict[str, Any]:
    connection = connect(ledger)
    try:
        campaign = dict(connection.execute("SELECT * FROM campaign").fetchone())
        chunks = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state, count(*) AS count FROM chunk GROUP BY state"
            )
        }
        jobs = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state, count(*) AS count FROM job GROUP BY state"
            )
        }
        running = [
            row[0]
            for row in connection.execute(
                "SELECT chunk_id FROM chunk WHERE state='running' ORDER BY chunk_id"
            )
        ]
        return {
            "schema_version": "fidb-bsim-work-ledger-status/v1",
            "campaign": campaign,
            "chunks": chunks,
            "jobs": jobs,
            "running_chunks": running,
        }
    finally:
        connection.close()


def begin_chunk(
    ledger: Path, chunk_id: str, *, allow_disarmed_canary: bool
) -> list[str]:
    connection = connect(ledger)
    try:
        with connection:
            campaign = connection.execute("SELECT state FROM campaign").fetchone()
            chunk = connection.execute(
                "SELECT kind,state FROM chunk WHERE chunk_id=?", (chunk_id,)
            ).fetchone()
            if chunk is None:
                raise ValueError(f"unknown chunk: {chunk_id}")
            if chunk["state"] != "planned":
                raise ValueError(f"chunk is not planned: {chunk_id}")
            if campaign["state"] != "armed" and not (
                allow_disarmed_canary and chunk["kind"] == "canary"
            ):
                raise ValueError("campaign is disarmed")
            now = utc_now()
            connection.execute(
                "UPDATE chunk SET state='running',started_at=? WHERE chunk_id=?",
                (now, chunk_id),
            )
            connection.execute(
                "UPDATE job SET state='running',attempt_count=attempt_count+1,"
                "started_at=? WHERE chunk_id=? AND state='planned'",
                (now, chunk_id),
            )
            connection.execute(
                "INSERT INTO event(created_at,event_type,chunk_id,detail_json) "
                "VALUES (?,?,?,?)",
                (now, "chunk-started", chunk_id, "{}"),
            )
            return [
                row[0]
                for row in connection.execute(
                    "SELECT source_cell_id FROM job WHERE chunk_id=? ORDER BY ordinal",
                    (chunk_id,),
                )
            ]
    finally:
        connection.close()


def finish_job(
    ledger: Path,
    source_cell_id: str,
    *,
    output_path: str,
    result_sha256: str | None,
    semantic_sha256: str | None,
    bundle_sha256: str | None,
    error: str | None,
) -> None:
    connection = connect(ledger)
    try:
        with connection:
            state = "failed" if error else "complete"
            cursor = connection.execute(
                "UPDATE job SET state=?,output_path=?,result_sha256=?,"
                "semantic_sha256=?,bundle_sha256=?,error=?,completed_at=? "
                "WHERE source_cell_id=? AND state='running'",
                (
                    state,
                    output_path,
                    result_sha256,
                    semantic_sha256,
                    bundle_sha256,
                    error,
                    utc_now(),
                    source_cell_id,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"job is not running: {source_cell_id}")
    finally:
        connection.close()


def finish_chunk(ledger: Path, chunk_id: str, receipt_sha256: str) -> str:
    connection = connect(ledger)
    try:
        with connection:
            failures = connection.execute(
                "SELECT count(*) FROM job WHERE chunk_id=? AND state<>'complete'",
                (chunk_id,),
            ).fetchone()[0]
            state = "failed" if failures else "complete"
            now = utc_now()
            cursor = connection.execute(
                "UPDATE chunk SET state=?,completed_at=?,receipt_sha256=? "
                "WHERE chunk_id=? AND state='running'",
                (state, now, receipt_sha256, chunk_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"chunk is not running: {chunk_id}")
            connection.execute(
                "INSERT INTO event(created_at,event_type,chunk_id,detail_json) "
                "VALUES (?,?,?,?)",
                (
                    now,
                    "chunk-finished",
                    chunk_id,
                    json.dumps({"state": state, "failures": failures}),
                ),
            )
            return state
    finally:
        connection.close()


def abort_chunk(ledger: Path, chunk_id: str, error: str) -> None:
    """Fail a running chunk and any jobs that did not reach a terminal state."""

    connection = connect(ledger)
    try:
        with connection:
            chunk = connection.execute(
                "SELECT state FROM chunk WHERE chunk_id=?", (chunk_id,)
            ).fetchone()
            if chunk is None:
                raise ValueError(f"unknown chunk: {chunk_id}")
            if chunk["state"] != "running":
                return
            now = utc_now()
            connection.execute(
                "UPDATE job SET state='failed',error=?,completed_at=? "
                "WHERE chunk_id=? AND state='running'",
                (error, now, chunk_id),
            )
            cursor = connection.execute(
                "UPDATE chunk SET state='failed',completed_at=? "
                "WHERE chunk_id=? AND state='running'",
                (now, chunk_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"chunk is not running: {chunk_id}")
            connection.execute(
                "INSERT INTO event(created_at,event_type,chunk_id,detail_json) "
                "VALUES (?,?,?,?)",
                (
                    now,
                    "chunk-aborted",
                    chunk_id,
                    json.dumps({"error": error}),
                ),
            )
    finally:
        connection.close()
