"""Transactional corpus-wide BSim hash64/full-vector collision guard.

The durable coordinator ledger intentionally remains workload-neutral.  This
schema-compatible sibling database owns only BSim vector identities and
admission receipts; callers never edit either SQLite database directly.
"""

from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping

from .bsim_evidence import iter_vector_index, sha256_file


SCHEMA_VERSION = "fidb-bsim-corpus-vector-index/v1"
ADMISSION_SCHEMA = "fidb-bsim-vector-corpus-admission/v1"
_LOWER_HEX = frozenset("0123456789abcdef")


class BSimCollisionIndexError(ValueError):
    """The corpus vector index rejected an unsafe or inconsistent admission."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha(value: object, label: str, width: int = 64) -> str:
    if (
        not isinstance(value, str)
        or len(value) != width
        or any(character not in _LOWER_HEX for character in value)
    ):
        raise BSimCollisionIndexError(f"{label} must be lowercase hexadecimal")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise BSimCollisionIndexError(f"{label} must be non-empty text")
    return value


class BSimCollisionIndex:
    """Own and transactionally update one digest-bound corpus vector index."""

    def __init__(
        self,
        path: str | Path,
        project_root: str | Path,
        *,
        plan_sha256: str,
        manifest_sha256: str,
    ) -> None:
        self.root = Path(project_root).expanduser().resolve()
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        if candidate.is_symlink():
            raise BSimCollisionIndexError("collision-index path cannot be a symlink")
        self.path = candidate.resolve()
        try:
            self.path.relative_to(self.root)
        except ValueError as error:
            raise BSimCollisionIndexError(
                "collision-index path escapes the project root"
            ) from error
        self.plan_sha256 = _sha(plan_sha256, "plan SHA-256")
        self.manifest_sha256 = _sha(manifest_sha256, "manifest SHA-256")
        self.index_id = hashlib.sha256(
            b"fidb-bsim-corpus-vector-index\x00v1\x00"
            + bytes.fromhex(self.plan_sha256)
            + bytes.fromhex(self.manifest_sha256)
        ).hexdigest()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        try:
            self.connection.row_factory = sqlite3.Row
            self.connection.execute("PRAGMA foreign_keys = ON")
            self.connection.execute("PRAGMA busy_timeout = 30000")
            self._initialize()
        except BaseException:
            self.connection.close()
            raise

    def __enter__(self) -> "BSimCollisionIndex":
        return self

    def __exit__(self, *_error: object) -> None:
        self.close()

    def close(self) -> None:
        self.connection.close()

    def _initialize(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS index_authority (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                schema_version TEXT NOT NULL,
                index_id TEXT NOT NULL,
                project_root TEXT NOT NULL,
                plan_sha256 TEXT NOT NULL,
                manifest_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vector_mapping (
                vector_hash64 TEXT PRIMARY KEY CHECK (length(vector_hash64) = 16),
                vector_sha256 TEXT NOT NULL CHECK (length(vector_sha256) = 64)
            );
            CREATE TABLE IF NOT EXISTS admission (
                source_cell_id TEXT PRIMARY KEY,
                admission_id TEXT NOT NULL UNIQUE,
                vector_index_path TEXT NOT NULL,
                vector_index_sha256 TEXT NOT NULL,
                vector_count INTEGER NOT NULL CHECK (vector_count >= 0),
                pair_set_sha256 TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                admitted_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vector_occurrence (
                source_cell_id TEXT NOT NULL REFERENCES admission(source_cell_id),
                vector_hash64 TEXT NOT NULL REFERENCES vector_mapping(vector_hash64),
                vector_sha256 TEXT NOT NULL,
                PRIMARY KEY (source_cell_id, vector_hash64)
            );
            CREATE TRIGGER IF NOT EXISTS vector_mapping_no_update
            BEFORE UPDATE ON vector_mapping BEGIN SELECT RAISE(ABORT, 'immutable vector mapping'); END;
            CREATE TRIGGER IF NOT EXISTS vector_mapping_no_delete
            BEFORE DELETE ON vector_mapping BEGIN SELECT RAISE(ABORT, 'immutable vector mapping'); END;
            """
        )
        expected = {
            "schema_version": SCHEMA_VERSION,
            "index_id": self.index_id,
            "project_root": str(self.root),
            "plan_sha256": self.plan_sha256,
            "manifest_sha256": self.manifest_sha256,
        }
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.connection.execute(
                """
                INSERT OR IGNORE INTO index_authority (
                    singleton, schema_version, index_id, project_root,
                    plan_sha256, manifest_sha256, created_at
                ) VALUES (1,?,?,?,?,?,?)
                """,
                (
                    SCHEMA_VERSION,
                    self.index_id,
                    str(self.root),
                    self.plan_sha256,
                    self.manifest_sha256,
                    datetime.now(UTC).isoformat(),
                ),
            )
            row = self.connection.execute(
                "SELECT * FROM index_authority WHERE singleton = 1"
            ).fetchone()
            if row is None or any(
                row[key] != value for key, value in expected.items()
            ):
                raise BSimCollisionIndexError(
                    "collision index is bound to different plan/manifest authority"
                )
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise

    def _vector_path(self, path: str | Path) -> tuple[Path, str]:
        candidate = Path(path)
        resolved = (
            candidate.expanduser().resolve()
            if candidate.is_absolute()
            else (self.root / candidate).resolve()
        )
        try:
            relative = resolved.relative_to(self.root).as_posix()
        except ValueError as error:
            raise BSimCollisionIndexError(
                "vector index escapes the project root"
            ) from error
        if not resolved.is_file() or resolved.is_symlink():
            raise BSimCollisionIndexError("vector index is unavailable or unsafe")
        return resolved, relative

    def admit(
        self,
        *,
        source_cell_id: str,
        vector_index: str | Path,
        expected_sha256: str,
        expected_count: int,
    ) -> dict[str, Any]:
        """Atomically admit a cell, rolling back every row on one conflict."""

        source_cell_id = _text(source_cell_id, "source cell ID")
        expected_sha256 = _sha(expected_sha256, "vector-index SHA-256")
        if (
            isinstance(expected_count, bool)
            or not isinstance(expected_count, int)
            or expected_count < 0
        ):
            raise BSimCollisionIndexError(
                "vector-index count must be a non-negative integer"
            )
        path, relative = self._vector_path(vector_index)
        if sha256_file(path) != expected_sha256:
            raise BSimCollisionIndexError(
                "vector-index digest differs from capture evidence"
            )
        pairs = list(iter_vector_index(path))
        if len(pairs) != expected_count:
            raise BSimCollisionIndexError(
                "vector-index record count differs from capture evidence"
            )
        pair_set_sha256 = hashlib.sha256(
            b"fidb-bsim-vector-pairs\x00v1\x00"
            + b"".join(
                bytes.fromhex(hash64) + bytes.fromhex(vector_sha256)
                for hash64, vector_sha256 in pairs
            )
        ).hexdigest()
        admission_id = hashlib.sha256(
            b"fidb-bsim-vector-admission\x00v1\x00"
            + self.index_id.encode("ascii")
            + b"\x00"
            + source_cell_id.encode("utf-8")
            + b"\x00"
            + bytes.fromhex(expected_sha256)
            + expected_count.to_bytes(8, "big")
        ).hexdigest()
        admitted_at = datetime.now(UTC).isoformat()
        receipt = {
            "schema_version": ADMISSION_SCHEMA,
            "status": "pass",
            "index": {
                "path": self.path.relative_to(self.root).as_posix(),
                "schema_version": SCHEMA_VERSION,
                "index_id": self.index_id,
                "plan_sha256": self.plan_sha256,
                "manifest_sha256": self.manifest_sha256,
            },
            "source_cell_id": source_cell_id,
            "admission_id": admission_id,
            "vector_index": {
                "path": relative,
                "sha256": expected_sha256,
                "record_count": expected_count,
                "pair_set_sha256": pair_set_sha256,
            },
            "admitted_at": admitted_at,
        }
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            existing_admission = self.connection.execute(
                "SELECT receipt_json FROM admission WHERE source_cell_id = ?",
                (source_cell_id,),
            ).fetchone()
            if existing_admission is not None:
                previous = json.loads(existing_admission["receipt_json"])
                if (
                    previous.get("admission_id") != admission_id
                    or previous.get("vector_index", {}).get("pair_set_sha256")
                    != pair_set_sha256
                ):
                    raise BSimCollisionIndexError(
                        "source cell already has a different vector admission"
                    )
                self.connection.commit()
                return previous
            for hash64, vector_sha256 in pairs:
                _sha(hash64, "vector hash64", 16)
                _sha(vector_sha256, "full-vector SHA-256")
                existing = self.connection.execute(
                    "SELECT vector_sha256 FROM vector_mapping WHERE vector_hash64 = ?",
                    (hash64,),
                ).fetchone()
                if existing is not None and existing["vector_sha256"] != vector_sha256:
                    raise BSimCollisionIndexError(
                        "BSim vector hash64 maps to a different full-vector SHA-256"
                    )
            self.connection.execute(
                "INSERT INTO admission VALUES (?,?,?,?,?,?,?,?)",
                (
                    source_cell_id,
                    admission_id,
                    relative,
                    expected_sha256,
                    expected_count,
                    pair_set_sha256,
                    json.dumps(receipt, sort_keys=True, separators=(",", ":")),
                    admitted_at,
                ),
            )
            for hash64, vector_sha256 in pairs:
                self.connection.execute(
                    "INSERT OR IGNORE INTO vector_mapping VALUES (?,?)",
                    (hash64, vector_sha256),
                )
                self.connection.execute(
                    "INSERT INTO vector_occurrence VALUES (?,?,?)",
                    (source_cell_id, hash64, vector_sha256),
                )
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise
        return receipt

    def verify_admission(self, receipt: Mapping[str, Any]) -> dict[str, Any]:
        """Reproduce a receipt from the durable rows and referenced vector file."""

        if receipt.get("schema_version") != ADMISSION_SCHEMA or receipt.get(
            "status"
        ) != "pass":
            raise BSimCollisionIndexError("unsupported vector-admission receipt")
        source_cell_id = _text(receipt.get("source_cell_id"), "source cell ID")
        row = self.connection.execute(
            "SELECT * FROM admission WHERE source_cell_id = ?", (source_cell_id,)
        ).fetchone()
        if row is None:
            raise BSimCollisionIndexError("vector admission is absent from the index")
        stored = json.loads(row["receipt_json"])
        if _canonical(stored) != _canonical(dict(receipt)):
            raise BSimCollisionIndexError("vector-admission receipt differs from index")
        reference = receipt.get("vector_index")
        if not isinstance(reference, dict):
            raise BSimCollisionIndexError("vector admission lacks its vector index")
        path, _ = self._vector_path(reference.get("path"))
        if sha256_file(path) != reference.get("sha256"):
            raise BSimCollisionIndexError("admitted vector-index file changed")
        count = self.connection.execute(
            "SELECT COUNT(*) FROM vector_occurrence WHERE source_cell_id = ?",
            (source_cell_id,),
        ).fetchone()[0]
        if count != reference.get("record_count"):
            raise BSimCollisionIndexError("vector occurrence count changed")
        return dict(receipt)

    def status(self) -> dict[str, Any]:
        """Return read-only counts without exposing SQL to callers."""

        mappings = self.connection.execute(
            "SELECT COUNT(*) FROM vector_mapping"
        ).fetchone()[0]
        occurrences = self.connection.execute(
            "SELECT COUNT(*) FROM vector_occurrence"
        ).fetchone()[0]
        admissions = self.connection.execute("SELECT COUNT(*) FROM admission").fetchone()[
            0
        ]
        return {
            "schema_version": SCHEMA_VERSION,
            "index_id": self.index_id,
            "plan_sha256": self.plan_sha256,
            "manifest_sha256": self.manifest_sha256,
            "mappings": mappings,
            "occurrences": occurrences,
            "admissions": admissions,
        }
