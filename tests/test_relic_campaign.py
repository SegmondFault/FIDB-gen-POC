from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

from fidb_poc.relic_campaign import (
    _admitted_sha256s,
    iter_export_artifacts,
    validate_artifact,
)
from fidb_poc.relic_publications import record_submission


def _fixture(tmp_path: Path, *, ledger: bool = True):
    project = tmp_path / "project"
    export = project / "export"
    object_path = export / "fidbf" / "sample.fidbf"
    object_path.parent.mkdir(parents=True)
    object_path.write_bytes(b"fidbf")
    seal = project / "artifacts" / "runs" / "job" / "artifacts" / "cell-seal.json"
    seal.parent.mkdir(parents=True)
    seal.write_text(json.dumps({"sealed": True}), encoding="utf-8")
    if ledger:
        signatures = (
            seal.parent / "libs" / "fid-signatures" / "sample.fid-signatures.jsonl"
        )
        signatures.parent.mkdir(parents=True)
        signatures.write_text("{}\n", encoding="utf-8")
    index = export / "index" / "catalogue.sqlite3"
    index.parent.mkdir(parents=True)
    connection = sqlite3.connect(index)
    connection.execute("""
        CREATE TABLE fidbf_artifact(
            identity TEXT PRIMARY KEY,
            package_path TEXT NOT NULL,
            artifact_sha256 TEXT NOT NULL,
            artifact_bytes INTEGER NOT NULL,
            seal_path TEXT NOT NULL
        )
        """)
    connection.execute(
        "INSERT INTO fidbf_artifact VALUES (?, ?, ?, ?, ?)",
        (
            "sample:route:treatment",
            "fidbf/sample.fidbf",
            hashlib.sha256(b"fidbf").hexdigest(),
            5,
            str(seal.relative_to(project)),
        ),
    )
    connection.commit()
    connection.close()
    return project, export


def test_export_artifact_is_deterministic_and_valid(tmp_path: Path) -> None:
    project, export = _fixture(tmp_path)
    first = list(iter_export_artifacts(project, export))
    second = list(iter_export_artifacts(project, export))
    assert len(first) == 1
    assert first[0].local_batch_id == second[0].local_batch_id
    assert validate_artifact(first[0], hash_object=True) is None


def test_missing_function_ledger_is_quarantined(tmp_path: Path) -> None:
    project, export = _fixture(tmp_path, ledger=False)
    artifact = next(iter_export_artifacts(project, export))
    assert validate_artifact(artifact, hash_object=False) == (
        "cell has no unique retained FID signature ledger"
    )


def test_start_after_uses_export_identity_order(tmp_path: Path) -> None:
    project, export = _fixture(tmp_path)
    assert (
        list(
            iter_export_artifacts(project, export, start_after="sample:route:treatment")
        )
        == []
    )


def test_admitted_hashes_are_loaded_once_from_publication_ledger(
    tmp_path: Path,
) -> None:
    ledger = tmp_path / "publications.sqlite3"
    sha256 = hashlib.sha256(b"fidbf").hexdigest()
    record_submission(
        ledger,
        server_url="https://relic.example",
        object_type="fidbf",
        object_sha256=sha256,
        state="admitted",
    )
    assert _admitted_sha256s(ledger, "https://relic.example") == {sha256}
