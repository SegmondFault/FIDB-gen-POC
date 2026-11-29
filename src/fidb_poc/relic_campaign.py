"""Publish a sealed aggregate FIDBF export to RELIC in resumable batches.

The export index and sealed artifacts are read-only authorities.  The local
RELIC publication sidecar records mutable delivery state, while RELIClient is
the only component allowed to contact RELIC.  One aggregate FIDBF is one local
publication batch and one atomic server-side admission transaction.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import tomllib
from typing import Iterable, Iterator, Mapping, Sequence
import uuid

from fidb_poc.relic_migration import (
    RelicMigrationError,
    _write_atomic,
    build_aggregate_relic_manifest,
)
from fidb_poc.relic_publications import (
    RelicPublicationError,
    list_batch_members,
    list_publication_batches,
    list_publications,
    register_publication_batch,
)

DEFAULT_EXPORT = Path("artifacts/exports/fidb-current-sealed-unvalidated-2026-09-10")
DEFAULT_LEDGER = Path("var/relic-publications.sqlite3")
DEFAULT_STATE = Path("var/relic-campaign")
CAMPAIGN_NAMESPACE = uuid.UUID("8dd384cc-40ab-5e16-9aef-5f7096167963")


class RelicCampaignError(ValueError):
    """Raised when a campaign authority or transition is invalid."""


@dataclass(frozen=True)
class CampaignIdentity:
    server_url: str
    key: Path
    key_passphrase_file: Path | None


@dataclass(frozen=True)
class ExportArtifact:
    identity: str
    object_path: Path
    object_sha256: str
    object_bytes: int
    seal_path: Path
    function_ledger: Path | None

    @property
    def local_batch_id(self) -> str:
        return str(
            uuid.uuid5(
                CAMPAIGN_NAMESPACE,
                f"aggregate-fidbf/v1\0{self.object_sha256}",
            )
        )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _read_client_identity(config_path: Path) -> CampaignIdentity:
    try:
        document = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise RelicCampaignError(f"cannot read RELIClient config: {exc}") from exc
    server = document.get("server")
    identity = document.get("identity")
    if not isinstance(server, Mapping) or not isinstance(identity, Mapping):
        raise RelicCampaignError(
            "RELIClient config requires [server] and [identity] sections"
        )
    server_url = server.get("url")
    key = identity.get("key")
    passphrase = identity.get("key_passphrase_file")
    if not isinstance(server_url, str) or not server_url.strip():
        raise RelicCampaignError("RELIClient config server.url is missing")
    if not isinstance(key, str) or not key.strip():
        raise RelicCampaignError("RELIClient config identity.key is missing")
    key_path = Path(key).expanduser().resolve(strict=False)
    if not key_path.is_file() or key_path.is_symlink():
        raise RelicCampaignError(f"analyst key is not a regular file: {key_path}")
    passphrase_path: Path | None = None
    if passphrase is not None:
        if not isinstance(passphrase, str) or not passphrase.strip():
            raise RelicCampaignError("identity.key_passphrase_file must be a path")
        passphrase_path = Path(passphrase).expanduser().resolve(strict=False)
        if not passphrase_path.is_file() or passphrase_path.is_symlink():
            raise RelicCampaignError(
                f"key passphrase file is not a regular file: {passphrase_path}"
            )
    return CampaignIdentity(server_url.rstrip("/"), key_path, passphrase_path)


def _function_ledger(seal_path: Path) -> Path | None:
    directory = seal_path.parent / "libs" / "fid-signatures"
    matches = sorted(directory.glob("*.fid-signatures.jsonl"))
    if len(matches) != 1:
        return None
    candidate = matches[0]
    if candidate.is_symlink() or not candidate.is_file():
        return None
    return candidate.resolve(strict=True)


def iter_export_artifacts(
    project_root: Path, export_root: Path, *, start_after: str | None = None
) -> Iterator[ExportArtifact]:
    project_root = project_root.resolve(strict=True)
    export_root = export_root.resolve(strict=True)
    index = export_root / "index" / "catalogue.sqlite3"
    if not index.is_file() or index.is_symlink():
        raise RelicCampaignError(f"export index is not a regular file: {index}")
    connection = sqlite3.connect(f"file:{index}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        query = """
            SELECT identity, package_path, artifact_sha256, artifact_bytes, seal_path
            FROM fidbf_artifact
        """
        values: tuple[str, ...] = ()
        if start_after is not None:
            query += " WHERE identity > ?"
            values = (start_after,)
        query += " ORDER BY identity"
        for row in connection.execute(query, values):
            object_path = (export_root / row["package_path"]).resolve(strict=False)
            seal_path = (project_root / row["seal_path"]).resolve(strict=False)
            yield ExportArtifact(
                identity=row["identity"],
                object_path=object_path,
                object_sha256=row["artifact_sha256"].lower(),
                object_bytes=int(row["artifact_bytes"]),
                seal_path=seal_path,
                function_ledger=_function_ledger(seal_path),
            )
    finally:
        connection.close()


def validate_artifact(artifact: ExportArtifact, *, hash_object: bool) -> str | None:
    if artifact.object_path.is_symlink() or not artifact.object_path.is_file():
        return f"FIDBF object is absent or not a regular file: {artifact.object_path}"
    if artifact.seal_path.is_symlink() or not artifact.seal_path.is_file():
        return f"cell seal is absent or not a regular file: {artifact.seal_path}"
    if artifact.function_ledger is None:
        return "cell has no unique retained FID signature ledger"
    if artifact.object_path.stat().st_size != artifact.object_bytes:
        return "FIDBF byte size differs from the sealed export index"
    if hash_object and _sha256_file(artifact.object_path) != artifact.object_sha256:
        return "FIDBF SHA-256 differs from the sealed export index"
    return None


def _append_event(state_root: Path, payload: Mapping[str, object]) -> None:
    state_root.mkdir(parents=True, exist_ok=True)
    path = state_root / "events.jsonl"
    record = {"at": _utc_now(), **payload}
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        with os.fdopen(descriptor, "ab") as stream:
            stream.write(
                (
                    json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
                ).encode("utf-8")
            )
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.chmod(path, 0o600)


def _batch_status(ledger: Path, local_batch_id: str) -> dict[str, object] | None:
    rows = list_publication_batches(ledger, local_batch_id=local_batch_id)
    return rows[0] if rows else None


def _already_admitted(ledger: Path, server_url: str, sha256: str) -> bool:
    return bool(
        list_publications(
            ledger,
            server_url=server_url,
            object_type="fidbf",
            object_sha256=sha256,
            state="admitted",
        )
    )


def _admitted_sha256s(ledger: Path, server_url: str) -> set[str]:
    return {
        str(row["object_sha256"])
        for row in list_publications(
            ledger,
            server_url=server_url,
            object_type="fidbf",
            state="admitted",
        )
    }


def _run(
    command: Sequence[str], *, retry_429: bool = False
) -> subprocess.CompletedProcess[str]:
    delay = 5.0
    for attempt in range(6):
        result = subprocess.run(command, text=True, capture_output=True, check=False)
        combined = f"{result.stdout}\n{result.stderr}"
        if result.returncode == 0:
            return result
        if retry_429 and "429" in combined and attempt < 5:
            time.sleep(delay)
            delay = min(delay * 2, 60.0)
            continue
        raise RelicCampaignError(
            f"command failed ({result.returncode}): {' '.join(command)}\n{combined.strip()}"
        )
    raise AssertionError("unreachable")


def _sign(
    *,
    signer: Path,
    identity: CampaignIdentity,
    unsigned_manifest: Path,
    signed_manifest: Path,
    object_path: Path,
) -> None:
    command = [
        str(signer),
        "--manifest",
        str(unsigned_manifest),
        "--fidbf-object",
        str(object_path),
        "--analyst-key",
        str(identity.key),
        "--canonical-storage-path",
        "--output",
        str(signed_manifest),
    ]
    if identity.key_passphrase_file is not None:
        command.extend(
            ["--analyst-key-passphrase-file", str(identity.key_passphrase_file)]
        )
    _run(command)


def _sync(client: Path, config: Path) -> None:
    _run([str(client), "--config", str(config), "sync"], retry_429=True)


def _wait_for_batch(
    *,
    client: Path,
    config: Path,
    ledger: Path,
    local_batch_id: str,
    poll_seconds: float,
    timeout_seconds: float,
) -> str:
    deadline = time.monotonic() + timeout_seconds
    while True:
        status = _batch_status(ledger, local_batch_id)
        state = str(status["state"]) if status is not None else "missing"
        if state in {"admitted", "rejected", "revoked"}:
            return state
        if time.monotonic() >= deadline:
            return state
        time.sleep(poll_seconds)
        _sync(client, config)


def run_artifact(
    artifact: ExportArtifact,
    *,
    analyst_user_id: uuid.UUID,
    client: Path,
    signer: Path,
    config: Path,
    identity: CampaignIdentity,
    ledger: Path,
    state_root: Path,
    poll_seconds: float,
    timeout_seconds: float,
) -> str:
    error = validate_artifact(artifact, hash_object=True)
    if error is not None:
        _append_event(
            state_root,
            {"event": "quarantined", "identity": artifact.identity, "reason": error},
        )
        return "quarantined"
    if _already_admitted(ledger, identity.server_url, artifact.object_sha256):
        _append_event(
            state_root,
            {"event": "already-admitted", "identity": artifact.identity},
        )
        return "admitted"

    local_batch_id = artifact.local_batch_id
    status = _batch_status(ledger, local_batch_id)
    if status is None:
        register_publication_batch(
            ledger,
            server_url=identity.server_url,
            members=(
                {
                    "object_type": "fidbf",
                    "object_sha256": artifact.object_sha256,
                    "local_path": str(artifact.object_path),
                },
            ),
            label=artifact.identity,
            local_batch_id=local_batch_id,
        )
        state = "ready"
    else:
        members = list_batch_members(ledger, local_batch_id)
        if len(members) != 1 or members[0]["object_sha256"] != artifact.object_sha256:
            raise RelicCampaignError(
                f"existing local batch {local_batch_id} does not match {artifact.identity}"
            )
        state = str(status["state"])

    if state in {"admitted", "rejected", "revoked"}:
        return state
    if state == "uploading":
        return _wait_for_batch(
            client=client,
            config=config,
            ledger=ledger,
            local_batch_id=local_batch_id,
            poll_seconds=poll_seconds,
            timeout_seconds=timeout_seconds,
        )

    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relic-campaign-") as temporary_name:
        temporary = Path(temporary_name)
        unsigned = temporary / "manifest.unsigned.json"
        signed = temporary / "manifest.signed.json"
        manifest = build_aggregate_relic_manifest(
            cell_seal=artifact.seal_path,
            function_jsonl=artifact.function_ledger,
            fidbf_path=artifact.object_path,
            analyst_user_id=analyst_user_id,
            storage_path=f"{artifact.object_sha256[:2]}/{artifact.object_sha256}.fidbf",
            ecological=False,
        )
        _write_atomic(unsigned, manifest)
        _sign(
            signer=signer,
            identity=identity,
            unsigned_manifest=unsigned,
            signed_manifest=signed,
            object_path=artifact.object_path,
        )
        _run(
            [
                str(client),
                "--config",
                str(config),
                "submit-fidbf",
                "--local-batch-id",
                local_batch_id,
                "--signed-manifest",
                str(signed),
                "--object",
                str(artifact.object_path),
            ],
            retry_429=True,
        )
    state = _wait_for_batch(
        client=client,
        config=config,
        ledger=ledger,
        local_batch_id=local_batch_id,
        poll_seconds=poll_seconds,
        timeout_seconds=timeout_seconds,
    )
    _append_event(
        state_root,
        {
            "event": "submission-result",
            "identity": artifact.identity,
            "local_batch_id": local_batch_id,
            "state": state,
        },
    )
    return state


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plan or run the sealed aggregate FIDBF RELIC campaign"
    )
    parser.add_argument("command", choices=("plan", "run", "status"))
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--export-root", type=Path, default=DEFAULT_EXPORT)
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument("--state-root", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--client-config", type=Path)
    parser.add_argument("--client", type=Path, default=Path("relic-client"))
    parser.add_argument("--signer", type=Path, default=Path("relic-sign-fidbf"))
    parser.add_argument("--analyst-user-id", type=uuid.UUID)
    parser.add_argument("--start-after")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--poll-seconds", type=float, default=15.0)
    parser.add_argument("--admission-timeout", type=float, default=900.0)
    parser.add_argument(
        "--full-hash",
        action="store_true",
        help="rehash every FIDBF during plan (run always hashes before submission)",
    )
    return parser


def _resolve_tool(path: Path, label: str) -> Path:
    if path.parent == Path("."):
        from shutil import which

        resolved = which(str(path))
        if resolved is None:
            raise RelicCampaignError(f"{label} is not on PATH: {path}")
        return Path(resolved)
    resolved = path.expanduser().resolve(strict=False)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise RelicCampaignError(f"{label} is not executable: {resolved}")
    return resolved


def main(argv: Iterable[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    try:
        project_root = arguments.project_root.resolve(strict=True)
        export_root = (
            arguments.export_root
            if arguments.export_root.is_absolute()
            else project_root / arguments.export_root
        )
        ledger = (
            arguments.ledger
            if arguments.ledger.is_absolute()
            else project_root / arguments.ledger
        )
        state_root = (
            arguments.state_root
            if arguments.state_root.is_absolute()
            else project_root / arguments.state_root
        )
        artifacts = iter_export_artifacts(
            project_root, export_root, start_after=arguments.start_after
        )
        if arguments.limit is not None:
            if arguments.limit < 1:
                raise RelicCampaignError("--limit must be positive")
            from itertools import islice

            artifacts = islice(artifacts, arguments.limit)

        if arguments.command == "status":
            batches = list_publication_batches(ledger)
            counts: dict[str, int] = {}
            for batch in batches:
                state = str(batch["state"])
                counts[state] = counts.get(state, 0) + 1
            print(
                json.dumps({"batches": len(batches), "states": counts}, sort_keys=True)
            )
            return 0

        if arguments.command == "plan":
            counts = {"eligible": 0, "quarantined": 0, "already_admitted": 0}
            quarantine: list[dict[str, str]] = []
            identity = (
                _read_client_identity(arguments.client_config.resolve(strict=True))
                if arguments.client_config is not None
                else None
            )
            admitted_sha256s = (
                _admitted_sha256s(ledger, identity.server_url)
                if identity is not None
                else set()
            )
            for artifact in artifacts:
                error = validate_artifact(artifact, hash_object=arguments.full_hash)
                if error is not None:
                    counts["quarantined"] += 1
                    quarantine.append({"identity": artifact.identity, "reason": error})
                elif artifact.object_sha256 in admitted_sha256s:
                    counts["already_admitted"] += 1
                else:
                    counts["eligible"] += 1
            print(json.dumps({"counts": counts, "quarantine": quarantine}, indent=2))
            return 0

        if arguments.client_config is None or arguments.analyst_user_id is None:
            raise RelicCampaignError(
                "run requires --client-config and --analyst-user-id"
            )
        config = arguments.client_config.expanduser().resolve(strict=True)
        identity = _read_client_identity(config)
        client = _resolve_tool(arguments.client, "RELIClient")
        signer = _resolve_tool(arguments.signer, "RELIC signer")
        counts: dict[str, int] = {}
        for artifact in artifacts:
            result = run_artifact(
                artifact,
                analyst_user_id=arguments.analyst_user_id,
                client=client,
                signer=signer,
                config=config,
                identity=identity,
                ledger=ledger,
                state_root=state_root,
                poll_seconds=arguments.poll_seconds,
                timeout_seconds=arguments.admission_timeout,
            )
            counts[result] = counts.get(result, 0) + 1
            print(
                json.dumps(
                    {"identity": artifact.identity, "result": result, "counts": counts},
                    sort_keys=True,
                ),
                flush=True,
            )
            if result not in {"admitted", "quarantined"}:
                break
        return 0
    except (
        OSError,
        sqlite3.Error,
        RelicCampaignError,
        RelicMigrationError,
        RelicPublicationError,
    ) as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
