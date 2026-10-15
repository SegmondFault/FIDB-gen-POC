"""Durable admission and global worker-allocation evidence for C10 BSim."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Mapping

ARM_SCHEMA = "fidb-bsim-c10-arm-admission/v2"
LIBRARY_SCHEMA = "fidb-bsim-c10-library-admission/v2"
ALLOCATION_SCHEMA = "fidb-bsim-c10-allocation-generation/v1"
TYPED_CANARY_SCHEMA = "fidb-bsim-c10-typed-canary-admission/v1"


class BSimAdmissionError(ValueError):
    """A durable BSim admission document is absent, stale, or inconsistent."""


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(domain: str, value: object) -> str:
    return hashlib.sha256(
        domain.encode("ascii") + b"\0" + canonical_bytes(value)
    ).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _sha(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise BSimAdmissionError(f"{label} must be a lowercase SHA-256")
    return value


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise BSimAdmissionError(f"{label} must be a positive integer")
    return value


def _relative_file(root: Path, path: Path, label: str) -> dict[str, object]:
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root.resolve())
    except ValueError as error:
        raise BSimAdmissionError(f"{label} escapes the project root") from error
    if not resolved.is_file() or resolved.is_symlink():
        raise BSimAdmissionError(f"{label} is unavailable or unsafe: {resolved}")
    return {
        "path": relative.as_posix(),
        "bytes": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def _validate_reference(
    root: Path, reference: object, expected: Path, label: str
) -> dict[str, object]:
    if not isinstance(reference, dict) or set(reference) != {"path", "bytes", "sha256"}:
        raise BSimAdmissionError(f"{label} reference is invalid")
    observed = dict(reference)
    expected_reference = _relative_file(root, expected, label)
    if observed != expected_reference:
        raise BSimAdmissionError(f"{label} identity changed")
    return observed


def write_json_exclusive(path: Path, document: Mapping[str, Any]) -> None:
    """Publish one complete receipt without replacing any prior evidence."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.exists() or path.is_symlink():
        raise BSimAdmissionError(f"admission receipt already exists: {path}")
    body = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".part", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(body)
            destination.flush()
            os.fsync(destination.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise BSimAdmissionError(
                f"admission receipt already exists: {path}"
            ) from error
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise BSimAdmissionError(f"{label} is unavailable or unsafe: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimAdmissionError(f"{label} is unreadable: {path}") from error
    if not isinstance(value, dict):
        raise BSimAdmissionError(f"{label} must be an object")
    return value


def assert_no_chain(config: Any) -> None:
    schedule = config.operations.schedule
    if (
        config.max_workers > 10
        or schedule.chain_batches
        or schedule.tail_fill.enabled
        or schedule.tail_fill.max_active_blocks != 1
    ):
        raise BSimAdmissionError("BSim queue weakens the ten-worker/no-chain policy")


def build_arm_receipt(
    *,
    root: Path,
    state: Path,
    queue: Path,
    predecessor_queue: Path,
    plan: Path,
    manifest: Path,
    preflight: Path,
    config: Any,
    source_sync_generation: int,
    armed_sync_generation: int,
    expected_active_jobs: int,
) -> dict[str, Any]:
    assert_no_chain(config)
    source_generation = _positive(source_sync_generation, "source sync generation")
    target_generation = _positive(armed_sync_generation, "armed sync generation")
    if source_generation != 1 or target_generation != 2:
        raise BSimAdmissionError(
            "BSim arm must be the exact coordinator transition from generation 1 to 2"
        )
    core = {
        "schema_version": ARM_SCHEMA,
        "state_path": state.resolve().relative_to(root.resolve()).as_posix(),
        "queue": _relative_file(root, queue, "armed queue"),
        "predecessor_queue": _relative_file(
            root, predecessor_queue, "disarmed predecessor queue"
        ),
        "plan": _relative_file(root, plan, "generated plan"),
        "manifest": _relative_file(root, manifest, "materialized manifest"),
        "preflight": _relative_file(root, preflight, "preflight receipt"),
        "source_sync_generation": source_generation,
        "armed_sync_generation": target_generation,
        "expected_active_jobs": _positive(expected_active_jobs, "active jobs"),
        "max_workers": config.max_workers,
        "batch_order": list(config.batch_order),
        "chain_batches": False,
        "max_active_blocks": 1,
    }
    return {**core, "arm_id": canonical_sha256("fidb-bsim-c10-arm-admission-v2", core)}


def ensure_arm_receipt(path: Path, document: Mapping[str, Any]) -> None:
    """Create or exact-compare one deterministic guarded-arm receipt."""

    arm_id = document.get("arm_id")
    if not isinstance(arm_id, str) or path.name != f"{arm_id}.json":
        raise BSimAdmissionError("arm receipt path differs from its identity")
    if path.exists() or path.is_symlink():
        if load_json(path, "arm receipt") != dict(document):
            raise BSimAdmissionError("arm receipt identity conflict")
        return
    try:
        write_json_exclusive(path, document)
    except BSimAdmissionError:
        if not path.is_file() or load_json(path, "arm receipt") != dict(document):
            raise


def build_typed_canary_admission(
    *,
    root: Path,
    state: Path,
    queue: Path,
    plan: Path,
    manifest: Path,
    config: Any,
    descriptor: Mapping[str, Any],
) -> dict[str, Any]:
    """Build the isolated one-cell typed execution admission."""

    assert_no_chain(config)
    if (
        not config.armed
        or config.max_workers != 1
        or list(config.batch_order) != ["typed-canary-sqlite"]
        or descriptor.get("schema_version") != "fidb-bsim-c10-typed-canary/v1"
        or descriptor.get("chunk_id") != "canary-02-sqlite"
        or descriptor.get("expected_cells") != 1
        or descriptor.get("max_workers") != 1
        or descriptor.get("production_admission_effect") != "none"
        or descriptor.get("counts_toward_stratum_qualification") is not False
    ):
        raise BSimAdmissionError("typed-canary admission authority is invalid")
    core = {
        "schema_version": TYPED_CANARY_SCHEMA,
        "state_path": state.resolve().relative_to(root.resolve()).as_posix(),
        "queue": _relative_file(root, queue, "typed-canary queue"),
        "plan": _relative_file(root, plan, "generated plan"),
        "manifest": _relative_file(root, manifest, "materialized manifest"),
        "batch_id": "typed-canary-sqlite",
        "chunk_id": descriptor["chunk_id"],
        "source_cell_id": descriptor["source_cell_id"],
        "sync_generation": 1,
        "expected_jobs": 1,
        "max_workers": 1,
        "chain_batches": False,
        "lookahead_allowed": False,
        "production_admission_effect": "none",
        "counts_toward_stratum_qualification": False,
    }
    return {
        **core,
        "admission_id": canonical_sha256(
            "fidb-bsim-c10-typed-canary-admission-v1", core
        ),
    }


def ensure_typed_canary_admission(path: Path, document: Mapping[str, Any]) -> None:
    admission_id = document.get("admission_id")
    if not isinstance(admission_id, str) or path.name != f"{admission_id}.json":
        raise BSimAdmissionError(
            "typed-canary admission path differs from its identity"
        )
    if path.exists() or path.is_symlink():
        if load_json(path, "typed-canary admission") != dict(document):
            raise BSimAdmissionError("typed-canary admission identity conflict")
        return
    try:
        write_json_exclusive(path, document)
    except BSimAdmissionError:
        if not path.is_file() or load_json(path, "typed-canary admission") != dict(
            document
        ):
            raise


def validate_typed_canary_admission(
    *,
    root: Path,
    receipt_path: Path,
    state: Path,
    queue: Path,
    plan: Path,
    manifest: Path,
    config: Any,
    descriptor: Mapping[str, Any],
    status: Mapping[str, Any],
    block: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    receipt = load_json(receipt_path, "typed-canary admission")
    expected = build_typed_canary_admission(
        root=root,
        state=state,
        queue=queue,
        plan=plan,
        manifest=manifest,
        config=config,
        descriptor=descriptor,
    )
    if receipt != expected:
        raise BSimAdmissionError("typed-canary admission differs from authority")
    expected_path = (
        state.resolve().parent / "admissions" / f"{receipt['admission_id']}.json"
    )
    if receipt_path.resolve() != expected_path:
        raise BSimAdmissionError("typed-canary admission path differs from identity")
    if (
        status.get("sync_generation") != 1
        or status.get("armed") is not True
        or status.get("config_sha256") != receipt["queue"]["sha256"]
        or status.get("arm_authority_id") != receipt["admission_id"]
        or sum(int(value) for value in status.get("counts", {}).values()) != 1
    ):
        raise BSimAdmissionError("typed-canary admission differs from coordinator")
    if block is not None and (
        block.get("active") is not True
        or block.get("batch_id") != receipt["batch_id"]
        or block.get("admission_id") != receipt["admission_id"]
        or block.get("claim_batch_ids") != [receipt["batch_id"]]
        or block.get("lookahead", {}).get("active") is True
    ):
        raise BSimAdmissionError("typed-canary execution block differs from admission")
    return receipt


def validate_arm_receipt(
    *,
    root: Path,
    receipt_path: Path,
    state: Path,
    queue: Path,
    predecessor_queue: Path,
    plan: Path,
    manifest: Path,
    config: Any,
    status: Mapping[str, Any],
) -> dict[str, Any]:
    assert_no_chain(config)
    receipt = load_json(receipt_path, "arm receipt")
    expected_keys = {
        "schema_version",
        "state_path",
        "queue",
        "predecessor_queue",
        "plan",
        "manifest",
        "preflight",
        "source_sync_generation",
        "armed_sync_generation",
        "expected_active_jobs",
        "max_workers",
        "batch_order",
        "chain_batches",
        "max_active_blocks",
        "arm_id",
    }
    if set(receipt) != expected_keys or receipt.get("schema_version") != ARM_SCHEMA:
        raise BSimAdmissionError("arm receipt field set or schema is invalid")
    source_generation = _positive(
        receipt.get("source_sync_generation"), "source sync generation"
    )
    target_generation = _positive(
        receipt.get("armed_sync_generation"), "armed sync generation"
    )
    if source_generation != 1 or target_generation != 2:
        raise BSimAdmissionError(
            "BSim arm must be the exact coordinator transition from generation 1 to 2"
        )
    if (
        receipt.get("state_path")
        != state.resolve().relative_to(root.resolve()).as_posix()
    ):
        raise BSimAdmissionError("arm receipt binds a different coordinator")
    _validate_reference(root, receipt.get("queue"), queue, "armed queue")
    _validate_reference(
        root,
        receipt.get("predecessor_queue"),
        predecessor_queue,
        "disarmed predecessor queue",
    )
    _validate_reference(root, receipt.get("plan"), plan, "generated plan")
    _validate_reference(
        root, receipt.get("manifest"), manifest, "materialized manifest"
    )
    preflight = receipt.get("preflight")
    if not isinstance(preflight, dict) or "path" not in preflight:
        raise BSimAdmissionError("arm receipt lacks its preflight binding")
    _validate_reference(
        root, preflight, root / str(preflight["path"]), "preflight receipt"
    )
    if (
        target_generation != status.get("sync_generation")
        or receipt.get("expected_active_jobs")
        != sum(int(value) for value in status.get("counts", {}).values())
        or receipt.get("max_workers") != config.max_workers
        or receipt.get("batch_order") != list(config.batch_order)
        or receipt.get("chain_batches") is not False
        or receipt.get("max_active_blocks") != 1
        or status.get("armed") is not True
    ):
        raise BSimAdmissionError("arm receipt differs from durable coordinator state")
    core = {key: value for key, value in receipt.items() if key != "arm_id"}
    if receipt.get("arm_id") != canonical_sha256(
        "fidb-bsim-c10-arm-admission-v2", core
    ):
        raise BSimAdmissionError("arm receipt identity is invalid")
    if status.get("arm_authority_id") != receipt.get("arm_id"):
        raise BSimAdmissionError(
            "arm receipt differs from the durable coordinator arm authority"
        )
    if receipt_path.name != f"{receipt['arm_id']}.json":
        raise BSimAdmissionError("arm receipt path differs from its identity")
    return receipt


def build_library_admission(
    *,
    root: Path,
    arm_receipt: Path,
    batch_id: str,
    chunk_id: str,
    sync_generation: int,
    expected_batch_jobs: int,
) -> dict[str, Any]:
    generation = _positive(sync_generation, "sync generation")
    if generation != 2:
        raise BSimAdmissionError(
            "BSim library admission requires exact sync generation 2"
        )
    core = {
        "schema_version": LIBRARY_SCHEMA,
        "arm_receipt": _relative_file(root, arm_receipt, "arm receipt"),
        "batch_id": batch_id,
        "chunk_id": chunk_id,
        "sync_generation": generation,
        "expected_batch_jobs": _positive(expected_batch_jobs, "batch jobs"),
        "chain_batches": False,
        "lookahead_allowed": False,
    }
    return {
        **core,
        "admission_id": canonical_sha256("fidb-bsim-c10-library-admission-v2", core),
    }


def ensure_library_admission(path: Path, document: Mapping[str, Any]) -> None:
    """Create or exact-compare one deterministic library admission."""

    admission_id = document.get("admission_id")
    if not isinstance(admission_id, str) or path.name != f"{admission_id}.json":
        raise BSimAdmissionError("library-admission path differs from its identity")
    if path.exists() or path.is_symlink():
        if load_json(path, "library-admission receipt") != dict(document):
            raise BSimAdmissionError("library-admission identity conflict")
        return
    try:
        write_json_exclusive(path, document)
    except BSimAdmissionError:
        if not path.is_file() or load_json(path, "library-admission receipt") != dict(
            document
        ):
            raise


def validate_library_admission(
    *,
    root: Path,
    receipt_path: Path,
    arm_receipt: Path,
    block: Mapping[str, Any],
    status: Mapping[str, Any],
    expected_chunk_id: str,
    expected_batch_jobs: int,
) -> dict[str, Any]:
    receipt = load_json(receipt_path, "library-admission receipt")
    if receipt.get("schema_version") != LIBRARY_SCHEMA:
        raise BSimAdmissionError("unsupported library-admission schema")
    expected_keys = {
        "schema_version",
        "arm_receipt",
        "batch_id",
        "chunk_id",
        "sync_generation",
        "expected_batch_jobs",
        "chain_batches",
        "lookahead_allowed",
        "admission_id",
    }
    if set(receipt) != expected_keys:
        raise BSimAdmissionError("library-admission field set is invalid")
    if receipt.get("sync_generation") != 2:
        raise BSimAdmissionError(
            "BSim library admission requires exact sync generation 2"
        )
    _validate_reference(root, receipt.get("arm_receipt"), arm_receipt, "arm receipt")
    if (
        receipt.get("admission_id") != block.get("admission_id")
        or receipt.get("batch_id") != block.get("batch_id")
        or receipt.get("chunk_id") != expected_chunk_id
        or receipt.get("sync_generation") != status.get("sync_generation")
        or receipt.get("expected_batch_jobs") != expected_batch_jobs
        or receipt.get("chain_batches") is not False
        or receipt.get("lookahead_allowed") is not False
        or block.get("claim_batch_ids") != [receipt.get("batch_id")]
        or (
            isinstance(block.get("lookahead"), dict)
            and block["lookahead"].get("active")
        )
        or block.get("tails") not in (None, [])
    ):
        raise BSimAdmissionError("library admission differs from the active block")
    core = {key: value for key, value in receipt.items() if key != "admission_id"}
    if receipt.get("admission_id") != canonical_sha256(
        "fidb-bsim-c10-library-admission-v2", core
    ):
        raise BSimAdmissionError("library-admission identity is invalid")
    if receipt_path.name != f"{receipt['admission_id']}.json":
        raise BSimAdmissionError("library-admission path differs from its identity")
    return receipt


def ensure_allocation_generation(
    *,
    root: Path,
    runtime_root: Path,
    admission: Mapping[str, Any],
    queue_sha256: str,
    plan_sha256: str,
    manifest_sha256: str,
    resolved_workers: int,
) -> tuple[str, Path]:
    """Create or exact-compare the single worker cap for one admission."""

    core = {
        "schema_version": ALLOCATION_SCHEMA,
        "admission_id": admission.get("admission_id"),
        "batch_id": admission.get("batch_id"),
        "chunk_id": admission.get("chunk_id"),
        "sync_generation": admission.get("sync_generation"),
        "queue_sha256": _sha(queue_sha256, "queue SHA-256"),
        "plan_sha256": _sha(plan_sha256, "plan SHA-256"),
        "manifest_sha256": _sha(manifest_sha256, "manifest SHA-256"),
        "resolved_workers": _positive(resolved_workers, "resolved workers"),
        "hard_max_workers": 10,
    }
    if core["resolved_workers"] > core["hard_max_workers"]:
        raise BSimAdmissionError("allocation exceeds the global worker cap")
    generation_identity = {
        key: value
        for key, value in core.items()
        if key not in {"resolved_workers", "hard_max_workers"}
    }
    generation_id = canonical_sha256(
        "fidb-bsim-c10-allocation-generation-v1", generation_identity
    )
    document = {**core, "generation_id": generation_id}
    path = runtime_root / "allocation-generations" / f"{generation_id}.json"
    if path.exists() or path.is_symlink():
        if load_json(path, "allocation generation") != document:
            raise BSimAdmissionError("allocation generation identity conflict")
    else:
        try:
            write_json_exclusive(path, document)
        except BSimAdmissionError:
            if (
                not path.is_file()
                or load_json(path, "allocation generation") != document
            ):
                raise
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError as error:
        raise BSimAdmissionError(
            "allocation generation escapes project root"
        ) from error
    return generation_id, path
