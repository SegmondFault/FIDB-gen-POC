"""Read-only-first maintenance for reviewed FID queue authorities.

This module deliberately depends on configuration and plan resolution only.  It
does not import the coordinator, open a ledger, or perform an execution-state
transition.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib
from typing import Callable

from .coordinator_config import QueueConfig
from .plan_request import RESOLVED_SCHEMA, queue_identity_digest, resolve_plan
from .toolchain_packs import load_toolchain_pack_catalog

QUEUE_REFRESH_SCHEMA = "fidb-queue-plan-pin-refresh/v1"
_AUTO_MATERIALIZED_ROOT = Path("plans/auto-materialized")
_BATCH_HEADER = re.compile(r"(?m)^\[\[batch\]\]\n")
_PLAN_PIN_FIELD = re.compile(r"(?m)^plan_sha256\s*=")


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _queue_path(root: Path, value: Path) -> Path:
    candidate = value if value.is_absolute() else root / value
    if candidate.is_symlink():
        raise ValueError(f"queue plan-pin refresh refuses a symlinked queue: {value}")
    resolved = candidate.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(
            f"queue plan-pin refresh queue must stay inside the project: {value}"
        ) from error
    if not resolved.is_file():
        raise ValueError(f"queue plan-pin refresh queue is not a file: {relative}")
    if resolved.suffix != ".toml":
        raise ValueError(f"queue plan-pin refresh queue must be TOML: {relative}")
    try:
        relative.relative_to(_AUTO_MATERIALIZED_ROOT)
    except ValueError:
        pass
    else:
        raise ValueError(
            "queue plan-pin refresh refuses auto-generated owner queues; "
            f"rerun fidb-poc auto-batches for {relative}"
        )
    return resolved


def _canonical_plan_path(
    root: Path,
    queue_relative: str,
    batch_id: str,
    value: object,
    normalized: str,
) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"queue plan-pin refresh batch {batch_id} has no plan path in "
            f"{queue_relative}"
        )
    fragment = Path(value)
    if fragment.is_absolute() or ".." in fragment.parts or fragment.as_posix() != value:
        raise ValueError(
            f"queue plan-pin refresh batch {batch_id} has a non-canonical plan path: "
            f"{value}"
        )
    if value != normalized:
        raise ValueError(
            f"queue plan-pin refresh batch {batch_id} plan path mismatch: "
            f"{value} != {normalized}"
        )
    candidate = root / fragment
    if candidate.is_symlink():
        raise ValueError(
            f"queue plan-pin refresh batch {batch_id} refuses a symlinked plan: "
            f"{value}"
        )
    return candidate.resolve()


def _selected_queue_rows(
    batch_id: str,
    matrices: tuple[str, ...] | None,
    plan: dict[str, object],
) -> list[dict[str, object]]:
    if plan.get("schema_version") != RESOLVED_SCHEMA:
        raise ValueError(f"batch {batch_id} did not resolve a supported FID plan")
    raw_matrices = plan.get("matrices")
    raw_cells = plan.get("cells")
    raw_preview = plan.get("queue_preview")
    if not isinstance(raw_matrices, list):
        raise ValueError(f"batch {batch_id} resolved no matrix list")
    if not isinstance(raw_cells, list):
        raise ValueError(f"batch {batch_id} resolved no cell list")
    if not isinstance(raw_preview, list):
        raise ValueError(f"batch {batch_id} resolved no queue preview")

    matrix_ids = {
        str(row["id"]) for row in raw_matrices if isinstance(row, dict) and "id" in row
    }
    if len(matrix_ids) != len(raw_matrices):
        raise ValueError(f"batch {batch_id} resolved invalid or duplicate matrix ids")
    selected_matrices = matrix_ids
    if matrices is not None:
        missing = set(matrices) - matrix_ids
        if missing:
            raise ValueError(
                f"batch {batch_id} selects unknown matrices: {sorted(missing)}"
            )
        selected_matrices = set(matrices)

    selected_cells = [
        row
        for row in raw_cells
        if isinstance(row, dict) and str(row.get("matrix")) in selected_matrices
    ]
    cell_ids = {str(row.get("id")) for row in selected_cells if "id" in row}
    if len(cell_ids) != len(selected_cells):
        raise ValueError(f"batch {batch_id} resolved invalid or duplicate cell ids")
    selected_rows = [
        row
        for row in raw_preview
        if isinstance(row, dict) and str(row.get("base_cell")) in cell_ids
    ]
    for row in selected_rows:
        if row.get("state") not in {"planned", "blocked"}:
            raise ValueError(
                f"batch {batch_id} has unsupported queue row state: "
                f"{row.get('state')!r}"
            )
        for field in ("position", "base_cell", "factor_variants"):
            if field not in row:
                raise ValueError(
                    f"batch {batch_id} queue row is missing required field {field}"
                )
    return selected_rows


def _render_queue_payload(
    root: Path,
    path: Path,
    plan_cache: dict[Path, tuple[str, dict[str, object]]],
    input_digests: dict[Path, str],
    *,
    resolver: Callable[..., dict[str, object]],
    toolchain_catalog: dict[str, object],
    qualification_validation_cache: set[str],
) -> dict[str, object]:
    raw = path.read_bytes()
    queue_relative = str(path.relative_to(root))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(
            f"queue plan-pin refresh queue is not UTF-8: {queue_relative}"
        ) from error
    if "\r" in text or not text.endswith("\n"):
        raise ValueError(
            "queue plan-pin refresh refuses non-canonical line endings: "
            f"{queue_relative}"
        )
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ValueError(
            f"queue plan-pin refresh queue is invalid TOML: {queue_relative}"
        ) from error
    raw_queue = document.get("queue")
    if isinstance(raw_queue, dict) and raw_queue.get("performance_profile") == "auto":
        raise ValueError(
            "queue plan-pin refresh refuses host-dependent automatic performance "
            f"resolution: {queue_relative}"
        )
    config = QueueConfig.load(path, root, verify_plan_sha256=False)
    if config.armed:
        raise ValueError(
            f"queue plan-pin refresh refuses an armed queue: {queue_relative}"
        )
    raw_batches = document.get("batch")
    if not isinstance(raw_batches, list) or len(raw_batches) != len(config.batches):
        raise ValueError(
            f"queue plan-pin refresh queue has an invalid batch list: {queue_relative}"
        )
    by_id = {batch.id: batch for batch in config.batches}
    if len(by_id) != len(config.batches):
        raise ValueError(
            f"queue plan-pin refresh queue has duplicate batch ids: {queue_relative}"
        )

    headers = list(_BATCH_HEADER.finditer(text))
    if len(headers) != len(raw_batches):
        raise ValueError(
            "queue plan-pin refresh refuses non-canonical batch tables: "
            f"{queue_relative}"
        )
    prefix = text[: headers[0].start()]
    blocks = [
        (
            text[header.start() : headers[index + 1].start()]
            if index + 1 < len(headers)
            else text[header.start() :]
        )
        for index, header in enumerate(headers)
    ]

    changes: list[str] = []
    pinned_batches = 0
    batch_rows: list[dict[str, object]] = []
    rendered_blocks: list[str] = []
    for raw_batch, block in zip(raw_batches, blocks, strict=True):
        if not isinstance(raw_batch, dict):
            raise ValueError(
                f"queue plan-pin refresh queue contains a non-table batch: "
                f"{queue_relative}"
            )
        batch_id = raw_batch.get("id")
        if not isinstance(batch_id, str) or batch_id not in by_id:
            raise ValueError(
                f"queue plan-pin refresh queue contains an unknown batch: "
                f"{queue_relative}"
            )
        batch = by_id[batch_id]
        plan_path = _canonical_plan_path(
            root,
            queue_relative,
            batch_id,
            raw_batch.get("plan"),
            batch.plan_path,
        )
        plan_line = f"plan = {json.dumps(batch.plan_path, ensure_ascii=False)}\n"
        if block.count(plan_line) != 1:
            raise ValueError(
                f"queue plan-pin refresh batch {batch_id} has a non-canonical plan "
                f"field in {queue_relative}"
            )

        cached = plan_cache.get(plan_path)
        if cached is None:
            before_plan_sha256 = _sha256_file(plan_path)
            resolved = resolver(
                plan_path,
                root,
                _toolchain_catalog=toolchain_catalog,
                _qualification_validation_cache=qualification_validation_cache,
            )
            after_plan_sha256 = _sha256_file(plan_path)
            if before_plan_sha256 != after_plan_sha256:
                raise ValueError(
                    f"queue plan-pin refresh plan changed during resolution: "
                    f"{batch.plan_path}"
                )
            cached = (after_plan_sha256, resolved)
            plan_cache[plan_path] = cached
            input_digests[plan_path] = after_plan_sha256
        actual_plan_sha256, resolved = cached
        selected_rows = _selected_queue_rows(batch_id, batch.matrices, resolved)
        actual_executions = len(selected_rows)
        actual_queue_digest = queue_identity_digest(selected_rows)
        if batch.executions is not None and batch.executions != actual_executions:
            raise ValueError(
                f"batch {batch_id} resolved {actual_executions} queue rows; "
                f"expected {batch.executions}"
            )
        if batch.queue_digest is not None and batch.queue_digest != actual_queue_digest:
            raise ValueError(
                f"batch {batch_id} queue_digest mismatch: expected "
                f"{batch.queue_digest}, got {actual_queue_digest}"
            )

        changed = False
        if batch.plan_sha256 is not None:
            pinned_batches += 1
            if batch.executions is None or batch.queue_digest is None:
                raise ValueError(
                    f"batch {batch_id} plan pin requires existing executions and "
                    "queue_digest fields"
                )
            old_line = f'plan_sha256 = "{batch.plan_sha256}"\n'
            if block.count(old_line) != 1 or len(_PLAN_PIN_FIELD.findall(block)) != 1:
                raise ValueError(
                    f"queue plan-pin refresh batch {batch_id} has a non-canonical "
                    f"plan_sha256 field in {queue_relative}"
                )
            if batch.plan_sha256 != actual_plan_sha256:
                new_line = f'plan_sha256 = "{actual_plan_sha256}"\n'
                block = block.replace(old_line, new_line, 1)
                changes.append(batch_id)
                changed = True
        elif _PLAN_PIN_FIELD.search(block):
            raise ValueError(
                f"queue plan-pin refresh found an unparsed plan_sha256 field for "
                f"{batch_id}"
            )
        rendered_blocks.append(block)
        batch_rows.append(
            {
                "id": batch_id,
                "plan": batch.plan_path,
                "plan_sha256": actual_plan_sha256,
                "queue_digest": actual_queue_digest,
                "executions": actual_executions,
                "pinned": batch.plan_sha256 is not None,
                "changed": changed,
            }
        )

    if len(_PLAN_PIN_FIELD.findall(text)) != pinned_batches:
        raise ValueError(
            "queue plan-pin refresh refuses unparsed or duplicated plan_sha256 "
            f"fields in {queue_relative}"
        )
    payload = (prefix + "".join(rendered_blocks)).encode("utf-8")
    return {
        "path": queue_relative,
        "state": "stale" if changes else "current",
        "changed_batch_ids": changes,
        "before_sha256": _sha256_bytes(raw),
        "after_sha256": _sha256_bytes(payload),
        "batches": batch_rows,
        "pinned_batches": pinned_batches,
        "payload": payload,
        "mode": stat.S_IMODE(path.stat().st_mode),
    }


def _durable_replace(path: Path, payload: bytes, mode: int) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def refresh_queue_plan_pins(
    project_root: str | Path,
    queue_paths: list[Path],
    *,
    write: bool = False,
    _resolver: Callable[..., dict[str, object]] | None = None,
) -> dict[str, object]:
    """Validate and optionally refresh exact plan pins in reviewed queues."""

    if not isinstance(write, bool):
        raise ValueError("queue plan-pin refresh write mode must be a boolean")
    root = Path(project_root).expanduser().resolve()
    if not queue_paths:
        raise ValueError("queue plan-pin refresh requires at least one --queue")
    paths = [_queue_path(root, path) for path in queue_paths]
    if len(set(paths)) != len(paths):
        raise ValueError("queue plan-pin refresh queue paths must be unique")

    # Resolve and validate every queue and referenced plan before replacing any
    # queue file.  These caches mirror ordinary coordinator resolution without
    # constructing or opening coordinator execution state.
    resolver = resolve_plan if _resolver is None else _resolver
    toolchain_catalog = load_toolchain_pack_catalog(root)
    qualification_validation_cache: set[str] = set()
    plan_cache: dict[Path, tuple[str, dict[str, object]]] = {}
    input_digests = {path: _sha256_file(path) for path in paths}
    rows = [
        _render_queue_payload(
            root,
            path,
            plan_cache,
            input_digests,
            resolver=resolver,
            toolchain_catalog=toolchain_catalog,
            qualification_validation_cache=qualification_validation_cache,
        )
        for path in paths
    ]
    stale = [row for row in rows if row["state"] == "stale"]

    if write:
        for input_path, expected_sha256 in input_digests.items():
            if _sha256_file(input_path) != expected_sha256:
                raise ValueError(
                    "queue plan-pin refresh input changed before publication: "
                    f"{input_path.relative_to(root)}"
                )
        for row in stale:
            path = root / str(row["path"])
            if _sha256_file(path) != row["before_sha256"]:
                raise ValueError(
                    "queue plan-pin refresh queue changed before publication: "
                    f"{row['path']}"
                )
            for batch in row["batches"]:
                plan_path = root / str(batch["plan"])
                if _sha256_file(plan_path) != batch["plan_sha256"]:
                    raise ValueError(
                        "queue plan-pin refresh plan changed before queue "
                        f"publication: {batch['plan']}"
                    )
            _durable_replace(path, row["payload"], int(row["mode"]))

    public_rows = [
        {key: value for key, value in row.items() if key not in {"payload", "mode"}}
        for row in rows
    ]
    return {
        "schema_version": QUEUE_REFRESH_SCHEMA,
        "state": (
            "written-current"
            if write and stale
            else "current" if not stale else "stale"
        ),
        "write": write,
        "summary": {
            "queues": len(rows),
            "current": len(rows) - len(stale),
            "stale": len(stale),
            "written": len(stale) if write else 0,
            "batches": sum(len(row["batches"]) for row in rows),
            "pinned_batches": sum(int(row["pinned_batches"]) for row in rows),
            "changed_pins": sum(len(row["changed_batch_ids"]) for row in rows),
        },
        "queues": public_rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fidb-poc queue refresh-plan-pins")
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--queue",
        action="append",
        type=Path,
        default=[],
        help="explicit reviewed queue to validate and refresh; repeat as needed",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        document = refresh_queue_plan_pins(
            arguments.project_root,
            arguments.queue,
            write=arguments.write,
        )
        print(json.dumps(document, indent=2, sort_keys=True))
        if arguments.check and document["state"] != "current":
            return 1
        return 0
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
