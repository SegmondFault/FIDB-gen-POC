"""Supported mutable ledger operations for the bounded C10 BSim campaign.

The reviewed plan and materialized manifest are immutable intent.  This module
owns every mutation of the separate v2 SQLite work ledger; callers must never
edit that database directly.  Jobs are claimed one at a time so a supervisor
can stop scheduling immediately after the first failed cell.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tomllib
from typing import Any, Iterator, Mapping

from fidb_poc.bsim_evidence import iter_vector_index

SCHEMA_VERSION = "fidb-bsim-c10-work-ledger/v2"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def production_scope_library_order(
    manifest: Mapping[str, Any],
    full_library_order: list[str] | tuple[str, ...],
    expected_cells_per_library: int,
) -> tuple[str, ...]:
    """Return and validate the ordered library scope admitted to production.

    The materialized manifest retains the complete C10 census as provenance,
    while ``production_scope`` may admit an ordered, whole-library subset.  A
    missing scope preserves the historical full-C10 behaviour.
    """

    full_order = tuple(full_library_order)
    raw_scope = manifest.get("production_scope")
    if raw_scope is None:
        return full_order
    scope = _mapping(raw_scope, "manifest production_scope")
    selected = scope.get("selected_libraries")
    excluded = scope.get("excluded_libraries")
    if not isinstance(selected, list) or not isinstance(excluded, list):
        raise ValueError("production scope library lists are invalid")
    selected_order = tuple(selected)
    excluded_order = tuple(excluded)
    expected_selected = tuple(
        library_id for library_id in full_order if library_id in selected_order
    )
    expected_excluded = tuple(
        library_id for library_id in full_order if library_id not in selected_order
    )
    if (
        scope.get("schema_version") != "fidb-bsim-production-scope/v1"
        or scope.get("mode") != "ordered-library-subset"
        or not selected_order
        or len(set(selected_order)) != len(selected_order)
        or selected_order != expected_selected
        or excluded_order != expected_excluded
        or set(selected_order).intersection(excluded_order)
        or set(selected_order).union(excluded_order) != set(full_order)
        or scope.get("production_cells")
        != len(selected_order) * expected_cells_per_library
    ):
        raise ValueError("production scope is not an exact ordered library subset")
    return selected_order


def project_qualification_chunks(
    chunks: dict[str, dict[str, Any]],
    order: list[str] | tuple[str, ...],
    work_items: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Return the non-overlapping qualification-ledger view of fixed chunks.

    A successor production manifest may deliberately repeat each scratch canary
    in its complete 222-cell production library batch. The qualification ledger
    owns only the scratch canary executions, so its pending production
    placeholders exclude those ten cells. The production coordinator consumes
    the unmodified manifest and therefore still runs all 222 cells.

    Older manifests whose chunks already partition the population are returned
    unchanged apart from defensive copies.
    """

    projected = {
        chunk_id: {
            **chunk,
            "source_cell_ids": list(chunk["source_cell_ids"]),
        }
        for chunk_id, chunk in chunks.items()
    }
    expected = set(work_items)
    selected = [
        source_id
        for chunk_id in order
        for source_id in projected[chunk_id]["source_cell_ids"]
    ]
    if len(selected) == len(set(selected)) and set(selected) == expected:
        return projected

    canary_by_pair: dict[tuple[str, str], str] = {}
    production_selected: list[str] = []
    for chunk_id in order:
        chunk = projected[chunk_id]
        pair = (chunk["library_id"], chunk["workload_stratum_id"])
        source_ids = chunk["source_cell_ids"]
        if chunk["kind"] == "canary":
            if len(source_ids) != 1 or pair in canary_by_pair:
                raise ValueError(
                    "qualification projection requires one canary per stratum"
                )
            canary_by_pair[pair] = source_ids[0]
        elif chunk["kind"] == "production":
            production_selected.extend(source_ids)

    if (
        len(production_selected) != len(set(production_selected))
        or set(production_selected) != expected
    ):
        raise ValueError(
            "overlapping qualification chunks require production to cover "
            "the exact population"
        )

    for chunk_id in order:
        chunk = projected[chunk_id]
        if chunk["kind"] != "production":
            continue
        pair = (chunk["library_id"], chunk["workload_stratum_id"])
        canary_id = canary_by_pair.get(pair)
        if canary_id is None or canary_id not in chunk["source_cell_ids"]:
            raise ValueError(
                "production chunk does not contain its qualification canary"
            )
        source_ids = [
            source_id
            for source_id in chunk["source_cell_ids"]
            if source_id != canary_id
        ]
        if not source_ids:
            raise ValueError("qualification production projection is empty")
        chunk["source_cell_ids"] = source_ids
        chunk["cell_count"] = len(source_ids)

    selected = [
        source_id
        for chunk_id in order
        for source_id in projected[chunk_id]["source_cell_ids"]
    ]
    if len(selected) != len(set(selected)) or set(selected) != expected:
        raise ValueError(
            "qualification chunk projection does not partition the population"
        )
    return projected


def project_successor_qualification_chunks(
    chunks: dict[str, dict[str, Any]],
    order: list[str] | tuple[str, ...],
    work_items: Mapping[str, Mapping[str, Any]],
    continuation: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Build a complete scratch-only ledger view for a tail continuation.

    The successor production coordinator owns only the unfinished predecessor
    cells.  Qualification still exercises one canary for every source stratum,
    so its legacy ledger receives deterministic placeholders for the remaining
    non-canary cells.  These derived chunks are never production authority.
    """

    source_ids = continuation.get("source_cell_ids")
    selected_cells = continuation.get("selected_cells")
    production_ids = [
        source_id
        for chunk_id in order
        if chunks[chunk_id]["kind"] == "production"
        for source_id in chunks[chunk_id]["source_cell_ids"]
    ]
    if (
        continuation.get("schema_version") != "fidb-bsim-successor-continuation/v1"
        or not isinstance(source_ids, list)
        or source_ids != production_ids
        or selected_cells != len(source_ids)
        or not source_ids
        or not set(source_ids) < set(work_items)
    ):
        raise ValueError("successor qualification continuation is not exact")

    target_pairs = {
        (
            work_items[source_id]["library_id"],
            work_items[source_id]["workload_stratum_id"],
        )
        for source_id in source_ids
    }
    canaries = [
        chunks[chunk_id]
        for chunk_id in order
        if chunks[chunk_id]["kind"] == "canary"
        and (
            chunks[chunk_id]["library_id"],
            chunks[chunk_id]["workload_stratum_id"],
        )
        in target_pairs
    ]
    pairs: list[tuple[str, str]] = []
    projected: dict[str, dict[str, Any]] = {}
    projected_order: list[str] = []
    for chunk in canaries:
        pair = (chunk["library_id"], chunk["workload_stratum_id"])
        if len(chunk["source_cell_ids"]) != 1 or pair in pairs:
            raise ValueError("successor qualification requires one canary per stratum")
        pairs.append(pair)
        chunk_id = str(chunk["chunk_id"])
        projected[chunk_id] = {
            **chunk,
            "source_cell_ids": list(chunk["source_cell_ids"]),
        }
        projected_order.append(chunk_id)

    for ordinal, (library_id, stratum_id) in enumerate(pairs, start=1):
        canary_id = projected[projected_order[ordinal - 1]]["source_cell_ids"][0]
        remaining = [
            source_id
            for source_id, work_item in work_items.items()
            if (
                work_item["library_id"],
                work_item["workload_stratum_id"],
            )
            == (library_id, stratum_id)
            and source_id != canary_id
        ]
        if not remaining:
            raise ValueError("successor qualification production projection is empty")
        chunk_id = f"qualification-production-{ordinal:02d}-{library_id}"
        if chunk_id in projected:
            raise ValueError("successor qualification chunk identity collides")
        projected[chunk_id] = {
            "chunk_id": chunk_id,
            "kind": "production",
            "library_id": library_id,
            "workload_stratum_id": stratum_id,
            "cell_count": len(remaining),
            "source_cell_ids": remaining,
            "qualification_only": True,
        }
        projected_order.append(chunk_id)

    selected = [
        source_id
        for chunk_id in projected_order
        for source_id in projected[chunk_id]["source_cell_ids"]
    ]
    expected = {
        source_id
        for source_id, work_item in work_items.items()
        if (work_item["library_id"], work_item["workload_stratum_id"]) in target_pairs
    }
    if len(selected) != len(set(selected)) or set(selected) != expected:
        raise ValueError(
            "successor qualification projection does not partition the population"
        )
    return projected, projected_order


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _nonempty(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a table/object")
    return value


def _positive_integer(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _resolve_inside(project_root: Path, value: object, label: str) -> Path:
    spelling = _nonempty(value, label)
    candidate = Path(spelling)
    resolved = (
        candidate.expanduser().resolve()
        if candidate.is_absolute()
        else (project_root / candidate).resolve()
    )
    try:
        resolved.relative_to(project_root)
    except ValueError as error:
        raise ValueError(f"{label} escapes the project root") from error
    return resolved


def _relative_path(path: Path, project_root: Path) -> str:
    return path.relative_to(project_root).as_posix()


def _connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    if read_only:
        connection = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
    else:
        connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


@contextmanager
def _write_transaction(path: Path) -> Iterator[sqlite3.Connection]:
    connection = _connect(path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _event(
    connection: sqlite3.Connection,
    event_type: str,
    detail: dict[str, Any],
    *,
    chunk_id: str | None = None,
    source_cell_id: str | None = None,
) -> None:
    connection.execute(
        "INSERT INTO event(created_at,event_type,chunk_id,source_cell_id,detail_json) "
        "VALUES (?,?,?,?,?)",
        (
            utc_now(),
            event_type,
            chunk_id,
            source_cell_id,
            json.dumps(detail, sort_keys=True, separators=(",", ":")),
        ),
    )


def _load_authority(
    ledger: Path,
    schema: Path,
    manifest_path: Path,
    plan_path: Path,
    campaign_id: str,
) -> dict[str, Any]:
    plan_path = plan_path.expanduser().resolve()
    schema = schema.expanduser().resolve()
    manifest_path = manifest_path.expanduser().resolve()
    try:
        plan = tomllib.loads(plan_path.read_text(encoding="utf-8"))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, json.JSONDecodeError) as error:
        raise ValueError("C10 plan or manifest is unreadable") from error
    if not isinstance(manifest, dict):
        raise ValueError("C10 manifest must be an object")

    execution = _mapping(plan.get("execution"), "plan execution")
    raw_qualification_execution = plan.get("qualification_execution")
    qualification_execution = (
        _mapping(raw_qualification_execution, "plan qualification execution")
        if raw_qualification_execution is not None
        else execution
    )
    project_root_value = execution.get("project_root")
    project_root = (
        Path(str(project_root_value)).expanduser().resolve()
        if project_root_value is not None
        else plan_path.parent.parent.resolve()
    )
    for authority_path, label in (
        (plan_path, "plan"),
        (manifest_path, "manifest"),
        (schema, "work-ledger schema"),
    ):
        try:
            authority_path.relative_to(project_root)
        except ValueError as error:
            raise ValueError(f"{label} is outside the project root") from error

    plan_campaign_id = plan.get("campaign_id", plan.get("id"))
    if campaign_id != _nonempty(plan_campaign_id, "plan campaign_id"):
        raise ValueError("requested campaign ID differs from the plan")
    if manifest.get("campaign_id") != campaign_id:
        raise ValueError("manifest campaign ID differs from the plan")
    if plan.get("schema_version") != "fidb-bsim-backfill-plan/v2":
        raise ValueError("unsupported C10 plan schema")
    if plan.get("state") != "approved-disarmed":
        raise ValueError("C10 initialization requires an approved-disarmed plan")
    if manifest.get("schema_version") != "fidb-bsim-c10-materialized-work-plan/v1":
        raise ValueError("unsupported C10 manifest schema")
    if manifest.get("state") not in {None, "materialized-disarmed"}:
        raise ValueError("C10 initialization requires a disarmed manifest")

    plan_digest = sha256_file(plan_path)
    manifest_digest = sha256_file(manifest_path)
    manifest_plan = _mapping(manifest.get("plan"), "manifest plan binding")
    bound_plan_path = _resolve_inside(
        project_root, manifest_plan.get("path"), "manifest plan path"
    )
    if bound_plan_path != plan_path or manifest_plan.get("sha256") != plan_digest:
        raise ValueError("manifest plan binding is stale or points elsewhere")

    selection = _mapping(plan.get("selection"), "plan selection")
    selected_digest = _digest(
        manifest.get("selected_population_sha256"),
        "manifest selected-population digest",
    )
    manifest_selection = _mapping(manifest.get("selection"), "manifest selection")
    if manifest_selection.get("selected_population_sha256") not in {
        None,
        selected_digest,
    }:
        raise ValueError("manifest repeats a different selected-population digest")
    expected_libraries = _positive_integer(
        selection.get("expected_libraries"), "expected library count"
    )
    expected_jobs = _positive_integer(
        selection.get("expected_exact_cells"),
        "expected exact-cell count",
    )
    expected_cells_per_library = _positive_integer(
        selection.get("expected_cells_per_library"),
        "expected cells per library",
    )
    if expected_libraries * expected_cells_per_library != expected_jobs:
        raise ValueError("plan library and cell counts are inconsistent")
    library_order = selection.get("ordered_libraries")
    if (
        not isinstance(library_order, list)
        or len(library_order) != expected_libraries
        or any(not isinstance(item, str) or not item for item in library_order)
        or len(set(library_order)) != len(library_order)
    ):
        raise ValueError("plan library_order is not exact and unique")

    dispatch = _mapping(plan.get("dispatch"), "plan dispatch")
    dispatch_path = _resolve_inside(project_root, dispatch.get("path"), "dispatch path")
    dispatch_digest = _digest(dispatch.get("sha256"), "dispatch digest")
    if sha256_file(dispatch_path) != dispatch_digest:
        raise ValueError("dispatch authority digest is stale")
    manifest_dispatch = manifest.get("dispatch")
    if manifest_dispatch is not None:
        manifest_dispatch = _mapping(manifest_dispatch, "manifest dispatch")
        if (
            _resolve_inside(
                project_root, manifest_dispatch.get("path"), "manifest dispatch path"
            )
            != dispatch_path
            or manifest_dispatch.get("sha256") != dispatch_digest
        ):
            raise ValueError("manifest dispatch binding differs from the plan")

    schema_path = _resolve_inside(
        project_root,
        qualification_execution.get("work_ledger_schema"),
        "work-ledger schema",
    )
    if schema_path != schema:
        raise ValueError("requested work-ledger schema differs from the plan")
    schema_digest = _digest(
        qualification_execution.get("work_ledger_schema_sha256"),
        "work-ledger schema digest",
    )
    if sha256_file(schema) != schema_digest:
        raise ValueError("work-ledger schema digest is stale")

    outputs = _mapping(plan.get("outputs"), "plan outputs")
    campaign_root = _resolve_inside(
        project_root, outputs.get("runtime_root"), "campaign root"
    )
    output_root = _resolve_inside(
        project_root,
        outputs.get("capture_root", outputs.get("runtime_root")),
        "output root",
    )
    planned_ledger = _resolve_inside(
        project_root, outputs.get("work_ledger"), "work ledger"
    )
    planned_manifest = _resolve_inside(
        project_root, outputs.get("materialized_manifest"), "materialized manifest"
    )
    if manifest_path != planned_manifest:
        raise ValueError("requested manifest differs from the plan output")
    if ledger.expanduser().resolve() != planned_ledger:
        raise ValueError("requested work ledger differs from the plan")
    for child, label in ((output_root, "output root"), (planned_ledger, "ledger")):
        try:
            child.relative_to(campaign_root)
        except ValueError as error:
            raise ValueError(f"{label} is outside the campaign root") from error
    manifest_execution = manifest.get("execution", {})
    if not isinstance(manifest_execution, dict):
        raise ValueError("manifest execution must be an object")
    manifest_paths = {
        "campaign_root": manifest.get(
            "campaign_root", manifest_execution.get("campaign_root")
        ),
        "output_root": manifest.get(
            "output_root", manifest_execution.get("output_root")
        ),
        "work_ledger": manifest.get(
            "work_ledger", manifest_execution.get("work_ledger")
        ),
    }
    for key, expected in (
        ("campaign_root", campaign_root),
        ("output_root", output_root),
        ("work_ledger", planned_ledger),
    ):
        if (
            manifest_paths[key] is not None
            and _resolve_inside(project_root, manifest_paths[key], f"manifest {key}")
            != expected
        ):
            raise ValueError(f"manifest {key} differs from the plan")

    libraries_document = manifest.get("libraries")
    if libraries_document is None:
        libraries_document = manifest_selection.get("ordered_libraries")
    if not isinstance(libraries_document, list):
        raise ValueError("manifest libraries must be a list")
    libraries: list[dict[str, Any]] = []
    for ordinal, row in enumerate(libraries_document, start=1):
        item = _mapping(row, f"manifest library {ordinal}")
        library_id = _nonempty(item.get("library_id", item.get("id")), "library_id")
        libraries.append(
            {
                "library_id": library_id,
                "workload_stratum_id": _nonempty(
                    item.get("workload_stratum_id", f"c10-{library_id}"),
                    "workload_stratum_id",
                ),
                "cell_count": _positive_integer(
                    item.get("cell_count", expected_cells_per_library),
                    "library cell_count",
                ),
                "ordinal": ordinal,
            }
        )
    if len(libraries) != expected_libraries:
        raise ValueError("manifest library count differs from the plan")
    if [row["library_id"] for row in libraries] != library_order:
        raise ValueError("manifest libraries differ from the reviewed rank order")
    manifest_order = manifest_selection.get("ordered_libraries")
    if isinstance(manifest_order, list):
        manifest_order_ids = [
            row.get("id") if isinstance(row, dict) else None for row in manifest_order
        ]
        if manifest_order_ids != library_order:
            raise ValueError("manifest selection differs from the reviewed rank order")
    pairs = {(row["library_id"], row["workload_stratum_id"]) for row in libraries}
    if len(pairs) != len(libraries):
        raise ValueError("manifest repeats a library/workload stratum")

    work_document = manifest.get("work_items")
    if not isinstance(work_document, list):
        raise ValueError("manifest work_items must be a list")
    work_items: dict[str, dict[str, Any]] = {}
    exact_identities: set[str] = set()
    for ordinal, row in enumerate(work_document, start=1):
        item = _mapping(row, f"work item {ordinal}")
        source_cell_id = _nonempty(item.get("source_cell_id"), "source_cell_id")
        exact_identity = _nonempty(item.get("exact_identity"), "exact_identity")
        pair = (
            _nonempty(item.get("library_id"), "work-item library_id"),
            _nonempty(
                item.get("workload_stratum_id"),
                "work-item workload_stratum_id",
            ),
        )
        if source_cell_id in work_items or exact_identity in exact_identities:
            raise ValueError("manifest repeats a source cell or exact identity")
        if pair not in pairs:
            raise ValueError("work item uses an undeclared library/workload stratum")
        exact_identities.add(exact_identity)
        work_items[source_cell_id] = {
            "source_cell_id": source_cell_id,
            "exact_identity": exact_identity,
            "library_id": pair[0],
            "workload_stratum_id": pair[1],
        }
    if len(work_items) != expected_jobs:
        raise ValueError("manifest work-item count differs from the plan")
    for library in libraries:
        observed = sum(
            1
            for item in work_items.values()
            if (
                item["library_id"],
                item["workload_stratum_id"],
            )
            == (library["library_id"], library["workload_stratum_id"])
        )
        if observed != library["cell_count"]:
            raise ValueError("library cell count differs from its work items")

    chunks_document = _mapping(manifest.get("chunks"), "manifest chunks")
    chunks: dict[str, dict[str, Any]] = {}
    for kind, key in (("canary", "canary_chunks"), ("production", "production_chunks")):
        rows = chunks_document.get(key)
        if not isinstance(rows, list):
            raise ValueError(f"manifest chunks.{key} must be a list")
        for ordinal, row in enumerate(rows, start=1):
            item = _mapping(row, f"{kind} chunk {ordinal}")
            chunk_id = _nonempty(item.get("chunk_id"), "chunk_id")
            if item.get("kind", kind) != kind:
                raise ValueError(f"chunk kind differs from its list: {chunk_id}")
            pair = (
                _nonempty(item.get("library_id"), "chunk library_id"),
                _nonempty(
                    item.get("workload_stratum_id"),
                    "chunk workload_stratum_id",
                ),
            )
            source_ids = item.get("source_cell_ids")
            cell_count = _positive_integer(item.get("cell_count"), "chunk cell_count")
            if (
                chunk_id in chunks
                or pair not in pairs
                or not isinstance(source_ids, list)
                or len(source_ids) != cell_count
                or len(set(source_ids)) != len(source_ids)
            ):
                raise ValueError(f"invalid or repeated chunk: {chunk_id}")
            for source_id in source_ids:
                work = work_items.get(source_id)
                if work is None:
                    raise ValueError(
                        f"chunk contains an unknown work item: {source_id}"
                    )
                if (work["library_id"], work["workload_stratum_id"]) != pair:
                    raise ValueError(f"chunk is not homogeneous: {chunk_id}")
            chunks[chunk_id] = {
                "chunk_id": chunk_id,
                "kind": kind,
                "library_id": pair[0],
                "workload_stratum_id": pair[1],
                "cell_count": cell_count,
                "source_cell_ids": list(source_ids),
            }

    order = manifest.get("explicit_chunk_order")
    if (
        not isinstance(order, list)
        or len(order) != len(chunks)
        or len(set(order)) != len(order)
        or set(order) != set(chunks)
    ):
        raise ValueError("explicit_chunk_order does not exactly cover the chunks")
    manifest_chunk_counts = {
        "canary_chunks": sum(chunk["kind"] == "canary" for chunk in chunks.values()),
        "production_chunks": sum(
            chunk["kind"] == "production" for chunk in chunks.values()
        ),
        "chunks": len(chunks),
    }
    continuation = manifest.get("continuation")
    if continuation is None:
        qualification_library_order = production_scope_library_order(
            manifest, library_order, expected_cells_per_library
        )
        qualification_pairs = {
            pair for pair in pairs if pair[0] in qualification_library_order
        }
        qualification_libraries = [
            library
            for library in libraries
            if library["library_id"] in qualification_library_order
        ]
        qualification_work_items = {
            source_id: work_item
            for source_id, work_item in work_items.items()
            if work_item["library_id"] in qualification_library_order
        }
        for kind in ("canary", "production"):
            observed_order = tuple(
                chunks[chunk_id]["library_id"]
                for chunk_id in order
                if chunks[chunk_id]["kind"] == kind
            )
            if observed_order != qualification_library_order:
                raise ValueError(
                    f"{kind} chunks differ from the ordered production scope"
                )
        chunks = project_qualification_chunks(chunks, order, qualification_work_items)
        libraries = qualification_libraries
        work_items = qualification_work_items
        pairs = qualification_pairs
    else:
        if manifest.get("production_scope") is not None:
            raise ValueError("continuation and production_scope cannot be combined")
        chunks, order = project_successor_qualification_chunks(
            chunks,
            order,
            work_items,
            _mapping(continuation, "manifest continuation"),
        )
        qualification_pairs = {
            (chunk["library_id"], chunk["workload_stratum_id"])
            for chunk in chunks.values()
        }
        libraries = [
            library
            for library in libraries
            if (library["library_id"], library["workload_stratum_id"])
            in qualification_pairs
        ]
        work_items = {
            source_id: work_item
            for source_id, work_item in work_items.items()
            if (work_item["library_id"], work_item["workload_stratum_id"])
            in qualification_pairs
        }
        pairs = qualification_pairs
    seen_production = False
    selected_cells: list[str] = []
    for sequence_ordinal, chunk_id in enumerate(order, start=1):
        chunk = chunks[chunk_id]
        chunk["sequence_ordinal"] = sequence_ordinal
        if chunk["kind"] == "production":
            seen_production = True
        elif seen_production:
            raise ValueError("all canary chunks must precede production chunks")
        selected_cells.extend(chunk["source_cell_ids"])
    if len(selected_cells) != len(set(selected_cells)) or set(selected_cells) != set(
        work_items
    ):
        raise ValueError("chunks do not partition the selected population")
    for pair in pairs:
        kinds = {
            chunk["kind"]
            for chunk in chunks.values()
            if (chunk["library_id"], chunk["workload_stratum_id"]) == pair
        }
        if kinds != {"canary", "production"}:
            raise ValueError("each workload stratum needs canary and production chunks")

    canary_count = sum(chunk["kind"] == "canary" for chunk in chunks.values())
    production_count = sum(chunk["kind"] == "production" for chunk in chunks.values())
    counts = _mapping(manifest.get("counts"), "manifest counts")
    expected_counts = {
        "libraries": len(libraries),
        "work_items": len(work_items),
        "canary_chunks": canary_count,
        "production_chunks": production_count,
        "chunks": len(chunks),
    }
    declared_counts = {
        "libraries": counts.get("libraries", counts.get("selected_libraries")),
        "work_items": counts.get("work_items", counts.get("selected_cells")),
        "canary_chunks": counts.get("canary_chunks"),
        "production_chunks": counts.get("production_chunks"),
        "chunks": counts.get(
            "chunks",
            (
                counts.get("canary_chunks") + counts.get("production_chunks")
                if isinstance(counts.get("canary_chunks"), int)
                and isinstance(counts.get("production_chunks"), int)
                else None
            ),
        ),
    }
    expected_manifest_counts = {
        "libraries": expected_libraries,
        "work_items": expected_jobs,
        **manifest_chunk_counts,
    }
    if any(
        declared_counts.get(key) != value
        for key, value in expected_manifest_counts.items()
    ):
        raise ValueError("manifest declared counts do not match its contents")

    return {
        "project_root": project_root,
        "plan_path": plan_path,
        "plan_sha256": plan_digest,
        "manifest_path": manifest_path,
        "manifest_sha256": manifest_digest,
        "selected_population_sha256": selected_digest,
        "dispatch_path": dispatch_path,
        "dispatch_sha256": dispatch_digest,
        "campaign_root": campaign_root,
        "output_root": output_root,
        "ledger": planned_ledger,
        "libraries": libraries,
        "work_items": work_items,
        "chunks": chunks,
        "order": order,
        "counts": expected_counts,
    }


def initialize_ledger(
    ledger: Path,
    schema: Path,
    manifest: Path,
    plan: Path,
    campaign_id: str,
) -> dict[str, Any]:
    """Create a new digest-bound, disarmed C10 ledger."""

    requested_ledger = ledger.expanduser()
    if requested_ledger.is_symlink():
        raise ValueError(f"work ledger must not be a symlink: {requested_ledger}")
    ledger = requested_ledger.resolve()
    if ledger.exists():
        raise ValueError(f"work ledger already exists: {ledger}")
    authority = _load_authority(ledger, schema, manifest, plan, campaign_id)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    try:
        ledger.open("xb").close()
    except FileExistsError as error:
        raise ValueError(f"work ledger already exists: {ledger}") from error
    connection: sqlite3.Connection | None = None
    try:
        connection = _connect(ledger)
        connection.executescript(Path(schema).read_text(encoding="utf-8"))
        connection.execute("BEGIN IMMEDIATE")
        now = utc_now()
        counts = authority["counts"]
        connection.execute(
            "INSERT INTO campaign ("
            "campaign_id,schema_version,project_root,plan_path,plan_sha256,"
            "manifest_path,manifest_sha256,selected_population_sha256,"
            "dispatch_path,dispatch_sha256,campaign_root,output_root,"
            "work_ledger_path,expected_libraries,expected_jobs,"
            "expected_canary_chunks,expected_production_chunks,expected_chunks,"
            "state,preflight_receipt_sha256,block_reason,created_at,armed_at,"
            "disarmed_at,blocked_at,completed_at) VALUES ("
            ":campaign_id,:schema_version,:project_root,:plan_path,:plan_sha256,"
            ":manifest_path,:manifest_sha256,:selected_population_sha256,"
            ":dispatch_path,:dispatch_sha256,:campaign_root,:output_root,"
            ":work_ledger_path,:expected_libraries,:expected_jobs,"
            ":expected_canary_chunks,:expected_production_chunks,:expected_chunks,"
            ":state,NULL,NULL,:created_at,NULL,NULL,NULL,NULL)",
            {
                "campaign_id": campaign_id,
                "schema_version": SCHEMA_VERSION,
                "project_root": str(authority["project_root"]),
                "plan_path": str(authority["plan_path"]),
                "plan_sha256": authority["plan_sha256"],
                "manifest_path": str(authority["manifest_path"]),
                "manifest_sha256": authority["manifest_sha256"],
                "selected_population_sha256": authority["selected_population_sha256"],
                "dispatch_path": str(authority["dispatch_path"]),
                "dispatch_sha256": authority["dispatch_sha256"],
                "campaign_root": str(authority["campaign_root"]),
                "output_root": str(authority["output_root"]),
                "work_ledger_path": str(authority["ledger"]),
                "expected_libraries": counts["libraries"],
                "expected_jobs": counts["work_items"],
                "expected_canary_chunks": counts["canary_chunks"],
                "expected_production_chunks": counts["production_chunks"],
                "expected_chunks": counts["chunks"],
                "state": "disarmed",
                "created_at": now,
            },
        )
        for library in authority["libraries"]:
            connection.execute(
                "INSERT INTO qualification VALUES (?,?,?,?,?,?,?)",
                (
                    library["library_id"],
                    library["workload_stratum_id"],
                    library["ordinal"],
                    library["cell_count"],
                    "pending",
                    None,
                    None,
                ),
            )
        for chunk_id in authority["order"]:
            chunk = authority["chunks"][chunk_id]
            connection.execute(
                "INSERT INTO chunk VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    chunk_id,
                    chunk["kind"],
                    chunk["sequence_ordinal"],
                    chunk["library_id"],
                    chunk["workload_stratum_id"],
                    "planned",
                    chunk["cell_count"],
                    None,
                    None,
                    None,
                ),
            )
            for ordinal, source_cell_id in enumerate(chunk["source_cell_ids"], start=1):
                work = authority["work_items"][source_cell_id]
                connection.execute(
                    "INSERT INTO job "
                    "(source_cell_id,chunk_id,ordinal,exact_identity,library_id,"
                    "workload_stratum_id,state) VALUES (?,?,?,?,?,?,?)",
                    (
                        source_cell_id,
                        chunk_id,
                        ordinal,
                        work["exact_identity"],
                        work["library_id"],
                        work["workload_stratum_id"],
                        "planned",
                    ),
                )
        _event(
            connection,
            "ledger-initialized",
            {
                "campaign_id": campaign_id,
                "plan_sha256": authority["plan_sha256"],
                "manifest_sha256": authority["manifest_sha256"],
                "selected_population_sha256": authority["selected_population_sha256"],
                "dispatch_sha256": authority["dispatch_sha256"],
                **counts,
            },
        )
        connection.commit()
    except BaseException:
        if connection is not None:
            connection.rollback()
            connection.close()
        for candidate in (ledger, Path(f"{ledger}-wal"), Path(f"{ledger}-shm")):
            candidate.unlink(missing_ok=True)
        raise
    finally:
        try:
            if connection is not None:
                connection.close()
        except Exception:
            pass
    return ledger_status(ledger)


def _ledger_status_from_connection(connection: sqlite3.Connection) -> dict[str, Any]:
    campaign_row = connection.execute("SELECT * FROM campaign").fetchone()
    if campaign_row is None:
        raise ValueError("work ledger has no campaign")
    chunks = {
        row["state"]: row["count"]
        for row in connection.execute(
            "SELECT state,count(*) AS count FROM chunk GROUP BY state"
        )
    }
    jobs = {
        row["state"]: row["count"]
        for row in connection.execute(
            "SELECT state,count(*) AS count FROM job GROUP BY state"
        )
    }
    qualifications = [
        dict(row)
        for row in connection.execute(
            "SELECT * FROM qualification ORDER BY library_ordinal"
        )
    ]
    running = [
        row[0]
        for row in connection.execute(
            "SELECT chunk_id FROM chunk WHERE state='running' "
            "ORDER BY sequence_ordinal"
        )
    ]
    next_row = connection.execute(
        "SELECT chunk_id,kind,library_id,workload_stratum_id,state "
        "FROM chunk WHERE state<>'complete' ORDER BY sequence_ordinal LIMIT 1"
    ).fetchone()
    return {
        "schema_version": "fidb-bsim-c10-work-ledger-status/v2",
        "campaign": dict(campaign_row),
        "chunks": chunks,
        "jobs": jobs,
        "qualifications": qualifications,
        "running_chunks": running,
        "next_chunk": dict(next_row) if next_row is not None else None,
        "vectors": {
            "mappings": connection.execute(
                "SELECT count(*) FROM vector_mapping"
            ).fetchone()[0],
            "occurrences": connection.execute(
                "SELECT count(*) FROM vector_occurrence"
            ).fetchone()[0],
        },
        "events": connection.execute("SELECT count(*) FROM event").fetchone()[0],
    }


def status_sha256(status: dict[str, Any]) -> str:
    """Return the canonical digest used for compare-and-swap status guards."""

    body = json.dumps(
        status, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def ledger_status(ledger: Path) -> dict[str, Any]:
    """Return a read-only snapshot; this function opens SQLite in mode=ro."""

    connection = _connect(ledger, read_only=True)
    try:
        return _ledger_status_from_connection(connection)
    finally:
        connection.close()


def chunk_status(ledger: Path, chunk_id: str) -> dict[str, Any]:
    """Return the exact chunk, job counts, and matching qualification read-only."""

    chunk_id = _nonempty(chunk_id, "chunk ID")
    connection = _connect(ledger, read_only=True)
    try:
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None:
            raise ValueError(f"unknown chunk: {chunk_id}")
        qualification = connection.execute(
            "SELECT * FROM qualification WHERE library_id=? AND workload_stratum_id=?",
            (chunk["library_id"], chunk["workload_stratum_id"]),
        ).fetchone()
        if qualification is None:
            raise ValueError("chunk has no matching qualification row")
        job_counts = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state,count(*) AS count FROM job "
                "WHERE chunk_id=? GROUP BY state",
                (chunk_id,),
            )
        }
        job_records = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM job WHERE chunk_id=? ORDER BY ordinal",
                (chunk_id,),
            )
        ]
        return {
            "schema_version": "fidb-bsim-c10-work-ledger-chunk-status/v1",
            "chunk": dict(chunk),
            "jobs": job_counts,
            "job_records": job_records,
            "qualification": dict(qualification),
        }
    finally:
        connection.close()


def _campaign(connection: sqlite3.Connection) -> sqlite3.Row:
    row = connection.execute("SELECT * FROM campaign").fetchone()
    if row is None:
        raise ValueError("work ledger has no campaign")
    return row


def _require_ordered_predecessors(
    connection: sqlite3.Connection, sequence_ordinal: int
) -> None:
    incomplete = connection.execute(
        "SELECT chunk_id,state FROM chunk "
        "WHERE sequence_ordinal < ? AND state <> 'complete' "
        "ORDER BY sequence_ordinal LIMIT 1",
        (sequence_ordinal,),
    ).fetchone()
    if incomplete is not None:
        raise ValueError(
            f"ordered predecessor is not complete: {incomplete['chunk_id']}"
        )


def _begin_chunk(ledger: Path, chunk_id: str, *, kind: str) -> dict[str, Any]:
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None:
            raise ValueError(f"unknown chunk: {chunk_id}")
        if chunk["kind"] != kind:
            raise ValueError(f"chunk is not {kind}: {chunk_id}")
        if chunk["state"] != "planned":
            raise ValueError(f"chunk is not planned: {chunk_id}")
        required_campaign_state = "disarmed" if kind == "canary" else "armed"
        if campaign["state"] != required_campaign_state:
            raise ValueError(
                f"{kind} chunk requires a {required_campaign_state} campaign"
            )
        _require_ordered_predecessors(connection, chunk["sequence_ordinal"])
        if kind == "production":
            qualification = connection.execute(
                "SELECT state FROM qualification "
                "WHERE library_id=? AND workload_stratum_id=?",
                (chunk["library_id"], chunk["workload_stratum_id"]),
            ).fetchone()
            if qualification is None or qualification["state"] != "qualified":
                raise ValueError("production workload stratum is not qualified")
        now = utc_now()
        connection.execute(
            "UPDATE chunk SET state='running',started_at=? "
            "WHERE chunk_id=? AND state='planned'",
            (now, chunk_id),
        )
        _event(
            connection,
            f"{kind}-chunk-started",
            {
                "library_id": chunk["library_id"],
                "workload_stratum_id": chunk["workload_stratum_id"],
                "sequence_ordinal": chunk["sequence_ordinal"],
            },
            chunk_id=chunk_id,
        )
        return {
            key: chunk[key]
            for key in (
                "chunk_id",
                "kind",
                "sequence_ordinal",
                "library_id",
                "workload_stratum_id",
                "cell_count",
            )
        }


def begin_canary_chunk(ledger: Path, chunk_id: str) -> dict[str, Any]:
    return _begin_chunk(ledger, chunk_id, kind="canary")


def begin_production_chunk(ledger: Path, chunk_id: str) -> dict[str, Any]:
    return _begin_chunk(ledger, chunk_id, kind="production")


def claim_next_job(ledger: Path, chunk_id: str) -> dict[str, Any] | None:
    """Claim one next ordered job, leaving further jobs unclaimed."""

    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None or chunk["state"] != "running":
            raise ValueError(f"chunk is not running: {chunk_id}")
        expected_state = "disarmed" if chunk["kind"] == "canary" else "armed"
        if campaign["state"] != expected_state:
            raise ValueError("campaign state no longer permits job claims")
        failed = connection.execute(
            "SELECT source_cell_id FROM job WHERE chunk_id=? AND state='failed' "
            "ORDER BY ordinal LIMIT 1",
            (chunk_id,),
        ).fetchone()
        if failed is not None:
            raise ValueError(
                f"chunk has a failed cell; claims stopped at {failed['source_cell_id']}"
            )
        row = connection.execute(
            "SELECT * FROM job WHERE chunk_id=? AND state='planned' "
            "ORDER BY ordinal LIMIT 1",
            (chunk_id,),
        ).fetchone()
        if row is None:
            return None
        now = utc_now()
        cursor = connection.execute(
            "UPDATE job SET state='running',attempt_count=attempt_count+1,started_at=? "
            "WHERE source_cell_id=? AND state='planned'",
            (now, row["source_cell_id"]),
        )
        if cursor.rowcount != 1:
            raise ValueError("job claim lost a compare-and-swap race")
        _event(
            connection,
            "job-claimed",
            {"ordinal": row["ordinal"], "exact_identity": row["exact_identity"]},
            chunk_id=chunk_id,
            source_cell_id=row["source_cell_id"],
        )
        result = dict(row)
        result["state"] = "running"
        result["attempt_count"] = row["attempt_count"] + 1
        result["started_at"] = now
        return result


def _normalize_output_path(campaign: sqlite3.Row, path: Path) -> str:
    project_root = Path(campaign["project_root"])
    output_root = Path(campaign["output_root"])
    resolved = (
        path.expanduser().resolve()
        if path.is_absolute()
        else (project_root / path).resolve()
    )
    try:
        resolved.relative_to(output_root)
    except ValueError as error:
        raise ValueError(
            "job evidence path is outside the reviewed output root"
        ) from error
    return _relative_path(resolved, project_root)


def admit_vector_index(
    ledger: Path,
    source_cell_id: str,
    path: Path,
    *,
    expected_sha256: str,
    expected_count: int,
) -> dict[str, Any]:
    """Atomically admit one cell's vector mapping or reject a corpus conflict."""

    expected_sha256 = _digest(expected_sha256, "vector-index digest")
    if (
        not isinstance(expected_count, int)
        or isinstance(expected_count, bool)
        or expected_count < 0
    ):
        raise ValueError("vector-index count must be a non-negative integer")
    path = path.expanduser().resolve()
    if sha256_file(path) != expected_sha256:
        raise ValueError("vector-index digest differs from the capture result")

    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        stored_path = _normalize_output_path(campaign, path)
        job = connection.execute(
            "SELECT * FROM job WHERE source_cell_id=?", (source_cell_id,)
        ).fetchone()
        if job is None or job["state"] != "running":
            raise ValueError(f"job is not running: {source_cell_id}")
        if job["vector_index_sha256"] is not None:
            raise ValueError("job already has an admitted vector index")
        count = 0
        for vector_hash64, vector_sha256 in iter_vector_index(path):
            count += 1
            existing = connection.execute(
                "SELECT vector_sha256 FROM vector_mapping WHERE vector_hash64=?",
                (vector_hash64,),
            ).fetchone()
            if existing is not None and existing["vector_sha256"] != vector_sha256:
                raise ValueError(
                    "BSim vector hash64 maps to a different full-vector SHA-256"
                )
            if existing is None:
                connection.execute(
                    "INSERT INTO vector_mapping VALUES (?,?)",
                    (vector_hash64, vector_sha256),
                )
            connection.execute(
                "INSERT INTO vector_occurrence VALUES (?,?,?)",
                (source_cell_id, vector_hash64, vector_sha256),
            )
        if count != expected_count:
            raise ValueError(
                "vector-index record count differs from the capture result"
            )
        now = utc_now()
        connection.execute(
            "UPDATE job SET vector_index_path=?,vector_index_sha256=?,"
            "vector_index_count=?,vector_index_admitted_at=? "
            "WHERE source_cell_id=? AND state='running'",
            (stored_path, expected_sha256, count, now, source_cell_id),
        )
        _event(
            connection,
            "job-vector-index-admitted",
            {
                "path": stored_path,
                "sha256": expected_sha256,
                "record_count": count,
            },
            chunk_id=job["chunk_id"],
            source_cell_id=source_cell_id,
        )
        return {
            "source_cell_id": source_cell_id,
            "path": stored_path,
            "sha256": expected_sha256,
            "record_count": count,
        }


def finish_job(
    ledger: Path,
    source_cell_id: str,
    *,
    output_path: str | None,
    result_sha256: str | None,
    semantic_sha256: str | None,
    bundle_sha256: str | None,
    error: str | None,
) -> str:
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        job = connection.execute(
            "SELECT * FROM job WHERE source_cell_id=?", (source_cell_id,)
        ).fetchone()
        if job is None or job["state"] != "running":
            raise ValueError(f"job is not running: {source_cell_id}")
        if error is None:
            if output_path is None:
                raise ValueError("successful job requires an output path")
            stored_output = _normalize_output_path(campaign, Path(output_path))
            result_sha256 = _digest(result_sha256, "result digest")
            semantic_sha256 = _digest(semantic_sha256, "semantic digest")
            bundle_sha256 = _digest(bundle_sha256, "bundle digest")
            if job["vector_index_sha256"] is None:
                raise ValueError("successful job requires an admitted vector index")
            state = "complete"
            stored_error = None
        else:
            if not isinstance(error, str) or not error.strip():
                raise ValueError("failed job requires a non-empty error")
            stored_output = (
                _normalize_output_path(campaign, Path(output_path))
                if output_path
                else None
            )
            for value, label in (
                (result_sha256, "result digest"),
                (semantic_sha256, "semantic digest"),
                (bundle_sha256, "bundle digest"),
            ):
                if value is not None:
                    _digest(value, label)
            state = "failed"
            stored_error = error
        now = utc_now()
        cursor = connection.execute(
            "UPDATE job SET state=?,output_path=?,result_sha256=?,semantic_sha256=?,"
            "bundle_sha256=?,error=?,completed_at=? "
            "WHERE source_cell_id=? AND state='running'",
            (
                state,
                stored_output,
                result_sha256,
                semantic_sha256,
                bundle_sha256,
                stored_error,
                now,
                source_cell_id,
            ),
        )
        if cursor.rowcount != 1:
            raise ValueError("job completion lost a compare-and-swap race")
        _event(
            connection,
            "job-finished",
            {"state": state, "error": stored_error},
            chunk_id=job["chunk_id"],
            source_cell_id=source_cell_id,
        )
        return state


def finish_chunk(ledger: Path, chunk_id: str, receipt_sha256: str) -> str:
    receipt_sha256 = _digest(receipt_sha256, "chunk receipt digest")
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None or chunk["state"] != "running":
            raise ValueError(f"chunk is not running: {chunk_id}")
        counts = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state,count(*) AS count FROM job WHERE chunk_id=? GROUP BY state",
                (chunk_id,),
            )
        }
        if counts.get("running", 0):
            raise ValueError("chunk still has running jobs")
        failed = counts.get("failed", 0)
        if failed:
            state = "failed"
        elif counts.get("complete", 0) == chunk["cell_count"] and not counts.get(
            "planned", 0
        ):
            state = "complete"
        else:
            raise ValueError("successful chunk cannot finish with unclaimed jobs")
        now = utc_now()
        connection.execute(
            "UPDATE chunk SET state=?,receipt_sha256=?,completed_at=? "
            "WHERE chunk_id=? AND state='running'",
            (state, receipt_sha256, now, chunk_id),
        )
        _event(
            connection,
            "chunk-finished",
            {"state": state, "receipt_sha256": receipt_sha256, "job_counts": counts},
            chunk_id=chunk_id,
        )
        if state == "failed":
            reason = f"chunk failed after {failed} failed cell(s): {chunk_id}"
            connection.execute(
                "UPDATE campaign SET state='blocked',block_reason=?,blocked_at=? "
                "WHERE campaign_id=? AND state=?",
                (reason, now, campaign["campaign_id"], campaign["state"]),
            )
            _event(
                connection,
                "campaign-blocked",
                {"reason": reason},
                chunk_id=chunk_id,
            )
        return state


def finish_canary_and_record_qualification(
    ledger: Path,
    chunk_id: str,
    library_id: str,
    workload_stratum_id: str,
    chunk_receipt_sha256: str,
    qualification_receipt_sha256: str,
) -> str:
    """Atomically complete one passing canary and qualify its exact stratum.

    The receipt files must already be durably published by the caller.  The
    transition is intentionally idempotent for the same two digests so a
    supervisor can reconcile a child that exited after publishing evidence or
    after the transaction committed.  A legacy ``complete``/``pending`` split
    is also repairable when the stored chunk receipt has the exact supplied
    digest; all other partial or conflicting states fail closed.
    """

    chunk_id = _nonempty(chunk_id, "canary chunk ID")
    library_id = _nonempty(library_id, "canary library ID")
    workload_stratum_id = _nonempty(workload_stratum_id, "canary workload-stratum ID")
    chunk_receipt_sha256 = _digest(chunk_receipt_sha256, "canary chunk receipt digest")
    qualification_receipt_sha256 = _digest(
        qualification_receipt_sha256, "qualification receipt digest"
    )

    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        if campaign["state"] != "disarmed":
            raise ValueError("canary qualification requires a disarmed campaign")
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None or chunk["kind"] != "canary":
            raise ValueError(f"unknown canary chunk: {chunk_id}")
        if (
            chunk["library_id"] != library_id
            or chunk["workload_stratum_id"] != workload_stratum_id
        ):
            raise ValueError("canary chunk differs from the qualification identity")
        qualification = connection.execute(
            "SELECT * FROM qualification WHERE library_id=? AND workload_stratum_id=?",
            (library_id, workload_stratum_id),
        ).fetchone()
        if qualification is None:
            raise ValueError("unknown library/workload stratum")

        counts = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state,count(*) AS count FROM job "
                "WHERE chunk_id=? GROUP BY state",
                (chunk_id,),
            )
        }
        if counts != {"complete": chunk["cell_count"]}:
            raise ValueError("passing canary does not have every job complete")

        if chunk["state"] == "complete":
            if chunk["receipt_sha256"] != chunk_receipt_sha256:
                raise ValueError("completed canary has a different receipt digest")
        elif chunk["state"] != "running":
            raise ValueError(f"canary chunk is not reconcilable: {chunk_id}")

        if qualification["state"] == "qualified":
            if qualification["receipt_sha256"] != qualification_receipt_sha256:
                raise ValueError(
                    "qualified workload stratum has a different receipt digest"
                )
            if chunk["state"] != "complete":
                raise ValueError("qualified workload stratum has an incomplete canary")
            return "complete"
        if qualification["state"] != "pending":
            raise ValueError("workload stratum is not pending qualification")

        now = utc_now()
        reconciled_complete = chunk["state"] == "complete"
        if not reconciled_complete:
            cursor = connection.execute(
                "UPDATE chunk SET state='complete',receipt_sha256=?,completed_at=? "
                "WHERE chunk_id=? AND state='running'",
                (chunk_receipt_sha256, now, chunk_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("canary completion lost a compare-and-swap race")
            _event(
                connection,
                "chunk-finished",
                {
                    "state": "complete",
                    "receipt_sha256": chunk_receipt_sha256,
                    "job_counts": counts,
                    "qualification_atomic": True,
                },
                chunk_id=chunk_id,
            )

        incomplete_canary = connection.execute(
            "SELECT chunk_id FROM chunk WHERE kind='canary' AND library_id=? "
            "AND workload_stratum_id=? AND state<>'complete' "
            "ORDER BY sequence_ordinal LIMIT 1",
            (library_id, workload_stratum_id),
        ).fetchone()
        if incomplete_canary is not None:
            raise ValueError(
                "all workload-stratum canary chunks must be complete before qualification"
            )
        cursor = connection.execute(
            "UPDATE qualification SET state='qualified',receipt_sha256=?,qualified_at=? "
            "WHERE library_id=? AND workload_stratum_id=? AND state='pending'",
            (
                qualification_receipt_sha256,
                now,
                library_id,
                workload_stratum_id,
            ),
        )
        if cursor.rowcount != 1:
            raise ValueError("qualification lost a compare-and-swap race")
        _event(
            connection,
            "workload-stratum-qualified",
            {
                "library_id": library_id,
                "workload_stratum_id": workload_stratum_id,
                "receipt_sha256": qualification_receipt_sha256,
                "canary_chunks": [chunk_id],
                "atomic_with_chunk_completion": not reconciled_complete,
                "reconciled_complete_chunk": reconciled_complete,
            },
            chunk_id=chunk_id,
        )
        return "complete"


def abort_chunk(
    ledger: Path,
    chunk_id: str,
    reason: str,
    *,
    receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Atomically fail a running chunk and block its campaign.

    Only jobs that were already running are failed.  Planned jobs stay planned
    so the ledger records the exact scheduling frontier at the exception.
    """

    reason = _nonempty(reason, "chunk abort reason")
    if receipt_sha256 is not None:
        receipt_sha256 = _digest(receipt_sha256, "chunk abort receipt digest")
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        chunk = connection.execute(
            "SELECT * FROM chunk WHERE chunk_id=?", (chunk_id,)
        ).fetchone()
        if chunk is None or chunk["state"] != "running":
            raise ValueError(f"chunk is not running: {chunk_id}")
        expected_campaign_state = "disarmed" if chunk["kind"] == "canary" else "armed"
        if campaign["state"] != expected_campaign_state:
            raise ValueError("campaign state no longer permits aborting this chunk")

        running_jobs = list(
            connection.execute(
                "SELECT source_cell_id FROM job "
                "WHERE chunk_id=? AND state='running' ORDER BY ordinal",
                (chunk_id,),
            )
        )
        now = utc_now()
        for job in running_jobs:
            connection.execute(
                "UPDATE job SET state='failed',error=?,completed_at=? "
                "WHERE source_cell_id=? AND state='running'",
                (reason, now, job["source_cell_id"]),
            )
            _event(
                connection,
                "job-aborted",
                {"reason": reason},
                chunk_id=chunk_id,
                source_cell_id=job["source_cell_id"],
            )

        connection.execute(
            "UPDATE chunk SET state='failed',receipt_sha256=?,completed_at=? "
            "WHERE chunk_id=? AND state='running'",
            (receipt_sha256, now, chunk_id),
        )
        _event(
            connection,
            "chunk-aborted",
            {
                "reason": reason,
                "failed_running_jobs": len(running_jobs),
                "receipt_sha256": receipt_sha256,
            },
            chunk_id=chunk_id,
        )
        block_reason = f"chunk aborted: {chunk_id}: {reason}"
        connection.execute(
            "UPDATE campaign SET state='blocked',block_reason=?,blocked_at=? "
            "WHERE campaign_id=? AND state=?",
            (
                block_reason,
                now,
                campaign["campaign_id"],
                expected_campaign_state,
            ),
        )
        _event(
            connection,
            "campaign-blocked",
            {"reason": block_reason},
            chunk_id=chunk_id,
        )
        return {
            "chunk_id": chunk_id,
            "state": "failed",
            "failed_running_jobs": len(running_jobs),
            "receipt_sha256": receipt_sha256,
            "block_reason": block_reason,
        }


def record_qualification(
    ledger: Path,
    library_id: str,
    workload_stratum_id: str,
    receipt_sha256: str,
) -> None:
    receipt_sha256 = _digest(receipt_sha256, "qualification receipt digest")
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        if campaign["state"] != "disarmed":
            raise ValueError("qualifications may only be recorded while disarmed")
        qualification = connection.execute(
            "SELECT * FROM qualification WHERE library_id=? AND workload_stratum_id=?",
            (library_id, workload_stratum_id),
        ).fetchone()
        if qualification is None:
            raise ValueError("unknown library/workload stratum")
        if qualification["state"] != "pending":
            raise ValueError("workload stratum is already qualified")
        canaries = list(
            connection.execute(
                "SELECT chunk_id,state FROM chunk WHERE kind='canary' "
                "AND library_id=? AND workload_stratum_id=? ORDER BY sequence_ordinal",
                (library_id, workload_stratum_id),
            )
        )
        if not canaries or any(row["state"] != "complete" for row in canaries):
            raise ValueError("all workload-stratum canary chunks must be complete")
        now = utc_now()
        connection.execute(
            "UPDATE qualification SET state='qualified',receipt_sha256=?,qualified_at=? "
            "WHERE library_id=? AND workload_stratum_id=? AND state='pending'",
            (receipt_sha256, now, library_id, workload_stratum_id),
        )
        _event(
            connection,
            "workload-stratum-qualified",
            {
                "library_id": library_id,
                "workload_stratum_id": workload_stratum_id,
                "receipt_sha256": receipt_sha256,
                "canary_chunks": [row["chunk_id"] for row in canaries],
            },
        )


def _actual_counts(connection: sqlite3.Connection) -> dict[str, int]:
    return {
        "libraries": connection.execute(
            "SELECT count(*) FROM qualification"
        ).fetchone()[0],
        "jobs": connection.execute("SELECT count(*) FROM job").fetchone()[0],
        "canary_chunks": connection.execute(
            "SELECT count(*) FROM chunk WHERE kind='canary'"
        ).fetchone()[0],
        "production_chunks": connection.execute(
            "SELECT count(*) FROM chunk WHERE kind='production'"
        ).fetchone()[0],
        "chunks": connection.execute("SELECT count(*) FROM chunk").fetchone()[0],
    }


def arm_campaign(
    ledger: Path,
    *,
    expected_plan_sha256: str,
    expected_manifest_sha256: str,
    expected_selected_population_sha256: str,
    expected_dispatch_sha256: str,
    expected_library_count: int,
    expected_job_count: int,
    expected_chunk_count: int,
    expected_status_sha256: str,
    preflight_receipt_sha256: str,
) -> None:
    expected_plan_sha256 = _digest(expected_plan_sha256, "expected plan digest")
    expected_manifest_sha256 = _digest(
        expected_manifest_sha256, "expected manifest digest"
    )
    expected_selected_population_sha256 = _digest(
        expected_selected_population_sha256,
        "expected selected-population digest",
    )
    expected_dispatch_sha256 = _digest(
        expected_dispatch_sha256, "expected dispatch digest"
    )
    expected_status_sha256 = _digest(
        expected_status_sha256, "expected ledger-status digest"
    )
    preflight_receipt_sha256 = _digest(
        preflight_receipt_sha256, "preflight receipt digest"
    )
    with _write_transaction(ledger) as connection:
        observed_status_sha256 = status_sha256(
            _ledger_status_from_connection(connection)
        )
        if observed_status_sha256 != expected_status_sha256:
            raise ValueError("ledger status changed after the preflight snapshot")
        campaign = _campaign(connection)
        if campaign["state"] != "disarmed":
            raise ValueError("campaign is not disarmed")
        expected_digests = {
            "plan_sha256": expected_plan_sha256,
            "manifest_sha256": expected_manifest_sha256,
            "selected_population_sha256": expected_selected_population_sha256,
            "dispatch_sha256": expected_dispatch_sha256,
        }
        for key, value in expected_digests.items():
            if campaign[key] != value:
                raise ValueError(f"arming digest differs from campaign: {key}")
        actual = _actual_counts(connection)
        caller_counts = {
            "libraries": expected_library_count,
            "jobs": expected_job_count,
            "chunks": expected_chunk_count,
        }
        stored_counts = {
            "libraries": campaign["expected_libraries"],
            "jobs": campaign["expected_jobs"],
            "chunks": campaign["expected_chunks"],
            "canary_chunks": campaign["expected_canary_chunks"],
            "production_chunks": campaign["expected_production_chunks"],
        }
        if any(actual[key] != value for key, value in stored_counts.items()):
            raise ValueError("ledger row counts differ from the bound manifest")
        if any(actual[key] != value for key, value in caller_counts.items()):
            raise ValueError("arming expected counts differ from the ledger")
        pending_qualifications = connection.execute(
            "SELECT count(*) FROM qualification WHERE state<>'qualified'"
        ).fetchone()[0]
        if pending_qualifications:
            raise ValueError("not all workload strata are qualified")
        incomplete_canaries = connection.execute(
            "SELECT count(*) FROM chunk WHERE kind='canary' AND state<>'complete'"
        ).fetchone()[0]
        if incomplete_canaries:
            raise ValueError("not all canary chunks are complete")
        bad_chunks = connection.execute(
            "SELECT count(*) FROM chunk WHERE state IN ('running','failed')"
        ).fetchone()[0]
        bad_jobs = connection.execute(
            "SELECT count(*) FROM job WHERE state IN ('running','failed')"
        ).fetchone()[0]
        if bad_chunks or bad_jobs:
            raise ValueError("ledger has running or failed work")
        now = utc_now()
        connection.execute(
            "UPDATE campaign SET state='armed',preflight_receipt_sha256=?,"
            "armed_at=?,disarmed_at=NULL WHERE campaign_id=? AND state='disarmed'",
            (preflight_receipt_sha256, now, campaign["campaign_id"]),
        )
        _event(
            connection,
            "campaign-armed",
            {
                **expected_digests,
                **caller_counts,
                "expected_status_sha256": expected_status_sha256,
                "preflight_receipt_sha256": preflight_receipt_sha256,
            },
        )


def disarm_campaign(ledger: Path, reason: str) -> None:
    reason = _nonempty(reason, "disarm reason")
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        if campaign["state"] != "armed":
            raise ValueError("only an armed campaign can be disarmed")
        if connection.execute(
            "SELECT count(*) FROM chunk WHERE state='running'"
        ).fetchone()[0]:
            raise ValueError("cannot disarm while a chunk is running")
        now = utc_now()
        connection.execute(
            "UPDATE campaign SET state='disarmed',disarmed_at=? "
            "WHERE campaign_id=? AND state='armed'",
            (now, campaign["campaign_id"]),
        )
        _event(connection, "campaign-disarmed", {"reason": reason})


def mark_blocked(ledger: Path, reason: str) -> None:
    reason = _nonempty(reason, "block reason")
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        if campaign["state"] in {"blocked", "complete"}:
            raise ValueError("campaign is already terminal")
        if connection.execute(
            "SELECT count(*) FROM chunk WHERE state='running'"
        ).fetchone()[0]:
            raise ValueError("cannot mark blocked while a chunk is running")
        now = utc_now()
        connection.execute(
            "UPDATE campaign SET state='blocked',block_reason=?,blocked_at=? "
            "WHERE campaign_id=?",
            (reason, now, campaign["campaign_id"]),
        )
        _event(connection, "campaign-blocked", {"reason": reason})


def complete_campaign(ledger: Path) -> None:
    with _write_transaction(ledger) as connection:
        campaign = _campaign(connection)
        if campaign["state"] != "armed":
            raise ValueError("only an armed campaign can complete")
        incomplete_chunks = connection.execute(
            "SELECT count(*) FROM chunk WHERE state<>'complete'"
        ).fetchone()[0]
        incomplete_jobs = connection.execute(
            "SELECT count(*) FROM job WHERE state<>'complete'"
        ).fetchone()[0]
        pending_qualifications = connection.execute(
            "SELECT count(*) FROM qualification WHERE state<>'qualified'"
        ).fetchone()[0]
        if incomplete_chunks or incomplete_jobs or pending_qualifications:
            raise ValueError("campaign still has incomplete work or qualification")
        now = utc_now()
        connection.execute(
            "UPDATE campaign SET state='complete',completed_at=? "
            "WHERE campaign_id=? AND state='armed'",
            (now, campaign["campaign_id"]),
        )
        _event(connection, "campaign-completed", {"jobs": campaign["expected_jobs"]})
