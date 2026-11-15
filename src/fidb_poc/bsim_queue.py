"""Adapter from a closed C10 BSim manifest to the durable FID coordinator.

The coordinator state machine is workload-neutral: it stores immutable cells,
leases, attempts, stages, results and recovery transitions.  FID plan
resolution and artifact publication are workload-specific.  This module is the
narrow BSim sibling resolver; it intentionally reuses :class:`Coordinator`
instead of maintaining the older bespoke BSim chunk ledger/supervisor.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import tomllib
from typing import Any, Mapping

from .plan_request import RESOLVED_SCHEMA, queue_identity_digest
from .bsim_sealed_objects import load_sealed_object_inventory

MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
CELL_KIND = "bsim-sealed"
EXECUTOR = "bsim-local"
LIBRARY_ORDER = (
    "openssl",
    "sqlite",
    "xz",
    "zstd",
    "pcre2",
    "lz4",
    "gettext",
    "nghttp2",
    "readline",
    "gmp",
)


class BSimQueueError(ValueError):
    """A BSim manifest cannot be admitted to the durable coordinator."""


@dataclass(frozen=True)
class BSimPreflightAuthority:
    """One manifest resolution reused across cell-level object rehashes."""

    project_root: Path
    manifest_path: Path
    manifest_sha256: str
    manifest: dict[str, Any]
    plan_path: Path
    plan_sha256: str
    resolved_cells: dict[str, dict[str, Any]]
    manifest_items: dict[str, dict[str, Any]]


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BSimQueueError(f"{label} must be an object")
    return dict(value)


def _list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise BSimQueueError(f"{label} must be a list")
    return value


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise BSimQueueError(f"{label} must be a lowercase SHA-256")
    return value


def _inside(root: Path, value: object, label: str, *, file: bool = False) -> Path:
    if not isinstance(value, str) or not value:
        raise BSimQueueError(f"{label} must be a non-empty path")
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise BSimQueueError(f"{label} must be project-relative")
    path = (root / candidate).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise BSimQueueError(f"{label} escapes the project root") from error
    if file and (not path.is_file() or path.is_symlink()):
        raise BSimQueueError(f"{label} is unavailable or unsafe: {path}")
    return path


def validate_bsim_campaign_identity(
    manifest: Mapping[str, Any],
    plan: Mapping[str, Any],
    project_root: str | Path,
    *,
    queue_name: str | None = None,
) -> tuple[str, Path]:
    """Require one campaign identity across plan, manifest, runtime and queue."""

    root = Path(project_root).expanduser().resolve()
    campaign_id = manifest.get("campaign_id")
    if not isinstance(campaign_id, str) or not campaign_id:
        raise BSimQueueError("BSim manifest lacks a campaign ID")
    if plan.get("id") != campaign_id:
        raise BSimQueueError("BSim plan and manifest campaign IDs differ")
    outputs = _mapping(plan.get("outputs"), "plan outputs")
    runtime_root = _inside(root, outputs.get("runtime_root"), "plan runtime root")
    if runtime_root.name != campaign_id:
        raise BSimQueueError("BSim runtime root basename differs from the campaign ID")
    execution = _mapping(manifest.get("execution"), "manifest execution")
    for key in ("campaign_root", "output_root"):
        manifest_root = _inside(root, execution.get(key), f"manifest execution {key}")
        if manifest_root != runtime_root:
            raise BSimQueueError(
                f"BSim manifest execution {key} differs from the plan runtime root"
            )
    if queue_name is not None and queue_name != campaign_id:
        raise BSimQueueError("BSim queue name differs from the campaign ID")
    return campaign_id, runtime_root


def load_bsim_manifest(path: str | Path, project_root: str | Path) -> dict[str, Any]:
    root = Path(project_root).expanduser().resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise BSimQueueError("BSim manifest escapes the project root") from error
    if not candidate.is_file() or candidate.is_symlink():
        raise BSimQueueError(f"BSim manifest is unavailable: {candidate}")
    try:
        document = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimQueueError(f"BSim manifest is unreadable: {candidate}") from error
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != MANIFEST_SCHEMA
    ):
        raise BSimQueueError("unsupported BSim materialized-manifest schema")
    if document.get("state") != "materialized-disarmed":
        raise BSimQueueError("BSim manifest is not materialized-disarmed")
    plan_reference = _mapping(document.get("plan"), "manifest plan")
    plan_path = _inside(root, plan_reference.get("path"), "manifest plan", file=True)
    if _sha256(plan_path) != _digest(
        plan_reference.get("sha256"), "manifest plan digest"
    ):
        raise BSimQueueError("generated BSim plan digest differs from the manifest")
    try:
        plan = tomllib.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BSimQueueError("generated BSim plan is unreadable") from error
    sealed_inputs = plan.get("sealed_inputs")
    if (
        plan.get("schema_version") != "fidb-bsim-backfill-plan/v2"
        or plan.get("state") != "approved-disarmed"
        or plan.get("portable_signatures_only") is not True
        or plan.get("postgresql_materialization") is not False
        or not isinstance(sealed_inputs, dict)
        or sealed_inputs.get("mode") != "fresh-sealed-object-import"
    ):
        raise BSimQueueError(
            "generated BSim plan is not the disarmed fresh sealed-object authority"
        )
    validate_bsim_campaign_identity(document, plan, root)
    input_capture = document.get("input_capture")
    if (
        not isinstance(input_capture, dict)
        or input_capture.get("mode") != "fresh-sealed-object-import"
    ):
        raise BSimQueueError("BSim manifest does not bind fresh sealed-object capture")
    return document


def _fresh_item_cell(
    item: Mapping[str, Any], manifest_path: Path, manifest_sha256: str
) -> dict[str, Any]:
    source_cell_id = item.get("source_cell_id")
    if not isinstance(source_cell_id, str) or not source_cell_id:
        raise BSimQueueError("BSim work item lacks a source-cell ID")
    library = item.get("library_id")
    if library not in LIBRARY_ORDER:
        raise BSimQueueError("BSim work item has an unknown library")
    inventory = _mapping(item.get("sealed_object_inventory"), "sealed object inventory")
    _digest(inventory.get("inventory_sha256"), "sealed object inventory digest")
    object_count = inventory.get("object_count")
    object_bytes = inventory.get("object_bytes")
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 1
        for value in (object_count, object_bytes)
    ):
        raise BSimQueueError("sealed object inventory has invalid counts")
    objects = _list(inventory.get("objects"), "sealed object inventory objects")
    if len(objects) != object_count:
        raise BSimQueueError("sealed object inventory object count differs")
    if any(
        not isinstance(row, dict) or row.get("position") != position
        for position, row in enumerate(objects, start=1)
    ):
        raise BSimQueueError("sealed object inventory order is invalid")
    seal_path = item.get("cell_seal")
    seal_sha = _digest(item.get("cell_seal_sha256"), "cell-seal digest")
    if not isinstance(seal_path, str) or not seal_path:
        raise BSimQueueError("BSim work item lacks a cell-seal path")
    plan = {
        "manifest_path": manifest_path.as_posix(),
        "manifest_sha256": manifest_sha256,
        "source_cell_id": source_cell_id,
        "exact_identity": item.get("exact_identity"),
        "resolved_cell_sha256": item.get("resolved_cell_sha256"),
        "cell_seal": seal_path,
        "cell_seal_sha256": seal_sha,
        # Keep Coordinator cell JSON bounded.  Preflight below reopens the
        # digest-bound manifest and exact-compares every ordered object row.
        "sealed_object_inventory": {
            "schema_version": inventory.get("schema_version"),
            "inventory_sha256": inventory.get("inventory_sha256"),
            "object_count": object_count,
            "object_bytes": object_bytes,
        },
        "language_id": item.get("language_id"),
        "compiler_spec_id": item.get("compiler_spec_id"),
        "analysis_policy_ids": item.get("analysis_policy_ids"),
        "analysis_policy_source": item.get("analysis_policy_source"),
        "pipeline_manifest": item.get("pipeline_manifest"),
        "comparison_project": item.get("comparison_project"),
    }
    return {
        "id": source_cell_id,
        "kind": CELL_KIND,
        "matrix": f"c10-{library}",
        "status": "planned",
        "blockers": [],
        "library": {
            "rank": item.get("library_rank"),
            "id": library,
            "version": item.get("library_version"),
            "workload_stratum_id": item.get("workload_stratum_id"),
        },
        "routing": {"executor": EXECUTOR, "worker_pool": EXECUTOR},
        "bsim": plan,
    }


def resolve_bsim_plan(
    request_path: str | Path,
    project_root: str | Path,
    *,
    _toolchain_catalog: dict[str, object] | None = None,
    _qualification_validation_cache: set[str] | None = None,
) -> dict[str, object]:
    """Resolve a closed BSim manifest into the coordinator's common plan shape."""

    del _toolchain_catalog, _qualification_validation_cache
    root = Path(project_root).expanduser().resolve()
    manifest_path = Path(request_path)
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    manifest_path = manifest_path.resolve()
    manifest = load_bsim_manifest(manifest_path, root)
    manifest_sha = _sha256(manifest_path)
    relative_manifest = manifest_path.relative_to(root)

    libraries = [
        _mapping(row, "manifest library")
        for row in _list(manifest.get("libraries"), "manifest libraries")
    ]
    if tuple(row.get("library_id") for row in libraries) != LIBRARY_ORDER:
        raise BSimQueueError("BSim manifest library order differs from C10")
    if any(row.get("cell_count") != 222 for row in libraries):
        raise BSimQueueError("BSim manifest must contain 222 cells per library")
    items = [
        _mapping(row, "manifest work item")
        for row in _list(manifest.get("work_items"), "manifest work items")
    ]
    if len(items) != 2_220:
        raise BSimQueueError("BSim manifest must contain exactly 2,220 work items")
    all_cells = [
        _fresh_item_cell(item, relative_manifest, manifest_sha) for item in items
    ]
    ids = [str(cell["id"]) for cell in all_cells]
    if len(set(ids)) != len(ids):
        raise BSimQueueError("BSim manifest repeats source-cell IDs")
    counts = {library: 0 for library in LIBRARY_ORDER}
    for cell in all_cells:
        counts[str(cell["library"]["id"])] += 1  # type: ignore[index]
    if any(value != 222 for value in counts.values()):
        raise BSimQueueError(f"BSim resolved cells are not 222 per library: {counts}")

    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    production = [
        _mapping(row, "production chunk")
        for row in _list(chunks.get("production_chunks"), "production chunks")
    ]
    continuation = manifest.get("continuation")
    production_scope = manifest.get("production_scope")
    by_library = {
        library: {
            str(cell["id"])
            for cell in all_cells
            if cell["library"]["id"] == library  # type: ignore[index]
        }
        for library in LIBRARY_ORDER
    }
    if continuation is None:
        if production_scope is None:
            selected_libraries = LIBRARY_ORDER
            if (
                len(production) != 10
                or tuple(row.get("library_id") for row in production)
                != selected_libraries
                or any(row.get("cell_count") != 222 for row in production)
            ):
                raise BSimQueueError(
                    "manifest lacks ten ordered 222-cell production chunks"
                )
        else:
            scoped = _mapping(production_scope, "manifest production scope")
            selected = scoped.get("selected_libraries")
            excluded = scoped.get("excluded_libraries")
            if not isinstance(selected, list) or not all(
                isinstance(value, str) for value in selected
            ):
                raise BSimQueueError(
                    "manifest production scope lacks selected libraries"
                )
            selected_libraries = tuple(selected)
            expected_selected = tuple(
                library for library in LIBRARY_ORDER if library in selected_libraries
            )
            expected_excluded = [
                library
                for library in LIBRARY_ORDER
                if library not in selected_libraries
            ]
            if (
                scoped.get("schema_version") != "fidb-bsim-production-scope/v1"
                or scoped.get("mode") != "ordered-library-subset"
                or not selected_libraries
                or len(set(selected_libraries)) != len(selected_libraries)
                or selected_libraries != expected_selected
                or excluded != expected_excluded
                or scoped.get("production_cells") != len(selected_libraries) * 222
                or len(production) != len(selected_libraries)
                or tuple(row.get("library_id") for row in production)
                != selected_libraries
                or any(row.get("cell_count") != 222 for row in production)
            ):
                raise BSimQueueError(
                    "manifest production scope is not an ordered complete-library subset"
                )
        for row in production:
            source_ids = row.get("source_cell_ids")
            library = str(row.get("library_id"))
            if (
                not isinstance(source_ids, list)
                or set(source_ids) != by_library[library]
            ):
                raise BSimQueueError(
                    f"production chunk does not close library {library}"
                )
        cells = [
            cell
            for cell in all_cells
            if cell["library"]["id"] in selected_libraries  # type: ignore[index]
        ]
        matrices = [
            {
                "id": f"c10-{library}",
                "kind": CELL_KIND,
                "library_id": library,
                "position": position,
            }
            for position, library in enumerate(selected_libraries, start=1)
        ]
    else:
        continued = _mapping(continuation, "manifest continuation")
        source_ids = continued.get("source_cell_ids")
        selected_cells = continued.get("selected_cells")
        if (
            continued.get("schema_version") != "fidb-bsim-successor-continuation/v1"
            or len(production) != 1
            or production[0].get("library_id") != "openssl"
            or not isinstance(source_ids, list)
            or not source_ids
            or len(source_ids) != selected_cells
            or production[0].get("source_cell_ids") != source_ids
            or production[0].get("cell_count") != selected_cells
            or not set(source_ids) < by_library["openssl"]
        ):
            raise BSimQueueError("manifest continuation is not one exact OpenSSL tail")
        by_id = {str(cell["id"]): cell for cell in all_cells}
        cells = [by_id[str(source_id)] for source_id in source_ids]
        matrices = [
            {
                "id": "c10-openssl",
                "kind": CELL_KIND,
                "library_id": "openssl",
                "position": 1,
            }
        ]

    queue_preview = [
        {
            "position": position,
            "base_cell": cell["id"],
            "factor_variants": [],
            "state": "planned",
            "blockers": [],
        }
        for position, cell in enumerate(cells, start=1)
    ]
    digest_core = {
        "schema_version": RESOLVED_SCHEMA,
        "authority": {
            "manifest_path": relative_manifest.as_posix(),
            "manifest_sha256": manifest_sha,
            "campaign_id": manifest.get("campaign_id"),
            "selected_population_sha256": manifest.get("selected_population_sha256"),
            "continuation_population_sha256": (
                continuation.get("population_sha256")
                if isinstance(continuation, dict)
                else None
            ),
        },
        "matrices": matrices,
        "cells": cells,
        "queue_preview": queue_preview,
    }
    return {
        **digest_core,
        "name": str(manifest.get("campaign_id")),
        "plan_digest": hashlib.sha256(
            b"fidb-bsim-coordinator-plan\x00v1\x00" + _canonical(digest_core)
        ).hexdigest(),
        "summary": {
            "matrices": len(matrices),
            "base_cells": len(cells),
            "desired_cells": len(cells),
            "planned_cells": len(cells),
            "blocked_cells": 0,
        },
        "queue_digest": queue_identity_digest(queue_preview),
        "inventory": {
            "manifest_path": relative_manifest.as_posix(),
            "manifest_sha256": manifest_sha,
        },
    }


def resolve_bsim_typed_canary_plan(
    request_path: str | Path,
    project_root: str | Path,
    *,
    _toolchain_catalog: dict[str, object] | None = None,
    _qualification_validation_cache: set[str] | None = None,
) -> dict[str, object]:
    """Resolve the sealed one-cell typed-path canary without weakening closure.

    The complete 2,220-cell manifest is resolved first.  Only then is the
    manifest-bound, unique minimum-Program p95 canary projected into an
    isolated coordinator plan.
    """

    del _toolchain_catalog, _qualification_validation_cache
    root = Path(project_root).expanduser().resolve()
    manifest_path = Path(request_path)
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    manifest_path = manifest_path.resolve()
    manifest = load_bsim_manifest(manifest_path, root)
    manifest_sha = _sha256(manifest_path)
    relative_manifest = manifest_path.relative_to(root)
    libraries = [
        _mapping(row, "manifest library")
        for row in _list(manifest.get("libraries"), "manifest libraries")
    ]
    if tuple(row.get("library_id") for row in libraries) != LIBRARY_ORDER:
        raise BSimQueueError("BSim manifest library order differs from C10")
    if any(row.get("cell_count") != 222 for row in libraries):
        raise BSimQueueError("BSim manifest must contain 222 cells per library")
    items = [
        _mapping(row, "manifest work item")
        for row in _list(manifest.get("work_items"), "manifest work items")
    ]
    if len(items) != 2_220:
        raise BSimQueueError("BSim manifest must contain exactly 2,220 work items")
    all_cells = [
        _fresh_item_cell(item, relative_manifest, manifest_sha) for item in items
    ]
    ids = [str(cell["id"]) for cell in all_cells]
    if len(set(ids)) != len(ids):
        raise BSimQueueError("BSim manifest repeats source-cell IDs")
    counts = {library: 0 for library in LIBRARY_ORDER}
    for cell in all_cells:
        counts[str(cell["library"]["id"])] += 1  # type: ignore[index]
    if any(value != 222 for value in counts.values()):
        raise BSimQueueError(f"BSim resolved cells are not 222 per library: {counts}")
    typed = _mapping(manifest.get("typed_canary"), "typed canary")
    expected = {
        "schema_version": "fidb-bsim-c10-typed-canary/v1",
        "mode": "isolated-one-cell-prearm",
        "selection": "minimum-program-count-among-exact-p95-canary-chunks",
        "chunk_id": "canary-02-sqlite",
        "library_id": "sqlite",
        "workload_stratum_id": "c10-sqlite",
        "expected_cells": 1,
        "expected_programs": 1,
        "max_workers": 1,
        "require_h2_round_trip": True,
        "required_before_production_arm": True,
        "counts_toward_stratum_qualification": False,
        "require_terminal_evidence": True,
        "systemd_unit": "fidb-bsim-typed-canary-v45.service",
        "production_admission_effect": "none",
    }
    for key, value in expected.items():
        if typed.get(key) != value:
            raise BSimQueueError(f"typed canary {key} differs from authority")
    chunks = _mapping(manifest.get("chunks"), "manifest chunks")
    canaries = [
        _mapping(row, "canary chunk")
        for row in _list(chunks.get("canary_chunks"), "canary chunks")
    ]
    candidates = [row for row in canaries if row.get("chunk_id") == typed["chunk_id"]]
    if len(candidates) != 1:
        raise BSimQueueError("typed canary chunk is not unique")
    chunk = candidates[0]
    chunk_bytes = _canonical(chunk)
    digest = hashlib.sha256()
    digest.update(b"fidb-bsim-c10-typed-canary-chunk\x00v1\x00")
    digest.update(len(chunk_bytes).to_bytes(8, "big"))
    digest.update(chunk_bytes)
    if typed.get("chunk_sha256") != digest.hexdigest():
        raise BSimQueueError("typed canary chunk digest changed")
    program_counts = [int(row.get("program_count_min", -1)) for row in canaries]
    if (
        program_counts.count(min(program_counts)) != 1
        or chunk.get("program_count_min") != min(program_counts)
        or chunk.get("program_count_max") != min(program_counts)
        or chunk.get("cell_count") != 1
        or chunk.get("requires_h2_round_trip") is not True
        or chunk.get("source_cell_ids") != [typed.get("source_cell_id")]
    ):
        raise BSimQueueError("typed canary is not the unique one-cell minimum")
    cells = [
        cell for cell in all_cells if cell.get("id") == typed.get("source_cell_id")
    ]
    if len(cells) != 1:
        raise BSimQueueError("typed canary source cell is not uniquely resolved")
    cell = cells[0]
    if cell.get("matrix") != typed.get("workload_stratum_id"):
        raise BSimQueueError("typed canary cell differs from its workload stratum")
    queue_preview = [
        {
            "position": 1,
            "base_cell": cell["id"],
            "factor_variants": [],
            "state": "planned",
            "blockers": [],
        }
    ]
    matrix = {
        "id": typed["workload_stratum_id"],
        "kind": CELL_KIND,
        "library_id": typed["library_id"],
        "position": 1,
    }
    digest_core = {
        "schema_version": RESOLVED_SCHEMA,
        "authority": {
            "manifest_path": relative_manifest.as_posix(),
            "manifest_sha256": manifest_sha,
            "campaign_id": manifest.get("campaign_id"),
            "typed_canary": typed,
        },
        "matrices": [matrix],
        "cells": [cell],
        "queue_preview": queue_preview,
    }
    return {
        **digest_core,
        "name": f"{manifest.get('campaign_id')}-typed-canary",
        "plan_digest": hashlib.sha256(
            b"fidb-bsim-typed-canary-coordinator-plan\x00v1\x00"
            + _canonical(digest_core)
        ).hexdigest(),
        "summary": {
            "matrices": 1,
            "base_cells": 1,
            "desired_cells": 1,
            "planned_cells": 1,
            "blocked_cells": 0,
        },
        "queue_digest": queue_identity_digest(queue_preview),
        "inventory": {
            "manifest_path": relative_manifest.as_posix(),
            "manifest_sha256": manifest_sha,
            "typed_canary_chunk_sha256": typed["chunk_sha256"],
        },
    }


def prepare_bsim_preflight_authority(
    cells: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
    project_root: str | Path,
) -> BSimPreflightAuthority:
    """Load, hash, and resolve one shared manifest exactly once."""

    if not cells:
        raise BSimQueueError("BSim preflight selected no cells")
    root = Path(project_root).expanduser().resolve()
    manifest_paths: set[Path] = set()
    manifest_digests: set[str] = set()
    for cell in cells:
        if cell.get("kind") != CELL_KIND:
            raise BSimQueueError("resolved cell is not a sealed-object BSim cell")
        bsim = _mapping(cell.get("bsim"), "cell BSim authority")
        manifest_paths.add(
            _inside(root, bsim.get("manifest_path"), "cell manifest", file=True)
        )
        manifest_digests.add(
            _digest(bsim.get("manifest_sha256"), "cell manifest digest")
        )
    if len(manifest_paths) != 1 or len(manifest_digests) != 1:
        raise BSimQueueError("BSim preflight cells mix materialized authorities")
    manifest_path = next(iter(manifest_paths))
    expected_manifest_sha = next(iter(manifest_digests))
    if _sha256(manifest_path) != expected_manifest_sha:
        raise BSimQueueError("cell materialized manifest digest changed")
    manifest = load_bsim_manifest(manifest_path, root)
    resolved = resolve_bsim_plan(manifest_path, root)
    resolved_cells: dict[str, dict[str, Any]] = {}
    for row in _list(resolved.get("cells"), "resolved BSim cells"):
        normalized = _mapping(row, "resolved BSim cell")
        cell_id = normalized.get("id")
        if not isinstance(cell_id, str) or cell_id in resolved_cells:
            raise BSimQueueError("resolved BSim manifest repeats a cell ID")
        resolved_cells[cell_id] = normalized
    requested_ids = {str(cell.get("id")) for cell in cells}
    if not requested_ids.issubset(resolved_cells):
        typed = resolve_bsim_typed_canary_plan(manifest_path, root)
        typed_cells: dict[str, dict[str, Any]] = {}
        for row in _list(typed.get("cells"), "resolved typed-canary cells"):
            normalized = _mapping(row, "resolved typed-canary cell")
            cell_id = normalized.get("id")
            if not isinstance(cell_id, str) or cell_id in typed_cells:
                raise BSimQueueError("resolved typed canary repeats a cell ID")
            typed_cells[cell_id] = normalized
        if requested_ids != set(typed_cells):
            raise BSimQueueError(
                "BSim preflight cells are outside production and typed authority"
            )
        resolved_cells = typed_cells
    manifest_items: dict[str, dict[str, Any]] = {}
    for row in _list(manifest.get("work_items"), "manifest work items"):
        normalized = _mapping(row, "manifest work item")
        cell_id = normalized.get("source_cell_id")
        if not isinstance(cell_id, str) or cell_id in manifest_items:
            raise BSimQueueError("BSim manifest repeats a work-item cell ID")
        manifest_items[cell_id] = normalized
    plan_reference = _mapping(manifest.get("plan"), "manifest plan")
    plan_path = _inside(root, plan_reference.get("path"), "manifest plan", file=True)
    plan_sha256 = _digest(plan_reference.get("sha256"), "manifest plan digest")
    if _sha256(plan_path) != plan_sha256:
        raise BSimQueueError("generated BSim plan digest changed")
    return BSimPreflightAuthority(
        project_root=root,
        manifest_path=manifest_path,
        manifest_sha256=expected_manifest_sha,
        manifest=manifest,
        plan_path=plan_path,
        plan_sha256=plan_sha256,
        resolved_cells=resolved_cells,
        manifest_items=manifest_items,
    )


def preflight_bsim_cell(
    cell: Mapping[str, Any],
    project_root: str | Path,
    *,
    authority: BSimPreflightAuthority | None = None,
) -> dict[str, object]:
    """Rehash one cell against a once-resolved closed manifest authority."""

    root = Path(project_root).expanduser().resolve()
    if authority is None:
        authority = prepare_bsim_preflight_authority((cell,), root)
    elif authority.project_root != root:
        raise BSimQueueError("BSim preflight authority uses a different project root")
    if cell.get("kind") != CELL_KIND:
        raise BSimQueueError("resolved cell is not a sealed-object BSim cell")
    matches = authority.resolved_cells.get(str(cell.get("id")))
    if matches is None or matches != dict(cell):
        raise BSimQueueError("queued BSim cell differs from current closed authority")
    bsim = _mapping(cell.get("bsim"), "cell BSim authority")
    if (
        _inside(root, bsim.get("manifest_path"), "cell manifest", file=True)
        != authority.manifest_path
        or _digest(bsim.get("manifest_sha256"), "cell manifest digest")
        != authority.manifest_sha256
    ):
        raise BSimQueueError("queued BSim cell differs from preflight authority")
    seal = _inside(root, bsim.get("cell_seal"), "cell source seal", file=True)
    if _sha256(seal) != _digest(
        bsim.get("cell_seal_sha256"), "cell source seal digest"
    ):
        raise BSimQueueError("queued BSim source-cell seal changed")
    expected_inventory = _mapping(
        bsim.get("sealed_object_inventory"), "cell object inventory"
    )
    observed_inventory = load_sealed_object_inventory(seal, root)
    expected_inventory_fields = {
        "schema_version": expected_inventory.get("schema_version"),
        "inventory_sha256": expected_inventory.get("inventory_sha256"),
        "object_count": expected_inventory.get("object_count"),
        "object_bytes": expected_inventory.get("object_bytes"),
    }
    observed_inventory_fields = {
        "schema_version": observed_inventory.get("schema_version"),
        "inventory_sha256": observed_inventory.get("inventory_sha256"),
        "object_count": observed_inventory.get("object_count"),
        "object_bytes": observed_inventory.get("object_bytes"),
    }
    if observed_inventory_fields != expected_inventory_fields:
        raise BSimQueueError(
            "queued BSim sealed-object inventory differs from closed authority"
        )
    manifest_item = authority.manifest_items.get(str(cell.get("id")))
    if manifest_item is None:
        raise BSimQueueError("queued BSim cell is not unique in its closed manifest")
    manifest_inventory = _mapping(
        manifest_item.get("sealed_object_inventory"),
        "manifest sealed object inventory",
    )
    observed_closed_inventory = {
        "schema_version": observed_inventory.get("schema_version"),
        "authority": "cell-seal.evidence.analysis_artifact_path+analysis_artifact_sha256",
        "order": "cell-seal-semicolon-order",
        "cell_seal_sha256": observed_inventory.get("cell_seal_sha256"),
        "inventory_sha256": observed_inventory.get("inventory_sha256"),
        "object_count": observed_inventory.get("object_count"),
        "object_bytes": observed_inventory.get("object_bytes"),
        "objects": observed_inventory.get("objects"),
    }
    if dict(manifest_inventory) != observed_closed_inventory:
        raise BSimQueueError(
            "current ordered sealed objects differ from the closed manifest"
        )
    library = _mapping(cell.get("library"), "cell library")
    return {
        "cell_id": cell.get("id"),
        "library_id": library.get("id"),
        "workload_stratum_id": library.get("workload_stratum_id"),
        "manifest_path": authority.manifest_path,
        "manifest_sha256": authority.manifest_sha256,
        "plan_path": authority.plan_path,
        "plan_sha256": authority.plan_sha256,
        "cell_seal": seal,
        "object_inventory": observed_inventory_fields,
        "ordered_object_count": len(observed_inventory.get("objects", [])),
        "comparison_project": bsim.get("comparison_project"),
    }
