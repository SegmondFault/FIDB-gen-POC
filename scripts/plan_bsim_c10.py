#!/usr/bin/env python3
"""Materialize the exact C10 BSim population from the frozen C53 safeguard.

This command is deterministic and read-only apart from creating its requested
JSON output.  It does not initialize a work ledger, arm a campaign, run Ghidra,
or create a BSim database.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat
import tomllib
from typing import Any, Iterable, Mapping

from fidb_poc.bsim_sealed_objects import (
    INVENTORY_SCHEMA as SEALED_OBJECT_INVENTORY_SCHEMA,
    SealedObjectError,
    load_sealed_object_inventory,
)
from fidb_poc.plan_request import queue_identity_digest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PLAN_SCHEMA = "fidb-bsim-backfill-plan/v2"
MANIFEST_SCHEMA = "fidb-bsim-c10-materialized-work-plan/v1"
SOURCE_SCHEMA = "fidb-source-pack/v1"
SAFEGUARD_SCHEMA = "fidb-export-safeguard/v1"
BRIDGE_SCHEMA = "fidb-bsim-analysis-policy-bridge/v1"
PROJECT_TREE_SCHEMA = "fidb-bsim-project-tree-sha256/v1"
SELECTED_POPULATION_SCHEMA = "fidb-bsim-c10-selected-population/v1"
FRESH_SELECTED_POPULATION_SCHEMA = "fidb-bsim-c10-selected-population/v2"
SEALED_OBJECT_POPULATION_SCHEMA = "fidb-bsim-c10-sealed-object-population/v1"
FRESH_INPUT_MODE = "fresh-sealed-object-import"
SUCCESSOR_POPULATION_DOMAIN = b"fidb-bsim-successor-population\x00v1\x00"

C10_LIBRARY_IDS = (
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
EXPECTED_SOURCE_CELLS = 9_750
EXPECTED_SOURCE_LIBRARIES = 53
EXPECTED_EXCLUDED_LIBRARIES = 43
EXPECTED_CELLS_PER_LIBRARY = 222
EXPECTED_SELECTED_CELLS = 2_220
EXPECTED_BRIDGE_CELLS = 2_046


class C10PlanError(ValueError):
    """A reviewed C10 materialization input failed closed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise C10PlanError(f"{label} must be a table/object")
    return value


def _require_list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise C10PlanError(f"{label} must be an array")
    return value


def _require_hex(value: object, label: str, length: int = 64) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise C10PlanError(f"{label} must be {length} lowercase hexadecimal digits")
    return value


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise C10PlanError(f"could not read {label}: {path}") from error
    if not isinstance(value, dict):
        raise C10PlanError(f"{label} must contain a JSON object")
    return value


def _load_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise C10PlanError(f"could not read {label}: {path}") from error
    if not isinstance(value, dict):
        raise C10PlanError(f"{label} must contain a TOML table")
    return value


def _relative_path(project_root: Path, path: Path, label: str) -> str:
    try:
        return path.resolve().relative_to(project_root.resolve()).as_posix()
    except ValueError as error:
        raise C10PlanError(f"{label} is outside the project: {path}") from error


def _reviewed_path(project_root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise C10PlanError(f"{label} must be a non-empty project-relative path")
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise C10PlanError(f"{label} must be a safe project-relative path")
    path = (project_root / relative).resolve()
    _relative_path(project_root, path, label)
    return path


def _require_regular_file(path: Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise C10PlanError(f"{label} is unavailable or unsafe: {path}")


def _identity_parts(identity: object) -> tuple[str, str, str, str]:
    if not isinstance(identity, str):
        raise C10PlanError("safeguard identity must be a string")
    library_version, separator, route_treatment = identity.partition(":")
    library, at, version = library_version.partition("@")
    route, colon, treatment = route_treatment.rpartition(":")
    if not all((separator, at, colon, library, version, route, treatment)):
        raise C10PlanError(f"invalid exact cell identity: {identity!r}")
    return library, version, route, treatment


def _canonical_digest(domain: bytes, value: object) -> str:
    rendered = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256()
    digest.update(domain)
    digest.update(len(rendered).to_bytes(8, "big"))
    digest.update(rendered)
    return digest.hexdigest()


def _successor_population_sha256(document: Mapping[str, Any]) -> str:
    core = dict(document)
    core.pop("population_sha256", None)
    payload = json.dumps(
        core,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(SUCCESSOR_POPULATION_DOMAIN + payload).hexdigest()


def _scan_tree_shape(root: Path) -> dict[str, Any]:
    """Digest sorted path/kind/size metadata without rereading large project bytes."""

    if not root.is_dir() or root.is_symlink():
        raise C10PlanError(f"tree root is unavailable or unsafe: {root}")
    records: list[tuple[str, str, int]] = []
    pending = [root]
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                metadata = entry.stat(follow_symlinks=False)
                path = Path(entry.path)
                relative = path.relative_to(root).as_posix()
                if stat.S_ISLNK(metadata.st_mode):
                    raise C10PlanError(f"tree contains a symlink: {path}")
                if stat.S_ISDIR(metadata.st_mode):
                    records.append((relative, "directory", 0))
                    pending.append(path)
                elif stat.S_ISREG(metadata.st_mode):
                    records.append((relative, "file", metadata.st_size))
                else:
                    raise C10PlanError(f"tree contains a special entry: {path}")
    records.sort(key=lambda row: row[0].encode("utf-8"))
    core = [
        {"path": relative, "kind": kind, **({"bytes": size} if kind == "file" else {})}
        for relative, kind, size in records
    ]
    return {
        "schema_version": "fidb-bsim-tree-shape/v1",
        "sha256": _canonical_digest(b"fidb-bsim-tree-shape\x00v1\x00", core),
        "files": sum(kind == "file" for _, kind, _ in records),
        "directories": sum(kind == "directory" for _, kind, _ in records),
        "bytes": sum(size for _, kind, size in records if kind == "file"),
    }


def _sealed_input_specification(
    plan: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Return the reviewed fresh-input contract, or preserve the legacy path."""

    value = plan.get("sealed_inputs")
    if value is None:
        return None
    specification = dict(_require_mapping(value, "sealed_inputs"))
    expected = {
        "mode": FRESH_INPUT_MODE,
        "authority": "cell-seal-evidence-analysis-artifacts",
        "inventory_order": "cell-seal-semicolon-order",
        "digest_algorithm": "sha256",
        "rehash_before_import": True,
        "require_one_program_per_object": True,
        "retained_project_role": "comparison-only-optional",
        "project_creation": "isolated-clean-create",
    }
    for key, expected_value in expected.items():
        if specification.get(key) != expected_value:
            raise C10PlanError(f"sealed_inputs.{key} must be {expected_value!r}")
    if set(specification) != set(expected):
        unexpected = sorted(set(specification) - set(expected))
        missing = sorted(set(expected) - set(specification))
        raise C10PlanError(
            "sealed_inputs contract is not exact "
            f"(missing={missing}, unexpected={unexpected})"
        )
    return specification


def _sealed_object_inventory(
    project_root: Path,
    seal_path: Path,
    *,
    identity: str,
) -> dict[str, Any]:
    """Rehash the exact ordered object inventory recorded by one cell seal."""
    try:
        inventory = load_sealed_object_inventory(seal_path, project_root)
    except SealedObjectError as error:
        raise C10PlanError(
            f"sealed object inventory failed for {identity}: {error}"
        ) from error
    objects = [
        {
            "position": row["position"],
            "attempt_relative_path": row["attempt_relative_path"],
            "project_relative_path": row["project_relative_path"],
            "import_name": row["import_name"],
            "bytes": row["bytes"],
            "sha256": row["sha256"],
            "executable_md5": row["executable_md5"],
        }
        for row in inventory["objects"]
    ]
    return {
        "schema_version": SEALED_OBJECT_INVENTORY_SCHEMA,
        "authority": "cell-seal.evidence.analysis_artifact_path+analysis_artifact_sha256",
        "order": "cell-seal-semicolon-order",
        "cell_seal_sha256": inventory["cell_seal_sha256"],
        "inventory_sha256": inventory["inventory_sha256"],
        "object_count": inventory["object_count"],
        "object_bytes": inventory["object_bytes"],
        "objects": objects,
    }


def _retained_project_comparison(
    project_root: Path,
    attempt_root: Path,
) -> dict[str, Any]:
    """Describe retained project availability without making it authoritative."""

    result: dict[str, Any] = {
        "role": "comparison-only-optional",
        "available": False,
    }
    retained_root = attempt_root / "work/ghidra/projects"
    if not retained_root.is_dir() or retained_root.is_symlink():
        result["reason"] = "retained-project-root-unavailable"
        return result
    candidates = sorted(
        retained_root.rglob("*.gpr"), key=lambda path: path.as_posix().encode("utf-8")
    )
    if len(candidates) != 1:
        result.update(
            {
                "reason": "retained-project-count-not-one",
                "candidate_count": len(candidates),
            }
        )
        return result
    project_file = candidates[0]
    repository = project_file.with_suffix(".rep")
    if (
        not project_file.is_file()
        or project_file.is_symlink()
        or not repository.is_dir()
        or repository.is_symlink()
    ):
        result["reason"] = "retained-project-pair-unavailable-or-unsafe"
        return result
    try:
        snapshot = _project_tree_snapshot(project_file.parent, project_file.stem)
    except (C10PlanError, OSError) as error:
        result.update(
            {
                "reason": "retained-project-snapshot-unavailable",
                "error_type": type(error).__name__,
            }
        )
        return result
    result.update(
        {
            "available": True,
            "source_project_parent": _relative_path(
                project_root, project_file.parent, "retained comparison project parent"
            ),
            "project_name": project_file.stem,
            "project_tree_snapshot": snapshot,
            "project_tree_sha256": snapshot["sha256"],
        }
    )
    return result


def _project_tree_snapshot(project_parent: Path, project_name: str) -> dict[str, Any]:
    """Hash a .gpr/.rep pair with the exact capture-side content schema."""

    if not project_name or Path(project_name).name != project_name:
        raise C10PlanError("project name must be one safe path element")
    gpr = project_parent / f"{project_name}.gpr"
    repository = project_parent / f"{project_name}.rep"
    _require_regular_file(gpr, "Ghidra project file")
    if not repository.is_dir() or repository.is_symlink():
        raise C10PlanError(f"Ghidra repository is unavailable or unsafe: {repository}")
    entries: list[tuple[Path, str, str]] = [(gpr, gpr.name, "file")]
    for path in sorted(
        repository.rglob("*"),
        key=lambda item: item.relative_to(repository).as_posix().encode("utf-8"),
    ):
        metadata = path.lstat()
        relative = f"{repository.name}/{path.relative_to(repository).as_posix()}"
        if stat.S_ISLNK(metadata.st_mode):
            raise C10PlanError(f"Ghidra project contains a symlink: {path}")
        if stat.S_ISDIR(metadata.st_mode):
            entries.append((path, relative, "directory"))
        elif stat.S_ISREG(metadata.st_mode):
            entries.append((path, relative, "file"))
        else:
            raise C10PlanError(f"Ghidra project contains a special entry: {path}")
    entries.sort(key=lambda row: row[1].encode("utf-8"))
    digest = hashlib.sha256()
    digest.update(b"fidb-bsim-project-tree\x00v1\x00")
    files = 0
    directories = 0
    total_bytes = 0
    for path, relative, kind in entries:
        kind_bytes = kind.encode("ascii")
        path_bytes = relative.encode("utf-8")
        digest.update(len(kind_bytes).to_bytes(8, "big"))
        digest.update(kind_bytes)
        digest.update(len(path_bytes).to_bytes(8, "big"))
        digest.update(path_bytes)
        if kind == "directory":
            directories += 1
            continue
        size = path.stat().st_size
        digest.update(size.to_bytes(8, "big"))
        digest.update(bytes.fromhex(sha256_file(path)))
        files += 1
        total_bytes += size
    return {
        "schema_version": PROJECT_TREE_SCHEMA,
        "sha256": digest.hexdigest(),
        "files": files,
        "directories": directories,
        "bytes": total_bytes,
    }


def _analysis_policies(seal: Mapping[str, Any]) -> list[str]:
    timing = seal.get("timing", {})
    spans = timing.get("spans", []) if isinstance(timing, dict) else []
    policies = {
        str(span["metrics"]["analysis_policy"])
        for span in spans
        if isinstance(span, dict)
        and span.get("stage") == "ghidra-import-analysis"
        and isinstance(span.get("metrics"), dict)
        and span["metrics"].get("analysis_policy")
    }
    if len(policies) > 1:
        raise C10PlanError("cell seal identifies multiple Ghidra analysis policies")
    return sorted(policies)


def _source_rows(
    project_root: Path,
    plan: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, Any]]:
    selection = _require_mapping(plan.get("selection"), "selection")
    if selection.get("source_authority") != "sources/c-top10-v1.toml":
        raise C10PlanError("C10 selection must use sources/c-top10-v1.toml")
    source_path = _reviewed_path(
        project_root, selection.get("source_authority"), "C10 source authority"
    )
    _require_regular_file(source_path, "C10 source authority")
    source_sha256 = sha256_file(source_path)
    if source_sha256 != selection.get("source_authority_sha256"):
        raise C10PlanError("C10 source-authority digest differs from the plan")
    source_pack = _load_toml(source_path, "C10 source authority")
    if (
        source_pack.get("schema_version") != SOURCE_SCHEMA
        or source_pack.get("id") != "c-top10-v1"
    ):
        raise C10PlanError("unsupported or incorrect C10 source authority")

    requested_order = tuple(
        _require_list(selection.get("ordered_libraries"), "ordered_libraries")
    )
    if requested_order != C10_LIBRARY_IDS:
        raise C10PlanError("ordered C10 library list differs from the frozen scope")
    if (
        selection.get("expected_libraries") != len(C10_LIBRARY_IDS)
        or selection.get("expected_cells_per_library") != EXPECTED_CELLS_PER_LIBRARY
        or selection.get("expected_exact_cells") != EXPECTED_SELECTED_CELLS
    ):
        raise C10PlanError("C10 expected population contract is not exact")

    rows = _require_list(source_pack.get("source"), "source authority entries")
    if len(rows) != len(C10_LIBRARY_IDS):
        raise C10PlanError("C10 source authority must contain exactly ten releases")
    normalized: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for expected_rank, (expected_id, value) in enumerate(
        zip(C10_LIBRARY_IDS, rows, strict=True), start=1
    ):
        row = _require_mapping(value, f"source rank {expected_rank}")
        if row.get("rank") != expected_rank or row.get("id") != expected_id:
            raise C10PlanError("source authority rank/order differs from frozen C10")
        version = row.get("version")
        source_digest = _require_hex(row.get("sha256"), f"{expected_id} source SHA-256")
        if not isinstance(version, str) or not version:
            raise C10PlanError(f"{expected_id} has no source version")
        normalized_row = {
            "rank": expected_rank,
            "id": expected_id,
            "version": version,
            "source_sha256": source_digest,
        }
        normalized.append(normalized_row)
        by_id[expected_id] = normalized_row
    return (
        normalized,
        by_id,
        {
            "path": _relative_path(project_root, source_path, "C10 source authority"),
            "sha256": source_sha256,
        },
    )


def _load_safeguard(
    project_root: Path,
    plan: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    specification = _require_mapping(plan.get("source_population"), "source_population")
    if specification.get("expected_source_cells") != EXPECTED_SOURCE_CELLS:
        raise C10PlanError("source population must remain the 9,750-cell C53 safeguard")
    receipt_path = _reviewed_path(
        project_root, specification.get("safeguard_receipt"), "C53 safeguard receipt"
    )
    _require_regular_file(receipt_path, "C53 safeguard receipt")
    receipt_sha256 = sha256_file(receipt_path)
    if receipt_sha256 != specification.get("safeguard_receipt_sha256"):
        raise C10PlanError("C53 safeguard-receipt digest differs from the plan")
    receipt = _load_json(receipt_path, "C53 safeguard receipt")
    if receipt.get("schema_version") != SAFEGUARD_SCHEMA:
        raise C10PlanError("unsupported C53 safeguard schema")
    if (
        receipt.get("population_sha256") != specification.get("population_sha256")
        or receipt.get("artifact_count") != EXPECTED_SOURCE_CELLS
    ):
        raise C10PlanError("frozen C53 population differs from the plan")
    artifacts = _require_list(receipt.get("artifacts"), "C53 safeguard artifacts")
    if len(artifacts) != EXPECTED_SOURCE_CELLS:
        raise C10PlanError("C53 safeguard artifact list is not 9,750 cells")
    ledger = _require_mapping(receipt.get("ledger_snapshot"), "C53 ledger snapshot")
    if ledger.get("path") != specification.get("ledger_snapshot") or ledger.get(
        "sha256"
    ) != specification.get("ledger_snapshot_sha256"):
        raise C10PlanError("C53 ledger-snapshot binding differs from the plan")
    _require_hex(ledger.get("sha256"), "C53 ledger-snapshot SHA-256")
    identities = [
        str(_require_mapping(row, "safeguard artifact").get("identity"))
        for row in artifacts
    ]
    if len(set(identities)) != EXPECTED_SOURCE_CELLS:
        raise C10PlanError("C53 safeguard repeats an exact identity")
    library_counts = Counter(_identity_parts(identity)[0] for identity in identities)
    if len(library_counts) != EXPECTED_SOURCE_LIBRARIES:
        raise C10PlanError("C53 safeguard does not contain exactly 53 libraries")
    return receipt, {
        "receipt": {
            "path": _relative_path(project_root, receipt_path, "C53 safeguard receipt"),
            "sha256": receipt_sha256,
        },
        "population_sha256": specification["population_sha256"],
        "source_cells": EXPECTED_SOURCE_CELLS,
        "source_libraries": EXPECTED_SOURCE_LIBRARIES,
        "ledger_snapshot": {
            "path": specification["ledger_snapshot"],
            "sha256": specification["ledger_snapshot_sha256"],
        },
    }


def _load_bridge(
    project_root: Path,
    plan: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    specification = _require_mapping(
        plan.get("analysis_policy_bridge"), "analysis_policy_bridge"
    )
    if (
        specification.get("schema_version") != BRIDGE_SCHEMA
        or specification.get("entry_count") != EXPECTED_BRIDGE_CELLS
    ):
        raise C10PlanError("C10 analysis-policy bridge contract is not exact")
    bridge_path = _reviewed_path(
        project_root, specification.get("path"), "analysis-policy bridge"
    )
    _require_regular_file(bridge_path, "analysis-policy bridge")
    bridge_sha256 = sha256_file(bridge_path)
    if bridge_sha256 != specification.get("sha256"):
        raise C10PlanError("analysis-policy bridge digest differs from the plan")
    bridge = _load_json(bridge_path, "analysis-policy bridge")
    entries = _require_list(bridge.get("entries"), "analysis-policy bridge entries")
    if (
        bridge.get("schema_version") != BRIDGE_SCHEMA
        or bridge.get("entry_count") != EXPECTED_BRIDGE_CELLS
        or len(entries) != EXPECTED_BRIDGE_CELLS
    ):
        raise C10PlanError("analysis-policy bridge schema/count mismatch")
    by_source_id: dict[str, dict[str, Any]] = {}
    for value in entries:
        row = dict(_require_mapping(value, "analysis-policy bridge entry"))
        source_cell_id = row.get("source_cell_id")
        if not isinstance(source_cell_id, str) or source_cell_id in by_source_id:
            raise C10PlanError("analysis-policy bridge source-cell IDs are not unique")
        by_source_id[source_cell_id] = row
    return by_source_id, {
        "schema_version": BRIDGE_SCHEMA,
        "path": _relative_path(project_root, bridge_path, "analysis-policy bridge"),
        "sha256": bridge_sha256,
        "entry_count": EXPECTED_BRIDGE_CELLS,
    }


def _dispatch_identity(project_root: Path, plan: Mapping[str, Any]) -> dict[str, str]:
    specification = _require_mapping(plan.get("dispatch"), "dispatch")
    path = _reviewed_path(project_root, specification.get("path"), "C10 dispatch")
    _require_regular_file(path, "C10 dispatch")
    digest = _require_hex(specification.get("sha256"), "C10 dispatch SHA-256")
    if sha256_file(path) != digest:
        raise C10PlanError("C10 workload-dispatch digest differs from the plan")
    document = _load_toml(path, "C10 workload dispatch")
    if document.get("schema_version") != "fidb-bsim-workload-dispatch/v1":
        raise C10PlanError("unsupported C10 workload-dispatch schema")
    return {
        "path": _relative_path(project_root, path, "C10 dispatch"),
        "sha256": digest,
    }


def _execution_paths(plan: Mapping[str, Any]) -> dict[str, str]:
    outputs = _require_mapping(plan.get("outputs"), "outputs")
    campaign_id = plan.get("id")
    if not isinstance(campaign_id, str) or not campaign_id:
        raise C10PlanError("C10 plan lacks an ID")
    coordinator_database = outputs.get("coordinator_database")
    if coordinator_database is not None:
        if PurePosixPath(str(coordinator_database)).name != "coordinator.sqlite3":
            raise C10PlanError("C10 production state must use coordinator.sqlite3")
        if PurePosixPath(str(outputs.get("work_ledger"))).name != (
            "qualification-ledger.sqlite3"
        ):
            raise C10PlanError("C10 canary state must use qualification-ledger.sqlite3")
        if coordinator_database == outputs.get("work_ledger"):
            raise C10PlanError(
                "C10 qualification and production state must be separate"
            )
    expected = {
        "campaign_root": outputs.get("runtime_root"),
        "output_root": outputs.get("runtime_root"),
        "work_ledger": outputs.get("work_ledger"),
        "canary_root": outputs.get("canary_root"),
        "production_root": outputs.get("production_root"),
        "qualification_root": outputs.get("qualification_root"),
        "worker_resolution_root": outputs.get("worker_resolution_root"),
        "report_root": outputs.get("report_root"),
    }
    if plan.get("typed_canary") is not None:
        expected["typed_canary_root"] = outputs.get("typed_canary_root")
    runtime = expected["campaign_root"]
    if not isinstance(runtime, str) or not runtime.startswith("var/fidb-bsim/"):
        raise C10PlanError("C10 runtime root must be below var/fidb-bsim")
    runtime_path = PurePosixPath(runtime)
    if runtime_path.is_absolute() or ".." in runtime_path.parts:
        raise C10PlanError("C10 runtime root must be project-relative and safe")
    if runtime_path.name != campaign_id:
        raise C10PlanError("C10 runtime root basename must equal the campaign ID")
    if plan.get("typed_canary") is not None:
        typed_path = PurePosixPath(str(outputs.get("typed_canary_root")))
        if typed_path != runtime_path / "typed-canary":
            raise C10PlanError(
                "C10 typed-canary root must use the exact isolated runtime path"
            )
        for key in (
            "work_ledger",
            "coordinator_database",
            "materialized_manifest",
            "canary_root",
            "production_root",
            "qualification_root",
            "worker_resolution_root",
            "object_root",
            "input_object_root",
            "receipt_root",
            "evidence_catalogue",
        ):
            value = outputs.get(key)
            if not isinstance(value, str) or not value:
                continue
            other = PurePosixPath(value)
            if (
                typed_path == other
                or typed_path in other.parents
                or other in typed_path.parents
            ):
                raise C10PlanError(f"C10 typed-canary root overlaps outputs.{key}")
    for key, value in expected.items():
        if not isinstance(value, str) or not value:
            raise C10PlanError(f"C10 outputs.{key} is unavailable")
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts:
            raise C10PlanError(f"C10 outputs.{key} must be project-relative and safe")
        if key not in {"report_root", "campaign_root", "output_root"}:
            try:
                path.relative_to(runtime_path)
            except ValueError as error:
                raise C10PlanError(
                    f"C10 outputs.{key} must stay below the runtime root"
                ) from error
    normalized = {key: str(value) for key, value in expected.items()}
    if coordinator_database is not None:
        normalized["coordinator_database"] = str(coordinator_database)
    return normalized


def _typed_canary_descriptor(
    plan: Mapping[str, Any],
    chunks: Mapping[str, Any],
    work_items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Bind the smallest exact qualification cell to an isolated typed-path canary."""

    reviewed = dict(_require_mapping(plan.get("typed_canary"), "typed_canary"))
    expected = {
        "mode": "isolated-one-cell-prearm",
        "selection": "minimum-program-count-among-exact-p95-canary-chunks",
        "chunk_id": "canary-06-lz4",
        "library_id": "lz4",
        "workload_stratum_id": "c10-lz4",
        "expected_cells": 1,
        "expected_programs": 5,
        "max_workers": 1,
        "require_h2_round_trip": True,
        "required_before_production_arm": True,
        "counts_toward_stratum_qualification": False,
        "require_terminal_evidence": True,
        "systemd_unit": "fidb-bsim-typed-canary-v47.service",
    }
    if reviewed != expected:
        raise C10PlanError("typed_canary is not the exact reviewed one-cell contract")
    canaries = [
        dict(_require_mapping(row, "typed canary candidate"))
        for row in _require_list(chunks.get("canary_chunks"), "canary chunks")
    ]
    minima = min(int(row["program_count_min"]) for row in canaries)
    candidates = [
        row
        for row in canaries
        if row.get("program_count_min") == minima
        and row.get("program_count_max") == minima
    ]
    if len(candidates) != 1:
        raise C10PlanError("typed canary selection is not a unique minimum")
    chunk = candidates[0]
    source_ids = chunk.get("source_cell_ids")
    if (
        chunk.get("chunk_id") != reviewed["chunk_id"]
        or chunk.get("library_id") != reviewed["library_id"]
        or chunk.get("workload_stratum_id") != reviewed["workload_stratum_id"]
        or chunk.get("cell_count") != reviewed["expected_cells"]
        or minima != reviewed["expected_programs"]
        or chunk.get("requires_h2_round_trip") is not True
        or not isinstance(source_ids, list)
        or len(source_ids) != 1
    ):
        raise C10PlanError("typed canary selection differs from reviewed authority")
    matches = [row for row in work_items if row.get("source_cell_id") == source_ids[0]]
    if len(matches) != 1:
        raise C10PlanError("typed canary does not identify one manifest work item")
    item = matches[0]
    if (
        item.get("program_count") != reviewed["expected_programs"]
        or item.get("sealed_object_count") != reviewed["expected_programs"]
    ):
        raise C10PlanError("typed canary is not one Program from one sealed object")
    return {
        "schema_version": "fidb-bsim-c10-typed-canary/v1",
        **reviewed,
        "source_cell_id": source_ids[0],
        "exact_identity": item["exact_identity"],
        "sealed_object_inventory_sha256": item["sealed_object_inventory"][
            "inventory_sha256"
        ],
        "chunk_sha256": _canonical_digest(
            b"fidb-bsim-c10-typed-canary-chunk\x00v1\x00", chunk
        ),
        "production_admission_effect": "none",
    }


def _materialize_item(
    project_root: Path,
    artifact: Mapping[str, Any],
    source: Mapping[str, Any],
    bridge_by_source_id: Mapping[str, Mapping[str, Any]],
    rank_ordinal: int,
    sealed_inputs: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    identity = artifact.get("identity")
    library_id, version, route_id, treatment_id = _identity_parts(identity)
    if library_id != source["id"] or version != source["version"]:
        raise C10PlanError(
            f"safeguard identity disagrees with source authority: {identity}"
        )

    seal_path = _reviewed_path(project_root, artifact.get("seal_path"), "cell seal")
    _require_regular_file(seal_path, "cell seal")
    seal_sha256 = sha256_file(seal_path)
    if seal_sha256 != artifact.get("seal_sha256"):
        raise C10PlanError(f"cell seal changed: {seal_path}")
    seal = _load_json(seal_path, "cell seal")
    if seal.get("schema_version") != "fidb-cell-seal/v1":
        raise C10PlanError(f"unsupported cell seal: {seal_path}")
    pins = _require_mapping(seal.get("pins"), "cell-seal pins")
    recipe = _require_mapping(pins.get("recipe"), "cell-seal recipe pin")
    toolchain = _require_mapping(pins.get("toolchain"), "cell-seal toolchain pin")
    build = _require_mapping(pins.get("build"), "cell-seal build pin")
    analysis = _require_mapping(pins.get("analysis"), "cell-seal analysis pin")
    sealed_identity = (
        f"{recipe.get('name')}@{recipe.get('version')}:"
        f"{toolchain.get('route')}:{build.get('treatment')}"
    )
    if sealed_identity != identity:
        raise C10PlanError(f"cell seal identity differs from safeguard: {identity}")
    if recipe.get("sha256") != source["source_sha256"]:
        raise C10PlanError(f"cell source digest differs from C10 authority: {identity}")

    attempt_root = seal_path.parent.parent.resolve()
    job_id = attempt_root.parent.name
    attempt_name = attempt_root.name
    if artifact.get("job_id") != job_id or not attempt_name.startswith("attempt-"):
        raise C10PlanError(f"cell-seal path disagrees with safeguard job: {identity}")
    source_cell_id = f"{job_id}/{attempt_name}"

    evidence = _require_mapping(seal.get("evidence"), "cell-seal evidence")
    pipeline = _require_mapping(
        evidence.get("pipeline_manifest"), "cell pipeline-manifest evidence"
    )
    pipeline_relative = pipeline.get("path")
    if not isinstance(pipeline_relative, str) or not pipeline_relative:
        raise C10PlanError(f"cell has no pipeline-manifest path: {identity}")
    pipeline_path = (attempt_root / pipeline_relative).resolve()
    try:
        pipeline_path.relative_to(attempt_root)
    except ValueError as error:
        raise C10PlanError(
            f"pipeline manifest escapes its attempt: {identity}"
        ) from error
    _require_regular_file(pipeline_path, "pipeline manifest")
    pipeline_sha256 = sha256_file(pipeline_path)
    if pipeline_sha256 != pipeline.get("sha256"):
        raise C10PlanError(f"pipeline-manifest digest changed: {identity}")
    if (
        pipeline.get("bytes") is not None
        and pipeline.get("bytes") != pipeline_path.stat().st_size
    ):
        raise C10PlanError(f"pipeline-manifest byte count changed: {identity}")

    counts = _require_mapping(seal.get("counts"), "cell-seal counts")
    program_count = counts.get("programs")
    fid_attempted = counts.get("attempted")
    if (
        not isinstance(program_count, int)
        or isinstance(program_count, bool)
        or program_count <= 0
        or not isinstance(fid_attempted, int)
        or isinstance(fid_attempted, bool)
        or fid_attempted < 0
    ):
        raise C10PlanError(f"cell seal has invalid Program/function counts: {identity}")

    capture_identity: dict[str, Any]
    if sealed_inputs is not None:
        sealed_inventory = _sealed_object_inventory(
            project_root,
            seal_path,
            identity=str(identity),
        )
        if sealed_inventory["cell_seal_sha256"] != seal_sha256:
            raise C10PlanError(
                f"sealed object inventory/cell-seal identity mismatch: {identity}"
            )
        if program_count != sealed_inventory["object_count"]:
            raise C10PlanError(
                f"sealed object/Program count mismatch for fresh import: {identity}"
            )
        capture_identity = {
            "capture_input_mode": FRESH_INPUT_MODE,
            "sealed_object_inventory": sealed_inventory,
            "sealed_object_count": sealed_inventory["object_count"],
            "sealed_object_bytes": sealed_inventory["object_bytes"],
            # Retained projects are mutable, optional comparison evidence.  Do
            # not inspect or hash them while resolving the closed production
            # population: doing so would make a sealed-object authority depend
            # on unrelated retained state and would force a full project-tree
            # scan for every cell.  A qualification capture may still name and
            # bind an exact retained capture/project explicitly in its own
            # separately addressed receipt.
            "comparison_project": {
                "role": "comparison-only-out-of-band-qualification",
                "available": False,
                "reason": "not-resolved-by-production-authority",
            },
        }
    else:
        project_root_path = attempt_root / "work/ghidra/projects"
        if not project_root_path.is_dir() or project_root_path.is_symlink():
            raise C10PlanError(f"Ghidra project root is unavailable: {identity}")
        project_files = sorted(
            project_root_path.rglob("*.gpr"),
            key=lambda path: path.as_posix().encode("utf-8"),
        )
        if len(project_files) != 1:
            raise C10PlanError(
                f"expected one retained Ghidra project for {identity}, "
                f"found {len(project_files)}"
            )
        project_file = project_files[0]
        project_parent = project_file.parent
        project_name = project_file.stem
        project_snapshot = _project_tree_snapshot(project_parent, project_name)
        input_root = attempt_root / "work/ghidra/references"
        input_snapshot = _scan_tree_shape(input_root)
        capture_identity = {
            "capture_input_mode": "retained-project-copy",
            "source_project_parent": _relative_path(
                project_root, project_parent, "Ghidra project parent"
            ),
            "project_name": project_name,
            "project_tree_snapshot": project_snapshot,
            "project_apparent_bytes": project_snapshot["bytes"],
            "input_root": _relative_path(
                project_root, input_root, "Program input root"
            ),
            "input_snapshot": input_snapshot,
            "input_apparent_bytes": input_snapshot["bytes"],
        }

    policies = _analysis_policies(seal)
    bridge_entry = bridge_by_source_id.get(source_cell_id)
    bridge_matched = False
    if policies:
        if bridge_entry is not None:
            raise C10PlanError(
                f"sealed-policy cell is unexpectedly in bridge: {identity}"
            )
        policy_source = "sealed-timing"
    else:
        if bridge_entry is None:
            raise C10PlanError(
                f"cell lacks an exact analysis-policy bridge: {identity}"
            )
        expected_bridge = {
            "source_cell_id": source_cell_id,
            "exact_identity": identity,
            "cell_seal_sha256": seal_sha256,
            "language_id": analysis.get("ghidra_language"),
            "compiler_spec_id": analysis.get("ghidra_compiler_spec"),
            "analysis_profile": analysis.get("analysis_profile"),
        }
        for key, expected in expected_bridge.items():
            if bridge_entry.get(key) != expected:
                raise C10PlanError(
                    f"analysis-policy bridge differs for {identity}: {key}"
                )
        policy_id = bridge_entry.get("analysis_policy_id")
        if not isinstance(policy_id, str) or not policy_id:
            raise C10PlanError(f"analysis-policy bridge lacks a policy: {identity}")
        policies = [policy_id]
        policy_source = "exact-compatibility-bridge"
        bridge_matched = True

    cell = _require_mapping(seal.get("cell"), "cell-seal cell identity")
    resolved_cell_sha256 = _require_hex(
        cell.get("resolved_cell_sha256"), f"{identity} resolved-cell SHA-256"
    )
    item = {
        "ordinal": rank_ordinal,
        "library_rank": source["rank"],
        "library_id": library_id,
        "library_version": version,
        "workload_stratum_id": f"c10-{library_id}",
        "source_cell_id": source_cell_id,
        "exact_identity": identity,
        "route_id": route_id,
        "treatment_id": treatment_id,
        "resolved_cell_sha256": resolved_cell_sha256,
        "cell_seal": _relative_path(project_root, seal_path, "cell seal"),
        "cell_seal_sha256": seal_sha256,
        "pipeline_manifest": {
            "path": _relative_path(project_root, pipeline_path, "pipeline manifest"),
            "sha256": pipeline_sha256,
            "bytes": pipeline_path.stat().st_size,
        },
        "program_count": program_count,
        "fid_attempted_functions": fid_attempted,
        "language_id": analysis.get("ghidra_language"),
        "compiler_spec_id": analysis.get("ghidra_compiler_spec"),
        "analysis_profile": analysis.get("analysis_profile"),
        "analysis_policy_ids": policies,
        "analysis_policy_source": policy_source,
    }
    item.update(capture_identity)
    return item, bridge_matched


def _chunk(
    rows: list[dict[str, Any]],
    *,
    kind: str,
    library: Mapping[str, Any],
    starting_ordinal: int,
    max_cells: int,
    max_project_bytes: int,
    max_fid_attempted: int,
) -> list[dict[str, Any]]:
    if min(max_cells, max_project_bytes, max_fid_attempted) <= 0:
        raise C10PlanError("chunk bounds must all be positive")
    chunks: list[dict[str, Any]] = []
    current: list[dict[str, Any]] = []

    def totals(values: Iterable[Mapping[str, Any]]) -> tuple[int, int]:
        values = list(values)
        return (
            sum(int(row["project_apparent_bytes"]) for row in values),
            sum(int(row["fid_attempted_functions"]) for row in values),
        )

    def finish() -> None:
        if not current:
            return
        project_bytes, attempted = totals(current)
        ordinal = starting_ordinal + len(chunks)
        chunk_id = f"{kind}-{int(library['rank']):02d}-{library['id']}-{ordinal:04d}"
        chunks.append(
            {
                "chunk_id": chunk_id,
                "kind": kind,
                "ordinal": ordinal,
                "state": "planned-not-authorized",
                "library_rank": library["rank"],
                "library_id": library["id"],
                "library_version": library["version"],
                "workload_stratum_id": f"c10-{library['id']}",
                "cell_count": len(current),
                "project_apparent_bytes": project_bytes,
                "fid_attempted_functions": attempted,
                "program_count_min": min(int(row["program_count"]) for row in current),
                "program_count_max": max(int(row["program_count"]) for row in current),
                "oversized_single_cell": False,
                "requires_h2_round_trip": kind == "canary",
                "source_cell_ids": [row["source_cell_id"] for row in current],
                "exact_identities": [row["exact_identity"] for row in current],
            }
        )
        current.clear()

    for row in rows:
        if (
            int(row["project_apparent_bytes"]) > max_project_bytes
            or int(row["fid_attempted_functions"]) > max_fid_attempted
        ):
            raise C10PlanError(
                f"cell exceeds reviewed {kind} chunk bounds: {row['exact_identity']}"
            )
        candidate = [*current, row]
        project_bytes, attempted = totals(candidate)
        if current and (
            len(candidate) > max_cells
            or project_bytes > max_project_bytes
            or attempted > max_fid_attempted
        ):
            finish()
        current.append(row)
    finish()
    return chunks


def _materialize_chunks(
    work_items: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    configuration: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    if configuration.get("canary_max_cells_per_chunk") != 1:
        raise C10PlanError("C10 requires exactly one H2 canary cell per library chunk")
    production_max_cells = configuration.get("production_max_cells_per_chunk")
    production_max_bytes = configuration.get(
        "production_max_project_apparent_bytes_per_chunk"
    )
    production_max_functions = configuration.get(
        "production_max_fid_attempted_functions_per_chunk"
    )
    if not all(
        isinstance(value, int) and not isinstance(value, bool) and value > 0
        for value in (
            production_max_cells,
            production_max_bytes,
            production_max_functions,
        )
    ):
        raise C10PlanError("production chunk bounds must be positive integers")
    canary_max_bytes = configuration.get(
        "canary_max_project_apparent_bytes_per_chunk", production_max_bytes
    )
    canary_max_functions = configuration.get(
        "canary_max_fid_attempted_functions_per_chunk", production_max_functions
    )
    if not all(
        isinstance(value, int) and not isinstance(value, bool) and value > 0
        for value in (canary_max_bytes, canary_max_functions)
    ):
        raise C10PlanError("canary chunk bounds must be positive integers")

    rows_by_library: dict[str, list[dict[str, Any]]] = {
        source["id"]: [] for source in sources
    }
    for row in work_items:
        rows_by_library[row["library_id"]].append(row)

    canaries: list[dict[str, Any]] = []
    canary_chunks: list[dict[str, Any]] = []
    production_chunks: list[dict[str, Any]] = []
    production_ordinal = 1
    for source in sources:
        rows = rows_by_library[source["id"]]
        by_size = sorted(
            rows,
            key=lambda row: (
                int(row["project_apparent_bytes"]),
                str(row["exact_identity"]),
            ),
        )
        canary = by_size[math.ceil(len(by_size) * 0.95) - 1]
        canaries.append(
            {
                "library_rank": source["rank"],
                "library_id": source["id"],
                "library_version": source["version"],
                "workload_stratum_id": f"c10-{source['id']}",
                "selection": "p95-project-apparent-bytes",
                "percentile": 0.95,
                "requires_h2_round_trip": True,
                "source_cell_id": canary["source_cell_id"],
                "exact_identity": canary["exact_identity"],
                "project_apparent_bytes": canary["project_apparent_bytes"],
                "program_count": canary["program_count"],
                "fid_attempted_functions": canary["fid_attempted_functions"],
            }
        )
        canary_chunks.extend(
            _chunk(
                [canary],
                kind="canary",
                library=source,
                starting_ordinal=len(canary_chunks) + 1,
                max_cells=1,
                max_project_bytes=int(canary_max_bytes),
                max_fid_attempted=int(canary_max_functions),
            )
        )
        remaining = [
            row for row in rows if row["source_cell_id"] != canary["source_cell_id"]
        ]
        remaining.sort(
            key=lambda row: (
                -int(row["project_apparent_bytes"]),
                str(row["exact_identity"]),
            )
        )
        chunks = _chunk(
            remaining,
            kind="production",
            library=source,
            starting_ordinal=production_ordinal,
            max_cells=int(production_max_cells),
            max_project_bytes=int(production_max_bytes),
            max_fid_attempted=int(production_max_functions),
        )
        production_chunks.extend(chunks)
        production_ordinal += len(chunks)

    selected_ids = {row["source_cell_id"] for row in work_items}
    chunk_ids = [
        source_cell_id
        for chunk in [*canary_chunks, *production_chunks]
        for source_cell_id in chunk["source_cell_ids"]
    ]
    if len(chunk_ids) != len(set(chunk_ids)) or set(chunk_ids) != selected_ids:
        raise C10PlanError("C10 chunks do not partition the selected population")
    explicit_order = [
        chunk["chunk_id"] for chunk in [*canary_chunks, *production_chunks]
    ]
    return (
        canaries,
        {
            "policy": {
                "canary_selection": "one-p95-project-apparent-bytes-cell-per-library",
                "canary_max_cells_per_chunk": 1,
                "canary_max_project_apparent_bytes_per_chunk": canary_max_bytes,
                "canary_max_fid_attempted_functions_per_chunk": canary_max_functions,
                "production_max_cells_per_chunk": production_max_cells,
                "production_max_project_apparent_bytes_per_chunk": production_max_bytes,
                "production_max_fid_attempted_functions_per_chunk": production_max_functions,
                "mixed_library_chunks_allowed": False,
                "oversized_single_cells_allowed": False,
            },
            "canary_chunks": canary_chunks,
            "production_chunks": production_chunks,
        },
        explicit_order,
    )


def _fresh_chunk_record(
    rows: list[dict[str, Any]],
    *,
    kind: str,
    library: Mapping[str, Any],
) -> dict[str, Any]:
    if not rows:
        raise C10PlanError(f"fresh {kind} chunk for {library['id']} is empty")
    rank = int(library["rank"])
    return {
        "chunk_id": f"{kind}-{rank:02d}-{library['id']}",
        "kind": kind,
        "ordinal": rank,
        "state": "planned-not-authorized",
        "library_rank": rank,
        "library_id": library["id"],
        "library_version": library["version"],
        "workload_stratum_id": f"c10-{library['id']}",
        "cell_count": len(rows),
        "sealed_object_count": sum(int(row["sealed_object_count"]) for row in rows),
        "sealed_object_bytes": sum(int(row["sealed_object_bytes"]) for row in rows),
        "fid_attempted_functions": sum(
            int(row["fid_attempted_functions"]) for row in rows
        ),
        "program_count_min": min(int(row["program_count"]) for row in rows),
        "program_count_max": max(int(row["program_count"]) for row in rows),
        "requires_h2_round_trip": kind == "canary",
        "source_cell_ids": [row["source_cell_id"] for row in rows],
        "exact_identities": [row["exact_identity"] for row in rows],
        "sealed_object_inventory_sha256s": [
            row["sealed_object_inventory"]["inventory_sha256"] for row in rows
        ],
    }


def _materialize_fresh_chunks(
    work_items: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    configuration: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    expected = {
        "mode": "library-granular",
        "canary_max_cells_per_chunk": 1,
        "production_cells_per_library": EXPECTED_CELLS_PER_LIBRARY,
        "expected_canary_chunks": len(C10_LIBRARY_IDS),
        "expected_production_chunks": len(C10_LIBRARY_IDS),
        "canaries_are_scratch_qualifications": True,
        "canary_cells_excluded_from_production": False,
        "homogeneous_library_required": True,
        "oversized_single_cell_allowed": False,
    }
    for key, expected_value in expected.items():
        if configuration.get(key) != expected_value:
            raise C10PlanError(f"fresh chunking.{key} must be {expected_value!r}")
    if set(configuration) != set(expected):
        unexpected = sorted(set(configuration) - set(expected))
        missing = sorted(set(expected) - set(configuration))
        raise C10PlanError(
            "fresh chunking contract is not exact "
            f"(missing={missing}, unexpected={unexpected})"
        )

    rows_by_library: dict[str, list[dict[str, Any]]] = {
        source["id"]: [] for source in sources
    }
    for row in work_items:
        rows_by_library[row["library_id"]].append(row)

    canaries: list[dict[str, Any]] = []
    canary_chunks: list[dict[str, Any]] = []
    production_chunks: list[dict[str, Any]] = []
    for source in sources:
        rows = rows_by_library[source["id"]]
        if len(rows) != EXPECTED_CELLS_PER_LIBRARY:
            raise C10PlanError(
                f"fresh library chunk is not exactly 222 cells: {source['id']}"
            )
        by_size = sorted(
            rows,
            key=lambda row: (
                int(row["sealed_object_bytes"]),
                str(row["exact_identity"]),
            ),
        )
        canary = by_size[math.ceil(len(by_size) * 0.95) - 1]
        canaries.append(
            {
                "library_rank": source["rank"],
                "library_id": source["id"],
                "library_version": source["version"],
                "workload_stratum_id": f"c10-{source['id']}",
                "selection": "p95-sealed-object-bytes",
                "percentile": 0.95,
                "requires_h2_round_trip": True,
                "source_cell_id": canary["source_cell_id"],
                "exact_identity": canary["exact_identity"],
                "sealed_object_count": canary["sealed_object_count"],
                "sealed_object_bytes": canary["sealed_object_bytes"],
                "sealed_object_inventory_sha256": canary["sealed_object_inventory"][
                    "inventory_sha256"
                ],
                "program_count": canary["program_count"],
                "fid_attempted_functions": canary["fid_attempted_functions"],
            }
        )
        canary_chunks.append(
            _fresh_chunk_record([canary], kind="canary", library=source)
        )
        production = list(rows)
        production_chunks.append(
            _fresh_chunk_record(production, kind="production", library=source)
        )

    selected_ids = {row["source_cell_id"] for row in work_items}
    production_ids = [
        source_cell_id
        for chunk in production_chunks
        for source_cell_id in chunk["source_cell_ids"]
    ]
    if (
        len(production_ids) != len(set(production_ids))
        or set(production_ids) != selected_ids
    ):
        raise C10PlanError(
            "fresh library chunks do not partition the selected production population"
        )
    if len(production_chunks) != len(C10_LIBRARY_IDS):
        raise C10PlanError("fresh production plan is not exactly ten library chunks")
    if [row["library_id"] for row in production_chunks] != list(C10_LIBRARY_IDS):
        raise C10PlanError("fresh production chunk order differs from C10 source order")

    explicit_order = [
        chunk["chunk_id"] for chunk in [*canary_chunks, *production_chunks]
    ]
    return (
        canaries,
        {
            "policy": {
                "mode": "library-granular",
                "canary_selection": "one-p95-sealed-object-bytes-cell-per-library",
                "canary_max_cells_per_chunk": 1,
                "canaries_are_scratch_qualifications": True,
                "canary_cells_excluded_from_production": False,
                "production_unit": "one-complete-library",
                "production_chunks": len(C10_LIBRARY_IDS),
                "cell_dispatch_unit": "one-worker-process-per-cell",
                "parallelism_scope": "workers-across-cells-never-within-one-cell",
                "mixed_library_chunks_allowed": False,
            },
            "canary_chunks": canary_chunks,
            "production_chunks": production_chunks,
        },
        explicit_order,
    )


def _apply_successor_continuation(
    project_root: Path,
    plan: Mapping[str, Any],
    work_items: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    chunks: dict[str, Any],
) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    specification = _require_mapping(plan.get("continuation"), "continuation")
    mode = specification.get("mode")
    if mode == "unfinished-cells-after-reviewed-cutover":
        expected_contract = {
            "predecessor_campaign": "c10-bsim-fresh-sealed-generation-v30",
            "predecessor_batch": "c10-openssl",
            "expected_predecessor_jobs": 222,
            "included_predecessor_states": ["unfinished"],
            "completed_and_quarantined_role": "external-predecessor-evidence",
        }
        selected_state = "unfinished"
        unselected_role = str(specification.get("completed_and_quarantined_role"))
        expected_selected_cells = specification.get("expected_unfinished_cells")
    elif mode == "quarantined-cells-after-reviewed-terminal":
        expected_contract = {
            "predecessor_campaign": "c10-bsim-fresh-sealed-generation-v39",
            "predecessor_batch": "c10-openssl",
            "expected_predecessor_jobs": 3,
            "included_predecessor_states": ["quarantined"],
            "selected_predecessor_state": "quarantined",
            "unselected_predecessor_role": "external-predecessor-evidence",
        }
        selected_state = "quarantined"
        unselected_role = str(specification.get("unselected_predecessor_role"))
        expected_selected_cells = specification.get("expected_recovery_cells")
    elif mode == "quarantined-cells-after-reviewed-cutover":
        expected_contract = {
            "predecessor_campaign": "c10-bsim-fresh-sealed-generation-v30",
            "predecessor_batch": "c10-openssl",
            "expected_predecessor_jobs": 222,
            "included_predecessor_states": ["quarantined"],
            "selected_predecessor_state": "quarantined",
            "unselected_predecessor_role": "external-successor-evidence",
        }
        selected_state = "quarantined"
        unselected_role = str(specification.get("unselected_predecessor_role"))
        expected_selected_cells = specification.get("expected_recovery_cells")
    else:
        raise C10PlanError("successor continuation contract is not exact")
    if any(specification.get(key) != value for key, value in expected_contract.items()):
        raise C10PlanError("successor continuation contract is not exact")
    if (
        not isinstance(expected_selected_cells, int)
        or isinstance(expected_selected_cells, bool)
        or expected_selected_cells < 1
    ):
        raise C10PlanError("successor selected population count is invalid")
    population_path = _reviewed_path(
        project_root,
        specification.get("population_manifest"),
        "successor population manifest",
    )
    _require_regular_file(population_path, "successor population manifest")
    population_sha256 = sha256_file(population_path)
    if population_sha256 != specification.get("population_manifest_sha256"):
        raise C10PlanError("successor population manifest digest differs")
    document = _load_json(population_path, "successor population manifest")
    predecessor = _require_mapping(document.get("predecessor"), "predecessor")
    counts = _require_mapping(document.get("counts"), "predecessor counts")
    cells = [
        _require_mapping(row, "predecessor cell")
        for row in _require_list(document.get("cells"), "predecessor cells")
    ]
    expected_count_keys = {"complete", "quarantined", "unfinished"}
    if set(counts) != expected_count_keys or any(
        not isinstance(value, int) or isinstance(value, bool) or value < 0
        for value in counts.values()
    ):
        raise C10PlanError("predecessor population counts are not exact")
    if (
        document.get("schema_version") != "fidb-bsim-successor-population/v1"
        or document.get("population_sha256") != specification.get("population_sha256")
        or _successor_population_sha256(document)
        != specification.get("population_sha256")
        or predecessor.get("campaign_id") != specification.get("predecessor_campaign")
        or predecessor.get("batch_id") != specification.get("predecessor_batch")
        or len(cells) != specification.get("expected_predecessor_jobs")
        or sum(counts.values()) != specification.get("expected_predecessor_jobs")
    ):
        raise C10PlanError("successor population differs from the generated plan")
    if [row.get("position") for row in cells] != list(range(1, len(cells) + 1)):
        raise C10PlanError("predecessor population positions are not exact")

    openssl_items = [row for row in work_items if row["library_id"] == "openssl"]
    by_source_id = {row["source_cell_id"]: row for row in openssl_items}
    predecessor_ids = [str(row.get("source_cell_id")) for row in cells]
    expected_predecessor_jobs = int(specification["expected_predecessor_jobs"])
    if (
        len(set(predecessor_ids)) != expected_predecessor_jobs
        or not set(predecessor_ids).issubset(by_source_id)
        or (
            expected_predecessor_jobs == len(by_source_id)
            and set(predecessor_ids) != set(by_source_id)
        )
    ):
        raise C10PlanError("predecessor population differs from the OpenSSL census")
    selected_ids = [
        str(row["source_cell_id"])
        for row in cells
        if row.get("predecessor_state") == selected_state
    ]
    if len(selected_ids) != expected_selected_cells:
        raise C10PlanError("successor selected population count differs")
    if any(
        row.get("predecessor_state") not in {"complete", "quarantined", "unfinished"}
        for row in cells
    ):
        raise C10PlanError("predecessor population contains an unknown state")
    classified = Counter(str(row["predecessor_state"]) for row in cells)
    observed_counts = {key: classified.get(key, 0) for key in expected_count_keys}
    if observed_counts != dict(counts):
        raise C10PlanError("predecessor population classifications differ from counts")

    openssl_source = next(row for row in sources if row["id"] == "openssl")
    production = _fresh_chunk_record(
        [by_source_id[source_id] for source_id in selected_ids],
        kind="production",
        library=openssl_source,
    )
    continuation_policy = (
        {"completed_and_quarantined_role": unselected_role}
        if mode == "unfinished-cells-after-reviewed-cutover"
        else {
            "selected_predecessor_state": selected_state,
            "unselected_predecessor_role": unselected_role,
        }
    )
    continued = {
        **chunks,
        "policy": {
            **_require_mapping(chunks.get("policy"), "chunk policy"),
            "mode": "successor-continuation",
            "production_unit": f"{selected_state}-predecessor-openSSL-cells",
            "production_chunks": 1,
            "predecessor_campaign": specification["predecessor_campaign"],
            **continuation_policy,
        },
        "production_chunks": [production],
    }
    explicit_order = [
        str(row["chunk_id"]) for row in [*continued["canary_chunks"], production]
    ]
    identity = {
        "schema_version": "fidb-bsim-successor-continuation/v1",
        "mode": specification["mode"],
        "predecessor_campaign": specification["predecessor_campaign"],
        "predecessor_batch": specification["predecessor_batch"],
        "population_manifest": {
            "path": _relative_path(
                project_root, population_path, "successor population manifest"
            ),
            "sha256": population_sha256,
        },
        "population_sha256": document["population_sha256"],
        "predecessor_counts": dict(counts),
        "selected_state": selected_state,
        "selected_cells": len(selected_ids),
        "source_cell_ids": selected_ids,
    }
    return continued, explicit_order, identity


def _apply_production_scope(
    plan: Mapping[str, Any],
    chunks: dict[str, Any],
) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """Project the full sealed C10 census onto an ordered library subset."""

    specification = _require_mapping(plan.get("production_scope"), "production scope")
    selected = specification.get("selected_libraries")
    excluded = specification.get("excluded_libraries")
    expected_selected = list(C10_LIBRARY_IDS[3:])
    if (
        set(specification)
        != {
            "mode",
            "selected_libraries",
            "excluded_libraries",
            "excluded_library_role",
            "expected_production_libraries",
            "expected_production_cells",
        }
        or specification.get("mode") != "ordered-library-subset"
        or selected != expected_selected
        or excluded != list(C10_LIBRARY_IDS[:3])
        or specification.get("excluded_library_role")
        != "completed-external-predecessor-evidence"
        or specification.get("expected_production_libraries") != 7
        or specification.get("expected_production_cells") != 1_554
    ):
        raise C10PlanError(
            "C10 production scope is not the exact Zstd-through-GMP subset"
        )
    canaries = [
        row for row in chunks["canary_chunks"] if row.get("library_id") in selected
    ]
    production = [
        row for row in chunks["production_chunks"] if row.get("library_id") in selected
    ]
    if (
        [row.get("library_id") for row in canaries] != selected
        or [row.get("library_id") for row in production] != selected
        or any(row.get("cell_count") != 1 for row in canaries)
        or any(
            row.get("cell_count") != EXPECTED_CELLS_PER_LIBRARY for row in production
        )
        or sum(int(row["cell_count"]) for row in production) != 1_554
    ):
        raise C10PlanError("C10 production scope does not match the sealed chunks")
    scoped = {
        **chunks,
        "policy": {
            **_require_mapping(chunks.get("policy"), "chunk policy"),
            "mode": "ordered-library-subset",
            "production_chunks": len(production),
            "excluded_libraries": list(excluded),
            "excluded_library_role": specification["excluded_library_role"],
        },
        "canary_chunks": canaries,
        "production_chunks": production,
    }
    explicit_order = [str(row["chunk_id"]) for row in [*canaries, *production]]
    identity = {
        "schema_version": "fidb-bsim-production-scope/v1",
        "mode": specification["mode"],
        "selected_libraries": list(selected),
        "excluded_libraries": list(excluded),
        "excluded_library_role": specification["excluded_library_role"],
        "production_cells": 1_554,
    }
    return scoped, explicit_order, identity


def build_manifest(
    project_root: Path,
    plan_path: Path,
    *,
    authority_plan_path: Path | None = None,
) -> dict[str, Any]:
    project_root = project_root.resolve()
    plan_path = plan_path.resolve()
    _relative_path(project_root, plan_path, "C10 plan")
    _require_regular_file(plan_path, "C10 plan")
    recorded_plan_path = (
        plan_path if authority_plan_path is None else authority_plan_path.resolve()
    )
    _relative_path(project_root, recorded_plan_path, "C10 authority plan")
    plan = _load_toml(plan_path, "C10 plan")
    if plan.get("schema_version") != PLAN_SCHEMA:
        raise C10PlanError("unsupported C10 BSim plan schema")
    if plan.get("state") != "approved-disarmed":
        raise C10PlanError("C10 materialization requires approved-disarmed authority")
    if not isinstance(plan.get("id"), str) or not plan["id"]:
        raise C10PlanError("C10 plan lacks an ID")

    execution_paths = _execution_paths(plan)
    sources, sources_by_id, source_authority = _source_rows(project_root, plan)
    sealed_inputs = _sealed_input_specification(plan)
    receipt, source_population = _load_safeguard(project_root, plan)
    bridge_by_source_id, bridge_identity = _load_bridge(project_root, plan)
    dispatch_identity = _dispatch_identity(project_root, plan)
    artifacts = [
        dict(_require_mapping(row, "safeguard artifact"))
        for row in receipt["artifacts"]
    ]

    parsed = [(_identity_parts(row.get("identity")), row) for row in artifacts]
    selected_artifacts: list[tuple[dict[str, Any], dict[str, Any]]] = []
    selected_counts: Counter[str] = Counter()
    wrong_versions: list[str] = []
    all_libraries = {parts[0] for parts, _ in parsed}
    for parts, artifact in parsed:
        library_id, version, _, _ = parts
        if library_id not in sources_by_id:
            continue
        source = sources_by_id[library_id]
        if version != source["version"]:
            wrong_versions.append(str(artifact.get("identity")))
            continue
        selected_artifacts.append((source, artifact))
        selected_counts[library_id] += 1
    if wrong_versions:
        raise C10PlanError(
            "C53 safeguard contains selected libraries at unreviewed versions: "
            + ", ".join(sorted(wrong_versions)[:5])
        )
    if set(selected_counts) != set(C10_LIBRARY_IDS) or any(
        selected_counts[library_id] != EXPECTED_CELLS_PER_LIBRARY
        for library_id in C10_LIBRARY_IDS
    ):
        raise C10PlanError(
            f"C10 safeguard counts are not 222 per library: {dict(selected_counts)}"
        )
    if len(selected_artifacts) != EXPECTED_SELECTED_CELLS:
        raise C10PlanError("selected C10 safeguard population is not exactly 2,220")
    if len(all_libraries - set(C10_LIBRARY_IDS)) != EXPECTED_EXCLUDED_LIBRARIES:
        raise C10PlanError(
            "C10 selection does not exclude exactly the other 43 C53 libraries"
        )

    rank_by_library = {source["id"]: int(source["rank"]) for source in sources}
    selected_artifacts.sort(
        key=lambda pair: (
            rank_by_library[pair[0]["id"]],
            str(pair[1]["identity"]),
        )
    )
    work_items: list[dict[str, Any]] = []
    matched_bridge_ids: set[str] = set()
    for ordinal, (source, artifact) in enumerate(selected_artifacts, start=1):
        item, matched_bridge = _materialize_item(
            project_root,
            artifact,
            source,
            bridge_by_source_id,
            ordinal,
            sealed_inputs,
        )
        work_items.append(item)
        if matched_bridge:
            matched_bridge_ids.add(item["source_cell_id"])
    if len(matched_bridge_ids) != EXPECTED_BRIDGE_CELLS or matched_bridge_ids != set(
        bridge_by_source_id
    ):
        missing = sorted(set(bridge_by_source_id) - matched_bridge_ids)
        extra = sorted(matched_bridge_ids - set(bridge_by_source_id))
        raise C10PlanError(
            "analysis-policy bridge does not exact-match the 2,046 C10 cells "
            f"(unmatched={missing[:3]}, unexpected={extra[:3]})"
        )

    selected_population_schema = (
        FRESH_SELECTED_POPULATION_SCHEMA
        if sealed_inputs is not None
        else SELECTED_POPULATION_SCHEMA
    )
    population_cells = [
        {
            "library_rank": row["library_rank"],
            "source_cell_id": row["source_cell_id"],
            "exact_identity": row["exact_identity"],
            "cell_seal_sha256": row["cell_seal_sha256"],
            "resolved_cell_sha256": row["resolved_cell_sha256"],
            **(
                {
                    "sealed_object_inventory_sha256": row["sealed_object_inventory"][
                        "inventory_sha256"
                    ]
                }
                if sealed_inputs is not None
                else {}
            ),
        }
        for row in work_items
    ]
    population_core = {
        "schema_version": selected_population_schema,
        "source_population_sha256": source_population["population_sha256"],
        "cells": population_cells,
    }
    selected_population_sha256 = _canonical_digest(
        (
            b"fidb-bsim-c10-selected-population\x00v2\x00"
            if sealed_inputs is not None
            else b"fidb-bsim-c10-selected-population\x00v1\x00"
        ),
        population_core,
    )
    chunking = _require_mapping(plan.get("chunking"), "chunking")
    continuation_identity: dict[str, Any] | None = None
    production_scope_identity: dict[str, Any] | None = None
    if sealed_inputs is not None:
        canaries, chunks, explicit_order = _materialize_fresh_chunks(
            work_items, sources, chunking
        )
        if plan.get("production_scope") is not None:
            chunks, explicit_order, production_scope_identity = _apply_production_scope(
                plan, chunks
            )
        elif plan.get("continuation") is not None:
            chunks, explicit_order, continuation_identity = (
                _apply_successor_continuation(
                    project_root, plan, work_items, sources, chunks
                )
            )
        sealed_population_core = {
            "schema_version": SEALED_OBJECT_POPULATION_SCHEMA,
            "source_population_sha256": source_population["population_sha256"],
            "cells": [
                {
                    "library_rank": row["library_rank"],
                    "source_cell_id": row["source_cell_id"],
                    "exact_identity": row["exact_identity"],
                    "cell_seal_sha256": row["cell_seal_sha256"],
                    "inventory_sha256": row["sealed_object_inventory"][
                        "inventory_sha256"
                    ],
                    "object_count": row["sealed_object_count"],
                    "bytes": row["sealed_object_bytes"],
                }
                for row in work_items
            ],
        }
        sealed_object_population: dict[str, Any] | None = {
            "schema_version": SEALED_OBJECT_POPULATION_SCHEMA,
            "sha256": _canonical_digest(
                b"fidb-bsim-c10-sealed-object-population\x00v1\x00",
                sealed_population_core,
            ),
            "cell_count": len(work_items),
            "object_count": sum(int(row["sealed_object_count"]) for row in work_items),
            "bytes": sum(int(row["sealed_object_bytes"]) for row in work_items),
        }
    else:
        canaries, chunks, explicit_order = _materialize_chunks(
            work_items, sources, chunking
        )
        sealed_object_population = None

    canary_cells = sum(row["cell_count"] for row in chunks["canary_chunks"])
    production_cells = sum(row["cell_count"] for row in chunks["production_chunks"])
    typed_canary = (
        _typed_canary_descriptor(plan, chunks, work_items)
        if plan.get("typed_canary") is not None
        else None
    )
    manifest = {
        "schema_version": MANIFEST_SCHEMA,
        "state": "materialized-disarmed",
        "campaign_id": plan["id"],
        "plan": {
            "path": _relative_path(
                project_root, recorded_plan_path, "C10 authority plan"
            ),
            "sha256": sha256_file(plan_path),
        },
        "source_population": source_population,
        "source_population_sha256": source_population["population_sha256"],
        "selection": {
            "source_authority": source_authority,
            "ordered_libraries": sources,
            "excluded_source_libraries": EXPECTED_EXCLUDED_LIBRARIES,
            "selected_population_schema": selected_population_schema,
            "selected_population_sha256": selected_population_sha256,
        },
        "selected_population_sha256": selected_population_sha256,
        "analysis_policy_bridge": bridge_identity,
        "dispatch": dispatch_identity,
        "input_capture": (
            dict(sealed_inputs)
            if sealed_inputs is not None
            else {"mode": "retained-project-copy"}
        ),
        "execution": execution_paths,
        "libraries": [
            {
                "library_rank": source["rank"],
                "library_id": source["id"],
                "library_version": source["version"],
                "workload_stratum_id": f"c10-{source['id']}",
                "cell_count": EXPECTED_CELLS_PER_LIBRARY,
            }
            for source in sources
        ],
        "counts": {
            "libraries": len(sources),
            "work_items": len(work_items),
            "chunks": len(chunks["canary_chunks"]) + len(chunks["production_chunks"]),
            "source_cells": EXPECTED_SOURCE_CELLS,
            "source_libraries": EXPECTED_SOURCE_LIBRARIES,
            "selected_cells": len(work_items),
            "selected_libraries": len(sources),
            "cells_per_library": EXPECTED_CELLS_PER_LIBRARY,
            "bridge_cells": len(matched_bridge_ids),
            "sealed_timing_policy_cells": len(work_items) - len(matched_bridge_ids),
            "canary_cells": canary_cells,
            "canary_chunks": len(chunks["canary_chunks"]),
            "production_cells": production_cells,
            "production_chunks": len(chunks["production_chunks"]),
            **(
                {
                    "sealed_object_occurrences": int(
                        sealed_object_population["object_count"]
                    ),
                    "sealed_object_bytes": int(sealed_object_population["bytes"]),
                    "retained_comparison_projects_available": sum(
                        bool(row["comparison_project"]["available"])
                        for row in work_items
                    ),
                }
                if sealed_object_population is not None
                else {
                    "project_apparent_bytes": sum(
                        int(row["project_apparent_bytes"]) for row in work_items
                    ),
                    "input_apparent_bytes": sum(
                        int(row["input_apparent_bytes"]) for row in work_items
                    ),
                }
            ),
        },
        "canaries": canaries,
        "chunks": chunks,
        "supervisor_order": explicit_order,
        "explicit_chunk_order": explicit_order,
        "work_items": work_items,
    }
    if typed_canary is not None:
        manifest["typed_canary"] = typed_canary
    if continuation_identity is not None:
        manifest["continuation"] = continuation_identity
    if production_scope_identity is not None:
        manifest["production_scope"] = production_scope_identity
    if sealed_object_population is not None:
        manifest["sealed_object_population"] = sealed_object_population
    return manifest


def render_manifest(manifest: Mapping[str, Any]) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def render_disarmed_queue(
    project_root: Path,
    manifest_path: Path,
    manifest: Mapping[str, Any],
) -> str:
    """Render the normal coordinator queue for ten explicit C10 libraries."""

    root = project_root.resolve()
    candidate = manifest_path.resolve()
    try:
        relative_manifest = candidate.relative_to(root).as_posix()
    except ValueError as error:
        raise C10PlanError("C10 manifest output is outside the project") from error
    if manifest.get("state") != "materialized-disarmed":
        raise C10PlanError("C10 queue requires a materialized-disarmed manifest")
    campaign_id = manifest.get("campaign_id")
    if not isinstance(campaign_id, str) or not campaign_id:
        raise C10PlanError("C10 queue manifest lacks a campaign ID")
    execution = _require_mapping(manifest.get("execution"), "manifest execution")
    for key in ("campaign_root", "output_root"):
        value = execution.get(key)
        if (
            not isinstance(value, str)
            or not value
            or PurePosixPath(value).name != campaign_id
        ):
            raise C10PlanError(
                f"C10 manifest execution {key} differs from the campaign ID"
            )
    libraries = _require_list(manifest.get("libraries"), "manifest libraries")
    library_ids = [
        str(_require_mapping(row, "manifest library").get("library_id"))
        for row in libraries
    ]
    if library_ids != list(C10_LIBRARY_IDS):
        raise C10PlanError("C10 queue library order differs from the closed manifest")
    chunks = _require_mapping(manifest.get("chunks"), "manifest chunks")
    production = [
        _require_mapping(row, "production chunk")
        for row in _require_list(chunks.get("production_chunks"), "production chunks")
    ]
    continuation = manifest.get("continuation")
    production_scope = manifest.get("production_scope")
    if continuation is None and production_scope is None:
        if (
            len(production) != len(C10_LIBRARY_IDS)
            or [row.get("library_id") for row in production] != list(C10_LIBRARY_IDS)
            or any(
                row.get("cell_count") != EXPECTED_CELLS_PER_LIBRARY
                for row in production
            )
        ):
            raise C10PlanError(
                "C10 queue requires ten ordered complete 222-cell library chunks"
            )
    elif production_scope is not None:
        scoped = _require_mapping(production_scope, "manifest production scope")
        selected_libraries = scoped.get("selected_libraries")
        if (
            continuation is not None
            or scoped.get("schema_version") != "fidb-bsim-production-scope/v1"
            or scoped.get("mode") != "ordered-library-subset"
            or selected_libraries != list(C10_LIBRARY_IDS[3:])
            or scoped.get("excluded_libraries") != list(C10_LIBRARY_IDS[:3])
            or scoped.get("production_cells") != 1_554
            or len(production) != 7
            or [row.get("library_id") for row in production] != selected_libraries
            or any(
                row.get("cell_count") != EXPECTED_CELLS_PER_LIBRARY
                for row in production
            )
        ):
            raise C10PlanError("C10 queue production scope is not exact")
    else:
        continued = _require_mapping(continuation, "manifest continuation")
        selected_cells = continued.get("selected_cells")
        source_cell_ids = continued.get("source_cell_ids")
        if (
            continued.get("schema_version") != "fidb-bsim-successor-continuation/v1"
            or len(production) != 1
            or production[0].get("library_id") != "openssl"
            or production[0].get("cell_count") != selected_cells
            or not isinstance(source_cell_ids, list)
            or production[0].get("source_cell_ids") != source_cell_ids
        ):
            raise C10PlanError("C10 continuation production chunk is not exact")

    manifest_sha256 = hashlib.sha256(
        render_manifest(manifest).encode("utf-8")
    ).hexdigest()
    batch_ids = [f"c10-{row['library_id']}" for row in production]
    lines = [
        "# Generated disarmed authority; admission is always an explicit operator action.",
        'schema_version = "fidb-queue/v1"',
        f"name = {json.dumps(campaign_id)}",
        "",
        "[queue]",
        "armed = false",
        "max_workers = 10",
        "batch_order = [" + ", ".join(json.dumps(value) for value in batch_ids) + "]",
        "poll_seconds = 5",
        "lease_seconds = 7200",
        "max_attempts = 3",
        "retry_backoff_seconds = 60",
        "retry_backoff_max_seconds = 300",
        "authority_failure_threshold = 1",
        "",
        "[schedule]",
        "enabled = false",
        'timezone = "Europe/Luxembourg"',
        'days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]',
        'start = "00:00"',
        'stop_claiming = "23:59"',
        "finish_started_batch = true",
        "chain_batches = false",
        "",
        "[schedule.tail_fill]",
        "enabled = false",
        "max_active_blocks = 1",
        "minimum_idle_slots = 1",
        "conservative_block_minutes = 60",
        "require_estimated_fit_before_cutoff = true",
    ]
    for row in production:
        library_id = str(row["library_id"])
        batch_id = f"c10-{library_id}"
        lines.extend(
            (
                "",
                "[[batch]]",
                f"id = {json.dumps(batch_id)}",
                f"name = {json.dumps(f'C10 fresh BSim · {library_id}')}",
                f"plan = {json.dumps(relative_manifest)}",
                f"plan_sha256 = {json.dumps(manifest_sha256)}",
                f"matrices = [{json.dumps(batch_id)}]",
                f"executions = {int(row['cell_count'])}",
            )
        )
    rendered = "\n".join(lines) + "\n"
    try:
        tomllib.loads(rendered)
    except tomllib.TOMLDecodeError as error:
        raise C10PlanError("generated C10 queue is not valid TOML") from error
    return rendered


def render_armed_queue(
    project_root: Path,
    manifest_path: Path,
    manifest: Mapping[str, Any],
) -> str:
    """Render the immutable armed successor to the generated disarmed queue."""

    disarmed = render_disarmed_queue(project_root, manifest_path, manifest)
    expected_comment = "# Generated disarmed authority; admission is always an explicit operator action."
    if disarmed.count(expected_comment) != 1 or disarmed.count("armed = false") != 1:
        raise C10PlanError("disarmed queue template cannot form an armed successor")
    armed = disarmed.replace(
        expected_comment,
        "# Generated armed successor; guarded prearm and explicit library admission required.",
        1,
    ).replace("armed = false", "armed = true", 1)
    tomllib.loads(armed)
    return armed


def render_typed_canary_queue(
    project_root: Path,
    manifest_path: Path,
    manifest: Mapping[str, Any],
) -> str:
    """Render the isolated, armed, one-cell typed execution canary queue."""

    root = project_root.resolve()
    candidate = manifest_path.resolve()
    try:
        relative_manifest = candidate.relative_to(root).as_posix()
    except ValueError as error:
        raise C10PlanError(
            "typed-canary manifest output is outside the project"
        ) from error
    campaign_id = manifest.get("campaign_id")
    if manifest.get("state") != "materialized-disarmed" or not isinstance(
        campaign_id, str
    ):
        raise C10PlanError("typed canary requires a closed disarmed manifest")
    typed = _require_mapping(manifest.get("typed_canary"), "typed canary")
    if (
        typed.get("schema_version") != "fidb-bsim-c10-typed-canary/v1"
        or typed.get("expected_cells") != 1
        or typed.get("max_workers") != 1
        or typed.get("production_admission_effect") != "none"
    ):
        raise C10PlanError("typed-canary descriptor is invalid")
    batch_id = "typed-canary-lz4"
    queue_preview: list[dict[str, object]] = [
        {
            "position": 1,
            "base_cell": str(typed["source_cell_id"]),
            "factor_variants": [],
            "state": "planned",
            "blockers": [],
        }
    ]
    manifest_sha256 = hashlib.sha256(
        render_manifest(manifest).encode("utf-8")
    ).hexdigest()
    lines = [
        "# Generated armed scratch authority; no production admission effect.",
        'schema_version = "fidb-queue/v1"',
        f"name = {json.dumps(campaign_id)}",
        "",
        "[queue]",
        "armed = true",
        "max_workers = 1",
        f"batch_order = [{json.dumps(batch_id)}]",
        "poll_seconds = 5",
        "lease_seconds = 7200",
        "max_attempts = 1",
        "retry_backoff_seconds = 60",
        "retry_backoff_max_seconds = 300",
        "authority_failure_threshold = 1",
        "",
        "[schedule]",
        "enabled = false",
        'timezone = "Europe/Luxembourg"',
        'days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]',
        'start = "00:00"',
        'stop_claiming = "23:59"',
        "finish_started_batch = true",
        "chain_batches = false",
        "",
        "[schedule.tail_fill]",
        "enabled = false",
        "max_active_blocks = 1",
        "minimum_idle_slots = 1",
        "conservative_block_minutes = 60",
        "require_estimated_fit_before_cutoff = true",
        "",
        "[[batch]]",
        f"id = {json.dumps(batch_id)}",
        'name = "C10 fresh BSim · isolated LZ4 typed canary"',
        f"plan = {json.dumps(relative_manifest)}",
        f"plan_sha256 = {json.dumps(manifest_sha256)}",
        f"matrices = [{json.dumps(str(typed['workload_stratum_id']))}]",
        f"queue_digest = {json.dumps(queue_identity_digest(queue_preview))}",
        "executions = 1",
    ]
    rendered = "\n".join(lines) + "\n"
    try:
        tomllib.loads(rendered)
    except tomllib.TOMLDecodeError as error:
        raise C10PlanError("generated typed-canary queue is not valid TOML") from error
    return rendered


def write_closed_outputs(
    manifest_output: Path,
    manifest_rendered: str,
    queue_output: Path,
    queue_rendered: str,
    *,
    check: bool,
) -> None:
    """Create or byte-check the closed manifest and disarmed queue together."""

    if manifest_output.resolve() == queue_output.resolve():
        raise C10PlanError("C10 manifest and queue outputs must differ")
    if check:
        write_or_check(manifest_output, manifest_rendered, check=True)
        write_or_check(queue_output, queue_rendered, check=True)
        return
    for path, label in (
        (manifest_output, "manifest"),
        (queue_output, "queue"),
    ):
        if path.exists() or path.is_symlink():
            raise C10PlanError(f"refusing to overwrite C10 {label}: {path}")
    write_or_check(manifest_output, manifest_rendered, check=False)
    try:
        write_or_check(queue_output, queue_rendered, check=False)
    except Exception:
        # The manifest is newly created by this call and has not been admitted;
        # remove only that create-only output so a failed pair is never exposed.
        manifest_output.unlink(missing_ok=True)
        raise


def write_or_check(output: Path, rendered: str, *, check: bool) -> None:
    if check:
        if not output.is_file() or output.is_symlink():
            raise C10PlanError(f"checked C10 manifest is unavailable: {output}")
        if output.read_text(encoding="utf-8") != rendered:
            raise C10PlanError(f"C10 manifest is stale: {output}")
        return
    if output.exists() or output.is_symlink():
        raise C10PlanError(f"refusing to overwrite C10 manifest: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.part")
    if temporary.exists() or temporary.is_symlink():
        raise C10PlanError(f"C10 manifest temporary path already exists: {temporary}")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--queue-output",
        type=Path,
        help="also create/check a disarmed ten-library fidb-queue/v1 authority",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with an existing output instead of creating it",
    )
    arguments = parser.parse_args(argv)
    try:
        manifest = build_manifest(PROJECT_ROOT, arguments.plan)
        rendered = render_manifest(manifest)
        if arguments.queue_output is None:
            write_or_check(arguments.output, rendered, check=arguments.check)
        else:
            queue_rendered = render_disarmed_queue(
                PROJECT_ROOT, arguments.output, manifest
            )
            write_closed_outputs(
                arguments.output,
                rendered,
                arguments.queue_output,
                queue_rendered,
                check=arguments.check,
            )
    except C10PlanError as error:
        parser.error(str(error))
    print(
        json.dumps(
            {
                "status": "pass",
                "mode": "check" if arguments.check else "write",
                "output": str(arguments.output),
                "queue_output": (
                    str(arguments.queue_output)
                    if arguments.queue_output is not None
                    else None
                ),
                "selected_cells": manifest["counts"]["selected_cells"],
                "canary_chunks": manifest["counts"]["canary_chunks"],
                "production_chunks": manifest["counts"]["production_chunks"],
                "selected_population_sha256": manifest["selection"][
                    "selected_population_sha256"
                ],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
