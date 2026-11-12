#!/usr/bin/env python3
"""Materialize and seal an immutable BSim evidence catalogue.

The builder consumes already-passing capture receipts.  It stores identities,
counts, and CAS references only; full vectors remain in the portable bundles.
Canary mode accepts a strict subset of the frozen population.  Production mode
requires the complete count declared by the reviewed plan.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import tomllib

from fidb_poc.bsim_evidence import (
    BSimEvidenceError,
    file_identity,
    reconciliation_admission,
    sha256_file,
)

PLAN_SCHEMAS = {"fidb-bsim-backfill-plan/v1", "fidb-bsim-backfill-plan/v2"}
RESULT_SCHEMA = "fidb-bsim-project-capture-result/v1"


def _load_json(path: Path) -> dict[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BSimEvidenceError(f"invalid JSON evidence: {path}") from error
    if not isinstance(document, dict):
        raise BSimEvidenceError(f"JSON evidence is not an object: {path}")
    return document


def _logical_digest(values: object) -> str:
    encoded = (json.dumps(values, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )
    digest = hashlib.sha256()
    digest.update(b"fidb-bsim-catalogue-content\x00v1\x00")
    digest.update(encoded)
    return digest.hexdigest()


def _artifact(
    connection: sqlite3.Connection,
    *,
    sha256: str,
    media_type: str,
    encoding: str,
    object_key: str,
    stored_bytes: int,
) -> None:
    existing = connection.execute(
        "SELECT media_type,encoding,object_key,stored_bytes "
        "FROM artifact_object WHERE sha256 = ?",
        (sha256,),
    ).fetchone()
    value = (media_type, encoding, object_key, stored_bytes)
    if existing is not None:
        if existing != value:
            raise BSimEvidenceError(
                f"artifact digest {sha256} has conflicting metadata"
            )
        return
    connection.execute(
        "INSERT INTO artifact_object VALUES (?,?,?,?,?,?,?)",
        (sha256, media_type, encoding, object_key, stored_bytes, None, None),
    )


def _require_file_identity(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise BSimEvidenceError(f"{label} lacks file identity")
    path = Path(str(value.get("path", "")))
    if not path.is_file() or path.is_symlink():
        raise BSimEvidenceError(f"{label} file is unavailable: {path}")
    observed = file_identity(path)
    if observed["sha256"] != value.get("sha256") or observed["bytes"] != value.get(
        "bytes"
    ):
        raise BSimEvidenceError(f"{label} file identity changed: {path}")
    return observed


def _insert_profile(
    connection: sqlite3.Connection,
    plan: dict[str, object],
    capture: dict[str, object],
    project_root: Path,
) -> None:
    profile = plan["profile"]
    validation = capture["profile_validation"]
    runtime = _require_file_identity(
        capture["runtime_manifest"]["manifest"], "runtime manifest"
    )
    _artifact(
        connection,
        sha256=str(runtime["sha256"]),
        media_type="text/plain",
        encoding="identity",
        object_key=str(runtime["path"]),
        stored_bytes=int(runtime["bytes"]),
    )
    implementation = project_root / "src/fidb_poc/bsim_evidence.py"
    implementation_sha256 = sha256_file(implementation)
    connection.execute(
        "INSERT INTO bsim_profile VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            profile["id"],
            profile["ghidra_version"],
            profile["ghidra_build"],
            profile["ghidra_runtime_manifest_schema"],
            runtime["sha256"],
            profile["ghidra_application_properties_sha256"],
            profile["bsim_jar_sha256"],
            profile["native_decompiler_sha256"],
            profile["configuration_name"],
            profile["configuration_sha256"],
            profile["weights_sha256"],
            profile["settings"],
            profile["decompiler_signature_major"],
            profile["decompiler_signature_minor"],
            profile["xml_layout_version"],
            int(profile["track_call_graph"]),
            profile["effective_function_timeout_seconds"],
            profile["function_timeout_source"],
            profile["exporter_id"],
            profile["exporter_sha256"],
            profile["semantic_normalizer_id"],
            implementation_sha256,
            profile["inventory_reconciler_id"],
            implementation_sha256,
        ),
    )
    if validation["profile_id"] != profile["id"]:
        raise BSimEvidenceError("capture used a different BSim profile")


def _insert_capture(
    connection: sqlite3.Connection,
    plan: dict[str, object],
    result_path: Path,
    capture: dict[str, object],
) -> None:
    if (
        capture.get("schema_version") != RESULT_SCHEMA
        or capture.get("status") != "pass"
    ):
        raise BSimEvidenceError(f"capture did not pass: {result_path}")
    source = capture["source_cell"]
    source_cell_id = str(source["source_cell_id"])
    project_tree = capture["source"]["project_tree"]
    connection.execute(
        "INSERT INTO source_cell VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            source_cell_id,
            source["exact_identity"],
            source["job_id"],
            source["attempt_ordinal"],
            source["cell_seal"]["sha256"],
            source["resolved_cell_sha256"],
            source["pipeline_manifest_sha256"],
            source["library_id"],
            source["library_version"],
            source["route_id"],
            source["treatment_id"],
            source["reference_form"],
            source["language_id"],
            source["compiler_spec_id"],
            source["analysis_policy_id"],
            source["analysis_policy_authority"]["sha256"],
            project_tree["sha256"],
        ),
    )

    bundle = _require_file_identity(capture["bundle"]["bundle"], "signature bundle")
    manifest = _require_file_identity(
        capture["bundle"]["content_manifest"], "bundle content manifest"
    )
    receipt = file_identity(result_path)
    for identity, media_type, encoding in (
        (
            bundle,
            "application/vnd.fidb.bsim-signatures+tar+zstd",
            "zstd",
        ),
        (manifest, "application/json", "identity"),
        (receipt, "application/json", "identity"),
    ):
        _artifact(
            connection,
            sha256=str(identity["sha256"]),
            media_type=media_type,
            encoding=encoding,
            object_key=str(identity["path"]),
            stored_bytes=int(identity["bytes"]),
        )
    for value in capture["input_objects"]["objects"]:
        object_path = result_path.parent / "inputs" / str(value["object_key"])
        if sha256_file(object_path) != value["sha256"]:
            raise BSimEvidenceError(
                "retained Program input failed catalogue verification"
            )
        _artifact(
            connection,
            sha256=str(value["sha256"]),
            media_type="application/x-object",
            encoding="identity",
            object_key=str(object_path),
            stored_bytes=int(value["bytes"]),
        )

    reconciliation_path = Path(str(capture["reconciliation"]["evidence"]["path"]))
    reconciliation = _load_json(reconciliation_path)
    admitted = reconciliation_admission(
        reconciliation,
        plan["admission"],
        source_cell=source,
    )
    if capture["reconciliation"].get("admission") != admitted:
        raise BSimEvidenceError("capture reconciliation admission no longer matches")
    totals = reconciliation["totals"]
    asset_id = "sha256:" + str(bundle["sha256"])
    profile_id = str(plan["profile"]["id"])
    connection.execute(
        "INSERT INTO bsim_asset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            asset_id,
            profile_id,
            bundle["sha256"],
            manifest["sha256"],
            capture["normalized"]["semantic_sha256"],
            totals["programs_expected"],
            totals["programs_vectorized"],
            totals["programs_zero_signature"],
            totals["functions_total"],
            totals["functions_eligible"],
            totals["signatures_emitted"],
            totals["callgraph_edges"],
            totals["functions_flagged"],
            totals["function_errors"],
            capture["created_at"],
        ),
    )
    connection.execute(
        "INSERT INTO bsim_asset_provenance VALUES (?,?,?,?)",
        (asset_id, profile_id, source_cell_id, receipt["sha256"]),
    )
    for program in reconciliation["programs"]:
        if (
            program["language_id"] != source["language_id"]
            or program["compiler_spec_id"] != source["compiler_spec_id"]
        ):
            raise BSimEvidenceError(
                "Program language/compiler identity disagrees with its source cell"
            )
        connection.execute(
            "INSERT INTO bsim_program VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                asset_id,
                profile_id,
                program["program_key"],
                program["domain_path"],
                program["input_sha256"],
                program["executable_md5"],
                program["language_id"],
                program["compiler_spec_id"],
                program["xml_member_sha256"],
                program["semantic_sha256"],
                program["status"],
                program["functions_total"],
                program["functions_eligible"],
                program["signatures_emitted"],
                program["callgraph_edges"],
                program["functions_flagged"],
                program["function_errors"],
            ),
        )
        for omission in program["explicit_function_omissions"]:
            connection.execute(
                "INSERT INTO bsim_function_omission VALUES (?,?,?,?,?)",
                (
                    asset_id,
                    program["program_key"],
                    omission["name"],
                    omission["address"],
                    "ghidra-vectorless-primary-descriptor",
                ),
            )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build a sealed SQLite catalogue from passing BSim captures"
    )
    parser.add_argument("output", type=Path)
    parser.add_argument("capture", nargs="+", type=Path)
    parser.add_argument("--plan", type=Path, default=Path("bsim/backfill-c53-v1.toml"))
    parser.add_argument(
        "--canary",
        action="store_true",
        help="permit a strict subset and require every capture's H2 round trip",
    )
    arguments = parser.parse_args()

    project_root = Path(__file__).resolve().parents[1]
    plan_path = arguments.plan.expanduser().resolve()
    try:
        plan = tomllib.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise BSimEvidenceError(f"invalid BSim plan: {plan_path}") from error
    if plan.get("schema_version") not in PLAN_SCHEMAS:
        raise BSimEvidenceError("unsupported BSim plan schema")
    if plan.get("state") not in {"proposed-disarmed", "approved-disarmed"}:
        raise BSimEvidenceError("catalogue builder requires a disarmed plan")
    capture_paths = [path.expanduser().resolve() for path in arguments.capture]
    captures = [_load_json(path) for path in capture_paths]
    plan_sha256 = sha256_file(plan_path)
    for capture_path, capture in zip(capture_paths, captures, strict=True):
        recorded_plan = capture.get("plan")
        if (
            not isinstance(recorded_plan, dict)
            or recorded_plan.get("sha256") != plan_sha256
        ):
            raise BSimEvidenceError(
                f"capture was not produced under the current plan: {capture_path}"
            )
    expected = len(captures)
    production_expected = int(plan["source_population"]["expected_exact_cells"])
    if arguments.canary:
        if any(
            row.get("h2_round_trip", {}).get("status") != "pass" for row in captures
        ):
            raise BSimEvidenceError(
                "every canary capture requires a passing H2 round trip"
            )
    elif expected != production_expected:
        raise BSimEvidenceError(
            f"production catalogue requires {production_expected} captures, found {expected}"
        )

    schema_path = (project_root / str(plan["catalogue"]["evidence_schema"])).resolve()
    if sha256_file(schema_path) != plan["catalogue"]["evidence_schema_sha256"]:
        raise BSimEvidenceError("evidence catalogue schema differs from the plan")
    output = arguments.output.expanduser().resolve()
    if output.exists():
        raise BSimEvidenceError(f"catalogue output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.part")
    if temporary.exists():
        raise BSimEvidenceError(f"catalogue temporary path already exists: {temporary}")
    connection = sqlite3.connect(temporary)
    try:
        connection.executescript(schema_path.read_text(encoding="utf-8"))
        generation_id = (
            f"{plan['id']}-canary-{expected}" if arguments.canary else str(plan["id"])
        )
        created_at = max(str(row["created_at"]) for row in captures)
        connection.execute(
            "INSERT INTO catalogue VALUES (1,?,?,?,?,?,?,?)",
            (
                plan["catalogue"]["schema_version"],
                generation_id,
                plan["id"],
                plan_sha256,
                plan["source_population"]["population_sha256"],
                expected,
                created_at,
            ),
        )
        _insert_profile(connection, plan, captures[0], project_root)
        for capture_path, capture in zip(capture_paths, captures, strict=True):
            _insert_capture(connection, plan, capture_path, capture)
        source_ids = [row["source_cell"]["source_cell_id"] for row in captures]
        if len(set(source_ids)) != len(source_ids):
            raise BSimEvidenceError("catalogue repeats a source cell")
        manifest_sha256 = _logical_digest(
            {
                "generation_id": generation_id,
                "plan_sha256": plan_sha256,
                "capture_receipts": [file_identity(path) for path in capture_paths],
            }
        )
        connection.execute(
            "INSERT INTO catalogue_seal VALUES (1,?,?,?,?)",
            (
                created_at,
                "build-bsim-capture-catalogue/v1",
                sha256_file(Path(__file__)),
                manifest_sha256,
            ),
        )
        foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchall()
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if foreign_keys or integrity != "ok":
            raise BSimEvidenceError(
                f"catalogue verification failed: fk={foreign_keys!r}, integrity={integrity!r}"
            )
        connection.commit()
        connection.execute("VACUUM")
        connection.close()
        temporary.replace(output)
    except Exception:
        connection.close()
        temporary.unlink(missing_ok=True)
        raise
    result = {
        "status": "pass",
        "scope": "canary" if arguments.canary else "production",
        "catalogue": file_identity(output),
        "source_cells": expected,
        "generation_id": generation_id,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
