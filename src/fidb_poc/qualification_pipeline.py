"""Fail-closed recipe-qualification gates for future width campaigns."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import tomllib

from .plan_request import QUALIFICATION_GATE_FIELDS, load_plan_request
from .recipe_qualification import (
    compile_recipe_qualification,
    load_recipe_qualification,
    recipe_qualification_status,
)
from .width_batch import load_width_batch

PIPELINE_SCHEMA = "fidb-qualification-pipeline/v1"
PIPELINE_STATUS_SCHEMA = "fidb-qualification-pipeline-status/v1"
DEFAULT_PIPELINE_PATH = Path("qualification/pipeline.toml")
_FIELDS = {
    "schema_version",
    "state",
    "qualification_directory",
    "policy",
    "legacy_exemptions",
}
_POLICY_FIELDS = {
    "require_current_seal_before_materialization",
    "embed_seal_in_generated_plans",
    "require_full_path_canary_after_materialization",
    "automatic_arming",
    "promotion_state",
}
_EXEMPTION_FIELDS = {"batch_id", "batch_digest", "reason"}
_GATE_FIELD_ORDER = (
    "batch_id",
    "batch_digest",
    "authority_path",
    "authority_sha256",
    "pipeline_authority_path",
    "pipeline_authority_sha256",
    "input_digest",
    "qualification_digest",
    "evidence_path",
    "evidence_sha256",
)

if set(_GATE_FIELD_ORDER) != QUALIFICATION_GATE_FIELDS:
    raise RuntimeError("qualification gate renderer does not cover the plan schema")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _project_path(
    root: Path, value: object, field: str, *, directory: bool = False
) -> Path:
    relative = Path(str(value))
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"qualification pipeline {field} must stay inside the project")
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(
            f"qualification pipeline {field} must stay inside the project"
        ) from error
    if directory and not resolved.is_dir():
        raise ValueError(f"qualification pipeline {field} is not a directory")
    return resolved


def load_qualification_pipeline(
    root: Path, path: Path = DEFAULT_PIPELINE_PATH
) -> dict[str, object]:
    root = root.expanduser().resolve()
    resolved = path if path.is_absolute() else root / path
    resolved = resolved.resolve()
    raw = tomllib.loads(resolved.read_text(encoding="utf-8"))
    if set(raw) != _FIELDS:
        raise ValueError("qualification pipeline has unsupported or missing fields")
    if raw["schema_version"] != PIPELINE_SCHEMA:
        raise ValueError("unsupported qualification pipeline schema")
    if raw["state"] != "enforced":
        raise ValueError("qualification pipeline must remain enforced")
    directory = _project_path(
        root, raw["qualification_directory"], "qualification_directory", directory=True
    )
    policy = raw["policy"]
    if not isinstance(policy, dict) or set(policy) != _POLICY_FIELDS:
        raise ValueError("qualification pipeline policy is incomplete or unsupported")
    for field in (
        "require_current_seal_before_materialization",
        "embed_seal_in_generated_plans",
        "require_full_path_canary_after_materialization",
        "automatic_arming",
    ):
        if not isinstance(policy[field], bool):
            raise ValueError(f"qualification pipeline policy.{field} must be boolean")
    if policy["require_current_seal_before_materialization"] is not True:
        raise ValueError(
            "qualification pipeline must fail closed before materialization"
        )
    if policy["embed_seal_in_generated_plans"] is not True:
        raise ValueError(
            "qualification pipeline must embed its seal in generated plans"
        )
    if policy["automatic_arming"] is not False:
        raise ValueError("qualification pipeline cannot arm campaigns automatically")
    if policy["promotion_state"] != "queue-eligible-disarmed":
        raise ValueError("qualification pipeline promotion_state is unsupported")
    exemptions = raw["legacy_exemptions"]
    if not isinstance(exemptions, list):
        raise ValueError("qualification pipeline legacy_exemptions must be an array")
    seen = set()
    for row in exemptions:
        if not isinstance(row, dict) or set(row) != _EXEMPTION_FIELDS:
            raise ValueError("qualification pipeline legacy exemption is invalid")
        batch_id = str(row["batch_id"])
        digest = str(row["batch_digest"])
        if not batch_id or batch_id in seen:
            raise ValueError("qualification pipeline exemptions need unique batch ids")
        if len(digest) != 64 or any(
            character not in "0123456789abcdef" for character in digest
        ):
            raise ValueError(
                "qualification pipeline exemption needs a SHA-256 batch digest"
            )
        if not isinstance(row["reason"], str) or not row["reason"].strip():
            raise ValueError(
                "qualification pipeline exemption reason must be non-empty"
            )
        seen.add(batch_id)
    return {
        **raw,
        "authority_path": str(resolved.relative_to(root)),
        "authority_sha256": _sha256(resolved),
        "qualification_directory": str(directory.relative_to(root)),
    }


def _authorities(root: Path, pipeline: dict[str, object]) -> dict[str, Path]:
    directory = root / str(pipeline["qualification_directory"])
    by_batch: dict[str, Path] = {}
    for path in sorted(directory.glob("*.toml")):
        if path.name == Path(str(pipeline["authority_path"])).name:
            continue
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        if raw.get("schema_version") != "fidb-recipe-qualification/v1":
            continue
        batch_id = str(raw.get("batch_id", ""))
        if not batch_id:
            raise ValueError(f"qualification authority lacks batch_id: {path}")
        if batch_id in by_batch:
            raise ValueError(f"multiple qualification authorities select {batch_id}")
        by_batch[batch_id] = path
    return by_batch


def qualification_gate(
    root: Path,
    batch: dict[str, object],
    *,
    pipeline: dict[str, object] | None = None,
    authorities: dict[str, Path] | None = None,
    validate_routes: bool = True,
) -> dict[str, object]:
    """Project one batch's mandatory promotion gate without executing work."""

    root = root.expanduser().resolve()
    pipeline = pipeline or load_qualification_pipeline(root)
    batch_id = str(batch["id"])
    batch_digest = str(batch["batch_digest"])
    exemption = next(
        (row for row in pipeline["legacy_exemptions"] if row["batch_id"] == batch_id),
        None,
    )
    if exemption is not None:
        if exemption["batch_digest"] != batch_digest:
            return {
                "batch_id": batch_id,
                "batch_digest": batch_digest,
                "state": "legacy-exemption-stale",
                "satisfied": False,
                "promotion_state": "blocked",
                "authority_path": None,
                "qualification_digest": None,
                "evidence_path": None,
                "evidence_sha256": None,
                "summary": {"total": 0, "built": 0, "failed": 0, "remaining": 0},
                "blockers": [
                    "legacy exemption does not match the current batch digest"
                ],
            }
        return {
            "batch_id": batch_id,
            "batch_digest": batch_digest,
            "state": "historical-exempt",
            "satisfied": True,
            "promotion_state": "historical-sealed",
            "authority_path": None,
            "qualification_digest": None,
            "evidence_path": None,
            "evidence_sha256": None,
            "summary": {"total": 0, "built": 0, "failed": 0, "remaining": 0},
            "blockers": [],
            "reason": exemption["reason"],
        }
    authorities = authorities or _authorities(root, pipeline)
    path = authorities.get(batch_id)
    if path is None:
        return {
            "batch_id": batch_id,
            "batch_digest": batch_digest,
            "state": "authority-required",
            "satisfied": False,
            "promotion_state": "blocked",
            "authority_path": None,
            "qualification_digest": None,
            "evidence_path": None,
            "evidence_sha256": None,
            "summary": {"total": 0, "built": 0, "failed": 0, "remaining": 0},
            "blockers": ["future width batch has no recipe-qualification authority"],
        }
    authority: dict[str, object] | None = None
    try:
        authority = load_recipe_qualification(root, path)
        if authority["batch_id"] != batch_id:
            raise ValueError("qualification authority selects a different batch")
        plan = compile_recipe_qualification(
            root,
            path,
            _batch_projection=batch if "readiness" in batch else None,
            validate_routes=validate_routes,
        )
        status = recipe_qualification_status(root, path, _plan=plan)
    except (OSError, ValueError) as error:
        return {
            "batch_id": batch_id,
            "batch_digest": batch_digest,
            "state": "blocked",
            "satisfied": False,
            "promotion_state": "blocked",
            "authority_path": str(path.relative_to(root)),
            "qualification_digest": None,
            "evidence_path": (
                str(authority.get("evidence_path", "")) if authority else None
            ),
            "evidence_sha256": None,
            "summary": {"total": 0, "built": 0, "failed": 0, "remaining": 0},
            "blockers": [str(error)],
        }
    return {
        "batch_id": batch_id,
        "batch_digest": batch_digest,
        "state": status["state"],
        "satisfied": status["satisfied"],
        "promotion_state": (
            pipeline["policy"]["promotion_state"] if status["satisfied"] else "blocked"
        ),
        "authority_path": status["authority_path"],
        "authority_sha256": status["authority_sha256"],
        "pipeline_authority_path": pipeline["authority_path"],
        "pipeline_authority_sha256": pipeline["authority_sha256"],
        "qualification_digest": status["qualification_digest"],
        "input_digest": status["input_digest"],
        "evidence_path": status["evidence_path"],
        "evidence_sha256": status["evidence_sha256"],
        "summary": status["summary"],
        "blockers": status["blockers"],
    }


def compile_qualification_pipeline(
    root: Path,
    batches: list[dict[str, object]],
    *,
    validate_routes: bool = True,
) -> dict[str, object]:
    root = root.expanduser().resolve()
    pipeline = load_qualification_pipeline(root)
    authorities = _authorities(root, pipeline)
    gates = [
        qualification_gate(
            root,
            batch,
            pipeline=pipeline,
            authorities=authorities,
            validate_routes=validate_routes,
        )
        for batch in batches
    ]
    return {
        "schema_version": PIPELINE_STATUS_SCHEMA,
        "state": pipeline["state"],
        "authority_path": pipeline["authority_path"],
        "authority_sha256": pipeline["authority_sha256"],
        "policy": pipeline["policy"],
        "summary": {
            "batches": len(gates),
            "satisfied": sum(bool(row["satisfied"]) for row in gates),
            "blocked": sum(not bool(row["satisfied"]) for row in gates),
            "qualified": sum(row["state"] == "qualified" for row in gates),
            "historical_exempt": sum(
                row["state"] == "historical-exempt" for row in gates
            ),
        },
        "gates": gates,
    }


def require_qualification_gates(
    root: Path,
    batches: list[dict[str, object]],
    *,
    validate_routes: bool = True,
) -> list[dict[str, object]]:
    status = compile_qualification_pipeline(
        root, batches, validate_routes=validate_routes
    )
    blocked = [row for row in status["gates"] if not row["satisfied"]]
    if blocked:
        detail = "; ".join(
            f'{row["batch_id"]}={row["state"]} ({"; ".join(row["blockers"])})'
            for row in blocked
        )
        raise ValueError(f"campaign materialization blocked by qualification: {detail}")
    return [row for row in status["gates"] if row["state"] != "historical-exempt"]


def validate_embedded_gates(
    root: Path,
    batches: list[dict[str, object]],
    embedded: tuple[dict[str, object], ...],
) -> None:
    current = require_qualification_gates(root, batches, validate_routes=False)
    current_by_id = {str(row["batch_id"]): row for row in current}
    embedded_by_id = {str(row["batch_id"]): row for row in embedded}
    if len(embedded_by_id) != len(embedded):
        raise ValueError("plan qualification gates contain duplicate batch ids")
    if set(embedded_by_id) != set(current_by_id):
        raise ValueError(
            "plan qualification gates do not cover its future width batches"
        )
    fields = {
        "batch_id",
        "batch_digest",
        "authority_path",
        "authority_sha256",
        "pipeline_authority_path",
        "pipeline_authority_sha256",
        "input_digest",
        "qualification_digest",
        "evidence_path",
        "evidence_sha256",
    }
    for batch_id, gate in current_by_id.items():
        if any(
            embedded_by_id[batch_id].get(field) != gate.get(field) for field in fields
        ):
            raise ValueError(f"plan qualification gate is stale for {batch_id}")


def _project_plan_path(root: Path, value: Path) -> Path:
    if value.is_absolute():
        candidate = value
    else:
        candidate = root / value
    if candidate.is_symlink():
        raise ValueError(f"qualification refresh refuses a symlinked plan: {value}")
    resolved = candidate.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(
            f"qualification refresh plan must stay inside the project: {value}"
        ) from error
    if not resolved.is_file():
        raise ValueError(f"qualification refresh plan is not a file: {relative}")
    if resolved.suffix != ".toml":
        raise ValueError(f"qualification refresh plan must be TOML: {relative}")
    return resolved


def _render_embedded_gate(gate: dict[str, object]) -> str:
    if set(gate) != QUALIFICATION_GATE_FIELDS:
        raise ValueError("qualification refresh gate has unsupported or missing fields")
    lines = ["[[qualification_gate]]"]
    for field in _GATE_FIELD_ORDER:
        value = gate[field]
        if not isinstance(value, str) or not value:
            raise ValueError(
                f"qualification refresh gate {field} must be a non-empty string"
            )
        lines.append(f"{field} = {json.dumps(value, ensure_ascii=False)}")
    return "\n".join(lines) + "\n"


def _refresh_plan_payload(
    root: Path,
    path: Path,
    gate_cache: dict[tuple[str, str], dict[str, object]],
) -> dict[str, object]:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"qualification refresh plan is not UTF-8: {path}") from error
    if "\r" in text:
        raise ValueError(
            f"qualification refresh refuses non-canonical line endings: {path}"
        )
    if text.startswith('# Generated by "fidb-poc '):
        raise ValueError(
            "qualification refresh refuses generated plans; rerun their owning "
            f"materializer: {path.relative_to(root)}"
        )

    request = load_plan_request(path)
    embedded = request.get("qualification_gates")
    if not isinstance(embedded, tuple) or not embedded:
        raise ValueError(
            f"qualification refresh plan has no embedded gate: {path.relative_to(root)}"
        )

    batches: dict[str, dict[str, object]] = {}
    for matrix in request["matrices"]:  # type: ignore[index]
        authority = matrix.get("width_batch")
        if authority is None:
            continue
        relative = Path(str(authority))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(
                "qualification refresh width batch must stay in the project"
            )
        key = relative.as_posix()
        if key not in batches:
            batches[key] = load_width_batch(root, root / relative)
    if not batches:
        raise ValueError(
            f"qualification refresh plan has no width-native matrix: {path.relative_to(root)}"
        )

    missing = {
        relative: batch
        for relative, batch in batches.items()
        if (relative, str(batch.get("batch_digest", ""))) not in gate_cache
    }
    if missing:
        fresh = require_qualification_gates(root, list(missing.values()))
        fresh_by_id = {str(gate["batch_id"]): gate for gate in fresh}
        for relative, batch in missing.items():
            batch_id = str(batch["id"])
            if batch_id in fresh_by_id:
                gate_cache[(relative, str(batch.get("batch_digest", "")))] = (
                    fresh_by_id[batch_id]
                )
    current = [
        gate_cache[(relative, str(batch.get("batch_digest", "")))]
        for relative, batch in batches.items()
        if (relative, str(batch.get("batch_digest", ""))) in gate_cache
    ]
    current_by_id = {str(row["batch_id"]): row for row in current}
    embedded_by_id = {str(row["batch_id"]): row for row in embedded}
    if len(embedded_by_id) != len(embedded):
        raise ValueError("qualification refresh plan contains duplicate batch ids")
    if set(embedded_by_id) != set(current_by_id):
        raise ValueError(
            "qualification refresh plan gates do not exactly cover its width batches"
        )

    rendered = text
    changes = []
    for old_gate in embedded:
        batch_id = str(old_gate["batch_id"])
        old_block = _render_embedded_gate(dict(old_gate))
        if rendered.count(old_block) != 1:
            raise ValueError(
                "qualification refresh refuses a non-canonical or manually edited "
                f"gate block for {batch_id}"
            )
        new_gate = {
            field: current_by_id[batch_id][field] for field in _GATE_FIELD_ORDER
        }
        new_block = _render_embedded_gate(new_gate)
        if old_block != new_block:
            rendered = rendered.replace(old_block, new_block, 1)
            changes.append(batch_id)

    if rendered.count("[[qualification_gate]]") != len(embedded):
        raise ValueError(
            "qualification refresh refuses unparsed or manually duplicated gate blocks"
        )
    payload = rendered.encode("utf-8")
    return {
        "path": str(path.relative_to(root)),
        "state": "stale" if changes else "current",
        "changed_batch_ids": changes,
        "before_sha256": hashlib.sha256(raw).hexdigest(),
        "after_sha256": hashlib.sha256(payload).hexdigest(),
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


def refresh_plan_qualification_gates(
    project_root: str | Path,
    plan_paths: list[Path],
    *,
    write: bool = False,
) -> dict[str, object]:
    """Refresh exact gate tables in explicitly selected hand-authored plans only."""

    root = Path(project_root).expanduser().resolve()
    if not plan_paths:
        raise ValueError("qualification refresh requires at least one --plan")
    paths = [_project_plan_path(root, path) for path in plan_paths]
    if len(set(paths)) != len(paths):
        raise ValueError("qualification refresh plan paths must be unique")

    # Compile and validate the complete requested set before replacing any file.
    gate_cache: dict[tuple[str, str], dict[str, object]] = {}
    rows = [_refresh_plan_payload(root, path, gate_cache) for path in paths]
    stale = [row for row in rows if row["state"] == "stale"]
    if write:
        for row in stale:
            path = root / str(row["path"])
            _durable_replace(path, row["payload"], int(row["mode"]))

    public_rows = [
        {key: value for key, value in row.items() if key not in {"payload", "mode"}}
        for row in rows
    ]
    return {
        "schema_version": "fidb-qualification-plan-refresh/v1",
        "state": (
            "written-current"
            if write and stale
            else "current" if not stale else "stale"
        ),
        "write": write,
        "summary": {
            "plans": len(rows),
            "current": len(rows) - len(stale),
            "stale": len(stale),
            "written": len(stale) if write else 0,
        },
        "plans": public_rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fidb-poc qualification")
    parser.add_argument("command", choices=("status", "refresh-plans"))
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--plan",
        action="append",
        type=Path,
        default=[],
        help="explicit hand-authored plan to refresh; repeat for multiple plans",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        root = arguments.project_root.resolve()
        if arguments.command == "refresh-plans":
            if not arguments.check and not arguments.write:
                raise ValueError("qualification refresh requires --check or --write")
            document = refresh_plan_qualification_gates(
                root, arguments.plan, write=arguments.write
            )
            print(json.dumps(document, indent=2, sort_keys=True))
            if arguments.check and document["state"] != "current":
                return 1
            return 0
        if arguments.plan or arguments.check or arguments.write:
            raise ValueError(
                "qualification status does not accept --plan, --check, or --write"
            )
        batches = [
            load_width_batch(root, path)
            for path in sorted((root / "batches").glob("*.toml"))
        ]
        document = compile_qualification_pipeline(root, batches)
        print(json.dumps(document, indent=2, sort_keys=True))
        return 0 if document["summary"]["blocked"] == 0 else 1
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
