"""Exact sealed-object authority and fresh-import reconciliation for BSim.

The FID cell seal is the authority for the ordered object byte streams.  This
module deliberately does not consult recipes, source archives, FIDB/FIDBF
containers, or retained Ghidra projects.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
from typing import Any, Mapping, Sequence

INVENTORY_SCHEMA = "fidb-bsim-sealed-object-inventory/v1"
STAGED_INVENTORY_SCHEMA = "fidb-bsim-staged-object-inventory/v1"
PROGRAM_MAPPING_SCHEMA = "fidb-bsim-fresh-program-mapping/v1"
_HEX64 = frozenset("0123456789abcdef")


class SealedObjectError(ValueError):
    """The sealed object authority or its fresh import is not exact."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _md5(path: Path) -> str:
    # Ghidra's executable schema requires MD5.  SHA-256 remains the independent
    # evidence identity and is always recorded beside this compatibility value.
    digest = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical_sha256(domain: bytes, value: object) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(domain + payload).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise SealedObjectError(f"{label} must be an object")
    return value


def _sha(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HEX64 for character in value)
    ):
        raise SealedObjectError(f"{label} must be a lowercase SHA-256")
    return value


def _safe_relative(value: object, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value:
        raise SealedObjectError(f"{label} must be a non-empty relative path")
    if "\\" in value or "\x00" in value:
        raise SealedObjectError(f"{label} is not a portable relative path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise SealedObjectError(f"{label} is not a safe relative path")
    return relative


def _regular_beneath(root: Path, relative: PurePosixPath, label: str) -> Path:
    root = root.resolve()
    current = root
    for part in relative.parts:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError as error:
            raise SealedObjectError(f"{label} is unavailable: {relative}") from error
        if stat.S_ISLNK(mode):
            raise SealedObjectError(f"{label} traverses a symlink: {relative}")
    resolved = current.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise SealedObjectError(f"{label} escapes its sealed attempt") from error
    if not stat.S_ISREG(resolved.stat().st_mode):
        raise SealedObjectError(f"{label} is not a regular file: {relative}")
    return resolved


def load_sealed_object_inventory(
    cell_seal: str | Path,
    project_root: str | Path,
) -> dict[str, Any]:
    """Rehash and return the exact ordered object inventory in one cell seal."""

    root = Path(project_root).expanduser().resolve()
    seal_path = Path(cell_seal)
    if not seal_path.is_absolute():
        seal_path = root / seal_path
    if seal_path.is_symlink() or not seal_path.is_file():
        raise SealedObjectError(f"cell seal is unavailable or unsafe: {seal_path}")
    seal_path = seal_path.resolve()
    try:
        seal_relative = seal_path.relative_to(root).as_posix()
    except ValueError as error:
        raise SealedObjectError("cell seal is outside the project root") from error
    if seal_path.parent.name != "artifacts":
        raise SealedObjectError(
            "cell seal is not in a sealed attempt artifacts directory"
        )
    attempt_root = seal_path.parent.parent.resolve()
    try:
        attempt_relative = attempt_root.relative_to(root).as_posix()
    except ValueError as error:
        raise SealedObjectError("cell attempt is outside the project root") from error
    try:
        seal = json.loads(seal_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SealedObjectError(f"cell seal is unreadable: {seal_path}") from error
    if not isinstance(seal, dict) or seal.get("schema_version") != "fidb-cell-seal/v1":
        raise SealedObjectError("unsupported cell-seal schema")
    evidence = _mapping(seal.get("evidence"), "cell-seal evidence")
    counts = _mapping(seal.get("counts"), "cell-seal counts")
    if evidence.get("analysis_artifact_kind") != "archive_members":
        raise SealedObjectError("cell seal does not identify archive-member objects")
    object_count = evidence.get("object_count")
    if (
        isinstance(object_count, bool)
        or not isinstance(object_count, int)
        or object_count < 1
    ):
        raise SealedObjectError("cell-seal object_count must be positive")
    if counts.get("programs") != object_count:
        raise SealedObjectError("sealed Program and object counts differ")
    raw_paths = evidence.get("analysis_artifact_path")
    raw_hashes = evidence.get("analysis_artifact_sha256")
    if not isinstance(raw_paths, str) or not isinstance(raw_hashes, str):
        raise SealedObjectError("cell seal lacks the ordered object paths and hashes")
    path_values = raw_paths.split(";")
    hash_values = raw_hashes.split(";")
    if (
        len(path_values) != object_count
        or len(hash_values) != object_count
        or any(not value for value in path_values)
        or any(not value for value in hash_values)
    ):
        raise SealedObjectError(
            "sealed object path/hash cardinality differs from object_count"
        )
    if len(set(path_values)) != len(path_values):
        raise SealedObjectError("cell seal repeats an object path")

    objects: list[dict[str, Any]] = []
    total_bytes = 0
    for position, (path_value, hash_value) in enumerate(
        zip(path_values, hash_values, strict=True), start=1
    ):
        relative = _safe_relative(path_value, f"sealed object {position} path")
        expected = _sha(hash_value, f"sealed object {position} SHA-256")
        source = _regular_beneath(attempt_root, relative, f"sealed object {position}")
        observed = _sha256(source)
        if observed != expected:
            raise SealedObjectError(
                f"sealed object {position} digest mismatch: expected {expected}, got {observed}"
            )
        size = source.stat().st_size
        import_name = f"{position:04d}-{source.name}"
        objects.append(
            {
                "position": position,
                "attempt_relative_path": relative.as_posix(),
                "project_relative_path": source.relative_to(root).as_posix(),
                "import_name": import_name,
                "bytes": size,
                "sha256": observed,
                "executable_md5": _md5(source),
            }
        )
        total_bytes += size
    core = {
        "schema_version": INVENTORY_SCHEMA,
        "cell_seal_sha256": _sha256(seal_path),
        "object_count": object_count,
        "object_bytes": total_bytes,
        "objects": objects,
    }
    return {
        **core,
        "cell_seal": seal_relative,
        "attempt_root": attempt_relative,
        "inventory_sha256": _canonical_sha256(
            b"fidb-bsim-sealed-object-inventory\x00v1\x00", core
        ),
    }


def stage_sealed_objects(
    inventory: Mapping[str, Any],
    project_root: str | Path,
    destination: str | Path,
) -> dict[str, Any]:
    """Copy exact sealed bytes to a create-only import directory and rehash them."""

    if inventory.get("schema_version") != INVENTORY_SCHEMA:
        raise SealedObjectError("unsupported sealed-object inventory")
    root = Path(project_root).expanduser().resolve()
    target_root = Path(destination).expanduser().resolve()
    if target_root.exists() or target_root.is_symlink():
        raise SealedObjectError(f"staged input root already exists: {target_root}")
    target_root.mkdir(parents=True)
    staged: list[dict[str, Any]] = []
    try:
        for raw in inventory.get("objects", []):
            row = dict(_mapping(raw, "sealed object"))
            position = row.get("position")
            if (
                isinstance(position, bool)
                or not isinstance(position, int)
                or position < 1
            ):
                raise SealedObjectError("sealed object has an invalid position")
            source_relative = _safe_relative(
                row.get("project_relative_path"), f"sealed object {position} source"
            )
            source = _regular_beneath(
                root, source_relative, f"sealed object {position}"
            )
            before = source.stat()
            expected = _sha(row.get("sha256"), f"sealed object {position} SHA-256")
            name = row.get("import_name")
            if not isinstance(name, str) or Path(name).name != name or not name:
                raise SealedObjectError("sealed object has an unsafe import name")
            target = target_root / name
            with source.open("rb") as input_stream, target.open("xb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream, 1024 * 1024)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            after = source.stat()
            identity_fields = (
                "st_dev",
                "st_ino",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            if any(
                getattr(before, key) != getattr(after, key) for key in identity_fields
            ):
                raise SealedObjectError(
                    f"sealed object {position} changed while copied"
                )
            observed = _sha256(target)
            if observed != expected or target.stat().st_size != row.get("bytes"):
                raise SealedObjectError(
                    f"staged object {position} differs from its seal"
                )
            staged.append(
                {
                    "position": position,
                    "name": name,
                    "path": str(target),
                    "bytes": target.stat().st_size,
                    "sha256": observed,
                    "executable_md5": _md5(target),
                }
            )
    except Exception:
        # Failure evidence belongs in the surrounding attempt.  Only the
        # incomplete input copy is disposable and contains no unique data.
        shutil.rmtree(target_root, ignore_errors=True)
        raise
    core = {
        "schema_version": STAGED_INVENTORY_SCHEMA,
        "source_inventory_sha256": inventory.get("inventory_sha256"),
        "object_count": len(staged),
        "object_bytes": sum(int(row["bytes"]) for row in staged),
        "objects": staged,
    }
    return {
        **core,
        "inventory_sha256": _canonical_sha256(
            b"fidb-bsim-staged-object-inventory\x00v1\x00", core
        ),
    }


def reconcile_fresh_programs(
    sealed_inventory: Mapping[str, Any],
    program_inventory: Mapping[str, Any],
    *,
    language_id: str,
    compiler_spec_id: str,
) -> dict[str, Any]:
    """Require one unambiguous imported Program for every sealed object."""

    if sealed_inventory.get("schema_version") != INVENTORY_SCHEMA:
        raise SealedObjectError("unsupported sealed-object inventory")
    programs_raw = program_inventory.get("programs")
    if not isinstance(programs_raw, list):
        raise SealedObjectError("Program inventory has no Program list")
    programs = [dict(_mapping(row, "Program inventory row")) for row in programs_raw]
    expected_rows = [
        dict(_mapping(row, "sealed object"))
        for row in sealed_inventory.get("objects", [])
    ]
    if len(programs) != len(expected_rows):
        raise SealedObjectError(
            "fresh import Program count differs from the sealed object count"
        )
    by_name: dict[str, list[dict[str, Any]]] = {}
    for program in programs:
        name = program.get("name")
        if not isinstance(name, str) or not name:
            raise SealedObjectError("fresh Program has no name")
        by_name.setdefault(name, []).append(program)
    expected_names = {str(row["import_name"]) for row in expected_rows}
    if set(by_name) != expected_names or any(
        len(rows) != 1 for rows in by_name.values()
    ):
        raise SealedObjectError("fresh Program mapping is missing, extra, or ambiguous")
    mappings = []
    for row in expected_rows:
        program = by_name[str(row["import_name"])][0]
        expected = {
            "input_sha256": row["sha256"],
            "executable_md5": row["executable_md5"],
            "language_id": language_id,
            "compiler_spec_id": compiler_spec_id,
        }
        for key, value in expected.items():
            if program.get(key) != value:
                raise SealedObjectError(
                    f"fresh Program {row['import_name']} differs from sealed input: {key}"
                )
        mappings.append(
            {
                "position": row["position"],
                "import_name": row["import_name"],
                "domain_path": program.get("domain_path"),
                **expected,
            }
        )
    core = {
        "schema_version": PROGRAM_MAPPING_SCHEMA,
        "sealed_inventory_sha256": sealed_inventory.get("inventory_sha256"),
        "program_count": len(mappings),
        "language_id": language_id,
        "compiler_spec_id": compiler_spec_id,
        "programs": mappings,
    }
    return {
        **core,
        "mapping_sha256": _canonical_sha256(
            b"fidb-bsim-fresh-program-mapping\x00v1\x00", core
        ),
    }
