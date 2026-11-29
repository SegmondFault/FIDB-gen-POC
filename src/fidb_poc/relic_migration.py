"""Build unsigned RELIC manifests from one sealed FIDB-POC binary.

This is a migration bridge owned by FIDB-POC-unified. It deliberately does
not connect to RELIC, upload objects, or handle a private key. The analyst
signs its output locally with RELIC's client-side signer.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import tempfile
from typing import Any, Iterable, Mapping
import uuid


class RelicMigrationError(ValueError):
    """Raised when legacy evidence cannot be translated without guessing."""


_IDENTITY_NAMESPACE = uuid.UUID("9b8a337a-7c8c-4e70-a1c2-b655caa2a07f")


def _read_object(path: Path, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise RelicMigrationError(f"{label} must be a regular non-symlink file: {path}")
    return path.read_bytes()


def _digests(data: bytes) -> tuple[str, str]:
    return (
        hashlib.sha256(data).hexdigest(),
        hashlib.md5(data, usedforsecurity=False).hexdigest(),
    )


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise RelicMigrationError(f"{label} must be a JSON object")
    return value


def _text(mapping: Mapping[str, Any], key: str, label: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RelicMigrationError(f"{label}.{key} must be a non-empty string")
    return value


def _optional_text(mapping: Mapping[str, Any], key: str) -> str | None:
    value = mapping.get(key)
    return value if isinstance(value, str) and value.strip() else None


def _load_seal(path: Path) -> Mapping[str, Any]:
    seal = _mapping(json.loads(_read_object(path, "cell seal")), "cell seal")
    if seal.get("schema_version") != "fidb-cell-seal/v1":
        raise RelicMigrationError("unsupported cell-seal schema")
    return seal


def _load_functions(path: Path) -> list[Mapping[str, Any]]:
    functions: list[Mapping[str, Any]] = []
    for number, line in enumerate(
        _read_object(path, "function JSONL").decode("utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            row = _mapping(json.loads(line), f"function line {number}")
        except json.JSONDecodeError as error:
            raise RelicMigrationError(
                f"function line {number} is not valid JSON: {error}"
            ) from error
        functions.append(row)
    if not functions:
        raise RelicMigrationError("function JSONL contains no records")
    return functions


def _select_functions(
    rows: list[Mapping[str, Any]],
    binary_path: Path,
    binary_sha256: str,
    domain_path: str | None,
) -> tuple[str, list[Mapping[str, Any]]]:
    diagnostic = all("entry_point" in row and "source_sha256" in row for row in rows)
    ledger = all("domain_path" in row and "name" in row for row in rows)
    if diagnostic:
        if domain_path is not None:
            raise RelicMigrationError(
                "--domain-path is not used by diagnostic function JSONL"
            )
        for index, row in enumerate(rows, start=1):
            if _text(row, "source_sha256", f"function {index}") != binary_sha256:
                raise RelicMigrationError(
                    f"function {index} does not bind to the selected binary SHA-256"
                )
        return "diagnostic", rows
    if not ledger:
        raise RelicMigrationError(
            "function JSONL must be one consistent diagnostic or FID signature-ledger format"
        )

    selected_domain = domain_path
    if selected_domain is None:
        candidates = {
            _text(row, "domain_path", "function")
            for row in rows
            if PurePosixPath(_text(row, "domain_path", "function")).name
            == binary_path.name
        }
        if len(candidates) != 1:
            raise RelicMigrationError(
                "function ledger does not identify exactly one program for the binary name; "
                "supply --domain-path"
            )
        selected_domain = candidates.pop()
    selected = [
        row for row in rows if _text(row, "domain_path", "function") == selected_domain
    ]
    if not selected:
        raise RelicMigrationError(
            f"no function rows match domain_path {selected_domain!r}"
        )
    return "ledger", selected


def _uuid(kind: str, *parts: str) -> str:
    return str(uuid.uuid5(_IDENTITY_NAMESPACE, "\0".join((kind, *parts))))


def _address_decimal(value: str, label: str) -> str:
    token = value.rsplit(":", maxsplit=1)[-1]
    try:
        return str(int(token, 16))
    except ValueError as error:
        raise RelicMigrationError(
            f"{label} is not a hexadecimal address: {value}"
        ) from error


def _utc_timestamp(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise RelicMigrationError(f"invalid seal timestamp: {value}") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise RelicMigrationError("seal timestamp must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _bit_width(architecture: str, language_id: str) -> int | None:
    components = language_id.split(":")
    if len(components) >= 3 and components[2].isdigit():
        return int(components[2])
    normalized = architecture.lower().replace("-", "_")
    if normalized in {"x86_64", "aarch64", "arm64", "ppc64", "mips64"}:
        return 64
    if normalized in {"x86", "i386", "i686", "arm", "arm32", "ppc", "mips"}:
        return 32
    return None


def _endianness(language_id: str) -> str | None:
    if ":LE:" in language_id:
        return "little"
    if ":BE:" in language_id:
        return "big"
    return None


def build_relic_manifest(
    *,
    cell_seal: Path,
    binary_path: Path,
    function_jsonl: Path,
    fidbf_path: Path,
    analyst_user_id: uuid.UUID,
    storage_path: str,
    ecological: bool | None = False,
    domain_path: str | None = None,
) -> dict[str, Any]:
    """Translate one exact binary/FIDBF/function set into an unsigned manifest."""

    if not storage_path.strip():
        raise RelicMigrationError("storage_path must not be empty")
    seal = _load_seal(cell_seal)
    cell = _mapping(seal.get("cell"), "cell seal.cell")
    pins = _mapping(seal.get("pins"), "cell seal.pins")
    recipe = _mapping(pins.get("recipe"), "cell seal.pins.recipe")
    target = _mapping(pins.get("target"), "cell seal.pins.target")
    toolchain = _mapping(pins.get("toolchain"), "cell seal.pins.toolchain")
    analysis = _mapping(pins.get("analysis"), "cell seal.pins.analysis")
    timing = _mapping(seal.get("timing"), "cell seal.timing")
    summary = _mapping(timing.get("summary"), "cell seal.timing.summary")

    cell_id = _text(cell, "id", "cell seal.cell")
    binary_data = _read_object(binary_path, "binary")
    fidbf_data = _read_object(fidbf_path, "FIDBF")
    binary_sha256, binary_md5 = _digests(binary_data)
    fidbf_sha256, fidbf_md5 = _digests(fidbf_data)
    function_format, functions = _select_functions(
        _load_functions(function_jsonl),
        binary_path,
        binary_sha256,
        domain_path,
    )

    language_id = _text(analysis, "ghidra_language", "cell seal.pins.analysis")
    architecture = _text(target, "architecture", "cell seal.pins.target")
    source_id = _uuid("source", cell_id)
    batch_id = _uuid("batch", cell_id, binary_sha256)
    binary_id = _uuid("binary", binary_sha256)
    fidbf_id = _uuid("fidbf", binary_id, fidbf_sha256)

    translated_functions: list[dict[str, Any]] = []
    seen: set[str] = set()
    identity_counts: dict[tuple[object, ...], int] = {}
    ordered_functions = sorted(
        functions,
        key=lambda row: (
            str(row.get("entry_point", "")),
            str(row.get("domain_path", "")),
            str(row.get("full_hash", "")),
            str(row.get("specific_hash", "")),
            str(row.get("function_name", row.get("name", ""))),
            str(row.get("code_unit_size", "")),
        ),
    )
    for index, row in enumerate(ordered_functions, start=1):
        if (
            function_format == "ledger"
            and _text(row, "language", f"function {index}") != language_id
        ):
            raise RelicMigrationError(
                f"function {index} language does not match the sealed Ghidra language"
            )
        entry_point = (
            _text(row, "entry_point", f"function {index}")
            if function_format == "diagnostic"
            else None
        )
        full_hash = _text(row, "full_hash", f"function {index}").lower()
        specific_hash = _text(row, "specific_hash", f"function {index}").lower()
        if any(
            len(value) != 16
            or any(character not in "0123456789abcdef" for character in value)
            for value in (full_hash, specific_hash)
        ):
            raise RelicMigrationError(
                f"function {index} hashes must each be 16 hexadecimal characters"
            )
        name_field = "function_name" if function_format == "diagnostic" else "name"
        name = _text(row, name_field, f"function {index}")
        size = row.get("code_unit_size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise RelicMigrationError(
                f"function {index}.code_unit_size must be non-negative"
            )
        domain = _optional_text(row, "domain_path")
        identity_parts = (entry_point, domain, full_hash, specific_hash, name, size)
        occurrence = identity_counts.get(identity_parts, 0)
        identity_counts[identity_parts] = occurrence + 1
        identity = _uuid(
            "function",
            binary_id,
            entry_point or "",
            domain or "",
            full_hash,
            specific_hash,
            name,
            str(size),
            str(occurrence),
        )
        if identity in seen:
            raise RelicMigrationError(
                f"function {index} duplicates an earlier function"
            )
        seen.add(identity)
        translated_functions.append(
            {
                "function_id": identity,
                "name": name,
                "full_hash": full_hash,
                "specific_hash": specific_hash,
                "file_offset": None,
                "virtual_address": (
                    _address_decimal(entry_point, f"function {index}")
                    if entry_point is not None
                    else None
                ),
                "size_bytes": size,
                "section_name": None,
                "symbol_name": name,
                "mangled_name": None,
                "demangled_name": None,
                "is_import": False,
                "is_export": False,
                "is_thunk": False,
            }
        )
    translated_functions.sort(key=lambda row: row["function_id"])

    compiler_id = _optional_text(toolchain, "compiler_id")
    snapshot = _text(recipe, "version", "cell seal.pins.recipe")
    return {
        "analyst_user_id": str(analyst_user_id),
        "source": {
            "source_id": source_id,
            "name": f"{_text(recipe, 'name', 'cell seal.pins.recipe')} {snapshot}",
            "source_type": "FIDBF",
            "reference": _optional_text(recipe, "url"),
            "snapshot_version": snapshot,
            "retrieved_at": _utc_timestamp(
                _text(summary, "measurement_started_at", "cell seal.timing.summary")
            ),
            "is_ecological": ecological,
        },
        "batch": {"batch_id": batch_id},
        "binary": {
            "binary_id": binary_id,
            "content_sha256": binary_sha256,
            "content_md5": binary_md5,
            "size_bytes": len(binary_data),
            "original_filename": binary_path.name,
            "format": _optional_text(target, "binary_format"),
            "architecture": architecture,
            "bit_width": _bit_width(architecture, language_id),
            "endianness": _endianness(language_id),
            "platform": _optional_text(target, "os"),
            "abi": None,
            "object_type": "relocatable" if binary_path.suffix == ".o" else None,
            "entry_point": None,
            "image_base": None,
            "build_id": None,
            "is_stripped": None,
            "compiler": compiler_id,
            "version": snapshot,
        },
        "fidbf": {
            "fidbf_id": fidbf_id,
            "storage_path": storage_path,
            "sha256": fidbf_sha256,
            "md5": fidbf_md5,
        },
        "functions": translated_functions,
    }


def _semicolon_values(value: object, label: str) -> list[str]:
    if not isinstance(value, str):
        raise RelicMigrationError(f"{label} must be a semicolon-separated string")
    values = [part.strip() for part in value.split(";") if part.strip()]
    if not values:
        raise RelicMigrationError(f"{label} must not be empty")
    return values


def _sha256_text(value: str, label: str) -> str:
    lowered = value.lower()
    if len(lowered) != 64 or any(character not in "0123456789abcdef" for character in lowered):
        raise RelicMigrationError(f"{label} must be 64 hexadecimal characters")
    return lowered


def _fid_hash(value: str, label: str) -> str:
    lowered = value.lower()
    if len(lowered) != 16 or any(character not in "0123456789abcdef" for character in lowered):
        raise RelicMigrationError(f"{label} must be 16 hexadecimal characters")
    return lowered


def build_aggregate_relic_manifest(
    *,
    cell_seal: Path,
    function_jsonl: Path,
    fidbf_path: Path,
    analyst_user_id: uuid.UUID,
    storage_path: str,
    ecological: bool | None = False,
) -> dict[str, Any]:
    """Translate a sealed multi-program FIDBF without inventing missing bytes.

    The cell seal commits the ordered member paths and their SHA-256 digests.
    Historical exports do not retain each object file, so MD5 and byte size are
    deliberately ``null`` rather than guessed.  Every function is bound to the
    binary membership identified by its exact Ghidra ``domain_path``.
    """

    if not storage_path.strip():
        raise RelicMigrationError("storage_path must not be empty")
    seal = _load_seal(cell_seal)
    cell = _mapping(seal.get("cell"), "cell seal.cell")
    pins = _mapping(seal.get("pins"), "cell seal.pins")
    recipe = _mapping(pins.get("recipe"), "cell seal.pins.recipe")
    target = _mapping(pins.get("target"), "cell seal.pins.target")
    toolchain = _mapping(pins.get("toolchain"), "cell seal.pins.toolchain")
    analysis = _mapping(pins.get("analysis"), "cell seal.pins.analysis")
    timing = _mapping(seal.get("timing"), "cell seal.timing")
    summary = _mapping(timing.get("summary"), "cell seal.timing.summary")
    evidence = _mapping(seal.get("evidence"), "cell seal.evidence")
    artifacts = _mapping(seal.get("artifacts"), "cell seal.artifacts")
    sealed_fidbf = _mapping(artifacts.get("fidbf"), "cell seal.artifacts.fidbf")

    cell_id = _text(cell, "id", "cell seal.cell")
    fidbf_data = _read_object(fidbf_path, "FIDBF")
    fidbf_sha256, fidbf_md5 = _digests(fidbf_data)
    expected_fidbf_sha256 = _sha256_text(
        _text(sealed_fidbf, "sha256", "cell seal.artifacts.fidbf"),
        "cell seal.artifacts.fidbf.sha256",
    )
    if fidbf_sha256 != expected_fidbf_sha256:
        raise RelicMigrationError("FIDBF bytes do not match the cell-seal SHA-256")

    paths = _semicolon_values(
        evidence.get("analysis_artifact_path"),
        "cell seal.evidence.analysis_artifact_path",
    )
    hashes = [
        _sha256_text(value, "cell seal.evidence.analysis_artifact_sha256")
        for value in _semicolon_values(
            evidence.get("analysis_artifact_sha256"),
            "cell seal.evidence.analysis_artifact_sha256",
        )
    ]
    object_count = evidence.get("object_count")
    if len(paths) != len(hashes) or object_count != len(paths):
        raise RelicMigrationError(
            "sealed object paths, hashes and object_count must describe the same members"
        )

    language_id = _text(analysis, "ghidra_language", "cell seal.pins.analysis")
    architecture = _text(target, "architecture", "cell seal.pins.target")
    snapshot = _text(recipe, "version", "cell seal.pins.recipe")
    compiler_id = _optional_text(toolchain, "compiler_id")
    source_id = _uuid("source", cell_id)
    batch_id = _uuid("aggregate-batch", cell_id, fidbf_sha256)
    fidbf_id = _uuid("aggregate-fidbf", cell_id, fidbf_sha256)

    binaries: list[dict[str, Any]] = []
    memberships: list[dict[str, Any]] = []
    binary_by_domain: dict[str, str] = {}
    for ordinal, (artifact_path, content_sha256) in enumerate(zip(paths, hashes, strict=True)):
        filename = PurePosixPath(artifact_path).name
        domain_path = f"/{ordinal + 1:04d}-{filename}"
        binary_id = _uuid(
            "aggregate-binary-member", cell_id, str(ordinal), domain_path, content_sha256
        )
        binary_by_domain[domain_path] = binary_id
        binaries.append(
            {
                "binary_id": binary_id,
                "content_sha256": content_sha256,
                "content_md5": None,
                "size_bytes": None,
                "original_filename": filename,
                "format": _optional_text(target, "binary_format"),
                "architecture": architecture,
                "bit_width": _bit_width(architecture, language_id),
                "endianness": _endianness(language_id),
                "platform": _optional_text(target, "os"),
                "abi": None,
                "object_type": "relocatable" if filename.endswith(".o") else None,
                "entry_point": None,
                "image_base": None,
                "build_id": None,
                "is_stripped": None,
                "compiler": compiler_id,
                "version": snapshot,
            }
        )
        memberships.append(
            {"binary_id": binary_id, "domain_path": domain_path, "ordinal": ordinal}
        )

    rows = _load_functions(function_jsonl)
    if not all("domain_path" in row and "name" in row for row in rows):
        raise RelicMigrationError(
            "aggregate function JSONL must use the FID signature-ledger format"
        )
    translated_functions: list[dict[str, Any]] = []
    identity_counts: dict[tuple[object, ...], int] = {}
    for index, row in enumerate(
        sorted(
            rows,
            key=lambda value: (
                str(value.get("domain_path", "")),
                str(value.get("full_hash", "")),
                str(value.get("specific_hash", "")),
                str(value.get("name", "")),
                str(value.get("code_unit_size", "")),
            ),
        ),
        start=1,
    ):
        domain_path = _text(row, "domain_path", f"function {index}")
        binary_id = binary_by_domain.get(domain_path)
        if binary_id is None:
            raise RelicMigrationError(
                f"function {index} references unsealed domain_path {domain_path!r}"
            )
        if _text(row, "language", f"function {index}") != language_id:
            raise RelicMigrationError(
                f"function {index} language does not match the sealed Ghidra language"
            )
        full_hash = _fid_hash(
            _text(row, "full_hash", f"function {index}"),
            f"function {index}.full_hash",
        )
        specific_hash = _fid_hash(
            _text(row, "specific_hash", f"function {index}"),
            f"function {index}.specific_hash",
        )
        name = _text(row, "name", f"function {index}")
        size = row.get("code_unit_size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise RelicMigrationError(
                f"function {index}.code_unit_size must be non-negative"
            )
        identity_parts = (binary_id, domain_path, full_hash, specific_hash, name, size)
        occurrence = identity_counts.get(identity_parts, 0)
        identity_counts[identity_parts] = occurrence + 1
        translated_functions.append(
            {
                "function_id": _uuid(
                    "aggregate-function",
                    binary_id,
                    domain_path,
                    full_hash,
                    specific_hash,
                    name,
                    str(size),
                    str(occurrence),
                ),
                "binary_id": binary_id,
                "name": name,
                "full_hash": full_hash,
                "specific_hash": specific_hash,
                "file_offset": None,
                "virtual_address": None,
                "size_bytes": size,
                "section_name": None,
                "symbol_name": name,
                "mangled_name": None,
                "demangled_name": None,
                "is_import": False,
                "is_export": False,
                "is_thunk": False,
            }
        )
    translated_functions.sort(key=lambda row: row["function_id"])

    return {
        "analyst_user_id": str(analyst_user_id),
        "source": {
            "source_id": source_id,
            "name": f"{_text(recipe, 'name', 'cell seal.pins.recipe')} {snapshot}",
            "source_type": "FIDBF",
            "reference": _optional_text(recipe, "url"),
            "snapshot_version": snapshot,
            "retrieved_at": _utc_timestamp(
                _text(summary, "measurement_started_at", "cell seal.timing.summary")
            ),
            "is_ecological": ecological,
        },
        "batch": {"batch_id": batch_id},
        "binaries": binaries,
        "memberships": memberships,
        "fidbf": {
            "fidbf_id": fidbf_id,
            "storage_path": storage_path,
            "sha256": fidbf_sha256,
            "md5": fidbf_md5,
        },
        "functions": translated_functions,
    }


def _write_atomic(path: Path, document: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _ecological(value: str) -> bool | None:
    return {"true": True, "false": False, "unknown": None}[value]


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build an unsigned RELIC manifest from sealed FIDB-POC evidence"
    )
    parser.add_argument("--cell-seal", type=Path, required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument(
        "--aggregate",
        action="store_true",
        help="translate every sealed FIDBF member from the cell seal",
    )
    parser.add_argument("--functions", type=Path, required=True)
    parser.add_argument("--fidbf", type=Path, required=True)
    parser.add_argument("--analyst-user-id", type=uuid.UUID, required=True)
    parser.add_argument("--storage-path", required=True)
    parser.add_argument(
        "--domain-path",
        help="exact Ghidra program path when a FID signature ledger is ambiguous",
    )
    parser.add_argument(
        "--ecological",
        choices=("true", "false", "unknown"),
        default="false",
    )
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        if arguments.aggregate:
            if arguments.binary is not None or arguments.domain_path is not None:
                raise RelicMigrationError(
                    "--aggregate cannot be combined with --binary or --domain-path"
                )
            manifest = build_aggregate_relic_manifest(
                cell_seal=arguments.cell_seal,
                function_jsonl=arguments.functions,
                fidbf_path=arguments.fidbf,
                analyst_user_id=arguments.analyst_user_id,
                storage_path=arguments.storage_path,
                ecological=_ecological(arguments.ecological),
            )
        else:
            if arguments.binary is None:
                raise RelicMigrationError("legacy translation requires --binary")
            manifest = build_relic_manifest(
                cell_seal=arguments.cell_seal,
                binary_path=arguments.binary,
                function_jsonl=arguments.functions,
                fidbf_path=arguments.fidbf,
                analyst_user_id=arguments.analyst_user_id,
                storage_path=arguments.storage_path,
                ecological=_ecological(arguments.ecological),
                domain_path=arguments.domain_path,
            )
        _write_atomic(arguments.output, manifest)
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, RelicMigrationError) as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
