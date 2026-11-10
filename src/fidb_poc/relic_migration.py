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
    parser.add_argument("--binary", type=Path, required=True)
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
