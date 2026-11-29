"""Strict, portable evidence handling for Ghidra BSim signature exports.

The official BSim XML is the retained payload.  This module does not replace
Ghidra's vector construction or scoring.  It validates and projects that XML
into a deterministic semantic core, reconciles it with a separately collected
Program/function inventory, and packages content without source-cell-specific
provenance so identical payloads can share one CAS object.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile
from typing import Iterator, Mapping, Sequence
from xml.etree import ElementTree

from .bsim_runtime import (
    BSimRuntimeError,
    GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
    regular_tree_manifest_payload,
    resolve_executable,
    zstd_version,
)

SEMANTIC_SCHEMA = "fidb-bsim-semantic-core/v2"
SEMANTIC_SUMMARY_SCHEMA = "fidb-bsim-semantic-summary/v2"
INVENTORY_SCHEMA = "fidb-bsim-program-inventory/v1"
RECONCILIATION_SCHEMA = "fidb-bsim-program-function-reconciliation/v2"
BUNDLE_SCHEMA = "fidb-bsim-signature-bundle/v1"
CONTENT_MANIFEST_SCHEMA = "fidb-bsim-content-manifest/v1"
PROJECT_TREE_SCHEMA = "fidb-bsim-project-tree-sha256/v1"
RUNTIME_MANIFEST_SCHEMA = "fidb-ghidra-regular-file-sha256sum-manifest/v1"
VECTOR_INDEX_SCHEMA = "fidb-bsim-vector-index/v1"
VECTOR_INDEX_MAGIC = b"FIDBBSIMVECIDX1\x00"
VECTOR_INDEX_RECORD_BYTES = 40

_HEX = frozenset("0123456789abcdef")
_PRIMARY_EXE_CHILDREN = {
    "md5",
    "name",
    "arch",
    "compiler",
    "date",
    "repository",
    "path",
    "category",
}
_CALL_CHILDREN = {"md5", "name", "arch", "compiler"}
_INELIGIBLE_REASONS = {
    "thunk",
    "entrypoint-not-instruction",
    "computed-jump-entrypoint",
}


class BSimEvidenceError(ValueError):
    """The candidate evidence is malformed, incomplete, or inconsistent."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_identity(path: Path) -> dict[str, object]:
    return {
        "path": str(path),
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def _canonical_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _semantic_digest(domain: bytes, value: object) -> str:
    digest = hashlib.sha256()
    digest.update(domain)
    digest.update(b"\x00")
    digest.update(_canonical_json_bytes(value))
    return digest.hexdigest()


def _require_exact_attributes(
    element: ElementTree.Element,
    allowed: set[str],
    context: str,
) -> None:
    unknown = sorted(set(element.attrib) - allowed)
    if unknown:
        raise BSimEvidenceError(f"{context} has unsupported attributes: {unknown}")


def _one_child(
    parent: ElementTree.Element,
    tag: str,
    *,
    required: bool = True,
) -> ElementTree.Element | None:
    children = parent.findall(tag)
    if len(children) > 1 or (required and len(children) != 1):
        raise BSimEvidenceError(
            f"expected {'one' if required else 'at most one'} <{tag}> below "
            f"<{parent.tag}>, found {len(children)}"
        )
    return children[0] if children else None


def _text(
    element: ElementTree.Element | None,
    context: str,
    *,
    allow_empty: bool = False,
) -> str:
    if element is None or element.text is None:
        if allow_empty and element is not None:
            return ""
        raise BSimEvidenceError(f"missing text for {context}")
    value = element.text
    if not value and not allow_empty:
        raise BSimEvidenceError(f"empty text for {context}")
    return value


def _parse_unsigned(value: str, bits: int, context: str) -> int:
    try:
        result = int(value, 0)
    except (TypeError, ValueError) as error:
        raise BSimEvidenceError(f"invalid integer for {context}: {value!r}") from error
    if result < 0 or result >= 1 << bits:
        raise BSimEvidenceError(f"out-of-range {bits}-bit integer for {context}")
    return result


def _require_lower_hex(value: str, width: int, context: str) -> str:
    if len(value) != width or any(character not in _HEX for character in value):
        raise BSimEvidenceError(
            f"{context} must be exactly {width} lowercase hexadecimal characters"
        )
    return value


def _crc32_table() -> tuple[int, ...]:
    table = []
    for initial in range(256):
        value = initial
        for _ in range(8):
            value = (value >> 1) ^ (0xEDB88320 if value & 1 else 0)
        table.append(value & 0xFFFFFFFF)
    return tuple(table)


_CRC32_TABLE = _crc32_table()


def _hash_one_byte(register: int, value: int) -> int:
    return (_CRC32_TABLE[(register ^ value) & 0xFF] ^ (register >> 8)) & 0xFFFFFFFF


def bsim_vector_hash64(entries: Sequence[tuple[int, int]]) -> int:
    """Reproduce ``LSHCosineVector.calcUniqueHash`` for collision preflight."""

    register1 = 0x12CF93AB
    register2 = 0xEE39B2D6
    for feature_hash, term_frequency in entries:
        if not 0 <= feature_hash <= 0xFFFFFFFF:
            raise BSimEvidenceError("feature hash is outside uint32")
        if not 1 <= term_frequency <= 64:
            raise BSimEvidenceError("term frequency is outside 1..64")
        previous1 = register1
        register1 = _hash_one_byte(register1, term_frequency)
        register1 = _hash_one_byte(register1, feature_hash)
        register1 = _hash_one_byte(register1, register2 >> 24)
        register2 = _hash_one_byte(register2, previous1 >> 24)
        register2 = _hash_one_byte(register2, feature_hash >> 8)
        register2 = _hash_one_byte(register2, feature_hash >> 16)
        register2 = _hash_one_byte(register2, feature_hash >> 24)
    return ((register1 & 0xFFFFFFFF) << 32) | (register2 & 0xFFFFFFFF)


def vector_sha256(entries: Sequence[tuple[int, int]]) -> str:
    digest = hashlib.sha256()
    digest.update(b"fidb-bsim-full-vector\x00v1\x00")
    digest.update(len(entries).to_bytes(8, "big"))
    for feature_hash, term_frequency in entries:
        digest.update(feature_hash.to_bytes(4, "big"))
        digest.update(term_frequency.to_bytes(1, "big"))
    return digest.hexdigest()


def _parse_vector(element: ElementTree.Element, context: str) -> dict[str, object]:
    _require_exact_attributes(element, set(), f"{context} lshcosine")
    if any(child.tag != "hash" for child in element):
        raise BSimEvidenceError(f"{context} vector contains a non-hash element")
    entries = []
    for hash_element in element:
        _require_exact_attributes(hash_element, {"tf"}, f"{context} hash")
        feature_hash = _parse_unsigned(
            _text(hash_element, f"{context} feature hash"),
            32,
            f"{context} feature hash",
        )
        term_frequency = _parse_unsigned(
            hash_element.attrib.get("tf", "1"),
            16,
            f"{context} term frequency",
        )
        if not 1 <= term_frequency <= 64:
            raise BSimEvidenceError(f"{context} term frequency is outside 1..64")
        entries.append((feature_hash, term_frequency))
    if not entries:
        raise BSimEvidenceError(f"{context} contains an empty vector")
    entries.sort()
    if len({feature_hash for feature_hash, _ in entries}) != len(entries):
        raise BSimEvidenceError(f"{context} contains duplicate feature hashes")
    return {
        "entries": [
            {"feature_hash": f"{feature_hash:08x}", "term_frequency": frequency}
            for feature_hash, frequency in entries
        ],
        "feature_count": len(entries),
        "term_count": sum(frequency for _, frequency in entries),
        "vector_sha256": vector_sha256(entries),
        "vector_hash64": f"{bsim_vector_hash64(entries):016x}",
    }


def _parse_call(element: ElementTree.Element, context: str) -> dict[str, object]:
    _require_exact_attributes(element, {"dest", "addr", "local"}, context)
    destination = element.attrib.get("dest")
    if not destination:
        raise BSimEvidenceError(f"{context} lacks a destination")
    if any(child.tag not in _CALL_CHILDREN for child in element):
        raise BSimEvidenceError(f"{context} contains unsupported child metadata")
    for tag in _CALL_CHILDREN:
        if len(element.findall(tag)) > 1:
            raise BSimEvidenceError(f"{context} repeats <{tag}>")
    result: dict[str, object] = {"destination": destination}
    if "addr" in element.attrib:
        result["address"] = (
            f"{_parse_unsigned(element.attrib['addr'], 64, context):016x}"
        )
    if "local" in element.attrib:
        result["local_hash"] = (
            f"{_parse_unsigned(element.attrib['local'], 32, context):08x}"
        )
    for tag in ("md5", "name", "arch", "compiler"):
        child = _one_child(element, tag, required=False)
        if child is None:
            continue
        _require_exact_attributes(child, set(), f"{context} {tag}")
        value = _text(
            child,
            f"{context} {tag}",
            allow_empty=tag == "compiler",
        )
        if tag == "md5":
            value = _require_lower_hex(value, 32, f"{context} md5")
        result[{"md5": "executable_md5"}.get(tag, tag)] = value
    return result


def _parse_primary_executable(element: ElementTree.Element) -> dict[str, object]:
    _require_exact_attributes(element, {"library"}, "executable")
    if element.attrib.get("library") not in {None, "false"}:
        raise BSimEvidenceError("primary executable is marked as a library")
    if any(child.tag not in _PRIMARY_EXE_CHILDREN for child in element):
        raise BSimEvidenceError("primary executable contains unsupported metadata")
    for tag in ("md5", "name", "arch", "compiler", "date", "repository", "path"):
        if len(element.findall(tag)) > 1:
            raise BSimEvidenceError(f"primary executable repeats <{tag}>")
    md5 = _require_lower_hex(
        _text(_one_child(element, "md5"), "executable md5"),
        32,
        "executable md5",
    )
    name = _text(_one_child(element, "name"), "executable name")
    arch = _text(_one_child(element, "arch"), "executable architecture")
    compiler = _text(
        _one_child(element, "compiler"),
        "compiler",
        allow_empty=True,
    )
    date = _one_child(element, "date")
    assert date is not None
    _require_exact_attributes(date, {"millis"}, "executable date")
    _parse_unsigned(_text(date, "executable date"), 64, "executable date")
    millis = _parse_unsigned(date.attrib.get("millis", "0"), 16, "date millis")
    if millis > 1000:
        raise BSimEvidenceError("date milliseconds exceed Ghidra's accepted range")
    categories = []
    for category in element.findall("category"):
        _require_exact_attributes(category, {"type"}, "executable category")
        category_type = category.attrib.get("type")
        if not category_type:
            raise BSimEvidenceError("executable category lacks a type")
        categories.append(
            {
                "type": category_type,
                "value": _text(category, "executable category"),
            }
        )
    categories.sort(key=lambda row: (str(row["type"]), str(row["value"])))
    return {
        "executable_md5": md5,
        "name": name,
        "language_id": arch,
        "compiler_spec_id": compiler,
        "categories": categories,
    }


def _parse_function(
    element: ElementTree.Element, program_name: str
) -> tuple[str, dict[str, object]]:
    _require_exact_attributes(element, {"name", "addr", "sigdup"}, "function")
    name = element.attrib.get("name")
    address_text = element.attrib.get("addr")
    if not name or address_text is None:
        raise BSimEvidenceError(f"function in {program_name} lacks name or address")
    address = _parse_unsigned(address_text, 64, f"function {name} address")
    if "sigdup" in element.attrib:
        _parse_unsigned(element.attrib["sigdup"], 32, f"function {name} sigdup")
    allowed = {"lshcosine", "call", "flags"}
    if any(child.tag not in allowed for child in element):
        raise BSimEvidenceError(f"function {name} contains unsupported children")
    vector_element = _one_child(element, "lshcosine", required=False)
    flags_element = _one_child(element, "flags", required=False)
    flags = 0
    if flags_element is not None:
        _require_exact_attributes(flags_element, set(), f"function {name} flags")
        flags = _parse_unsigned(
            _text(flags_element, f"function {name} flags"),
            32,
            f"function {name} flags",
        )
    calls = [
        _parse_call(call, f"function {name} call") for call in element.findall("call")
    ]
    calls.sort(key=lambda row: _canonical_json_bytes(row))
    common = {
        "name": name,
        "address": f"{address:016x}",
        "flags": f"{flags:08x}",
        "calls": calls,
    }
    if vector_element is None:
        return "omitted", common
    return "vectorized", {
        **common,
        "vector": _parse_vector(vector_element, f"function {name}"),
    }


def parse_signature_xml(
    path: Path,
    *,
    expected_layout: int | None = None,
    expected_major: int | None = None,
    expected_minor: int | None = None,
    expected_settings: str | None = None,
) -> dict[str, object]:
    """Validate one official ``sigs_<md5>`` file and return its semantic core."""

    if not path.is_file() or path.is_symlink():
        raise BSimEvidenceError(f"signature XML is unavailable or unsafe: {path}")
    raw = path.read_bytes()
    upper_prefix = raw[:4096].upper()
    if b"<!DOCTYPE" in upper_prefix or b"<!ENTITY" in upper_prefix:
        raise BSimEvidenceError(
            "signature XML may not contain a DTD or entity declaration"
        )
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as error:
        raise BSimEvidenceError(f"invalid signature XML {path}: {error}") from error
    if root.tag != "description":
        raise BSimEvidenceError("signature XML root must be <description>")
    _require_exact_attributes(
        root, {"layout_version", "major", "minor", "settings"}, "description"
    )
    required_root = {"layout_version", "major", "minor", "settings"}
    if set(root.attrib) != required_root:
        raise BSimEvidenceError(
            "signature description lacks required version attributes"
        )
    layout = _parse_unsigned(root.attrib["layout_version"], 16, "layout version")
    major = _parse_unsigned(root.attrib["major"], 16, "signature major")
    minor = _parse_unsigned(root.attrib["minor"], 16, "signature minor")
    settings_value = _parse_unsigned(root.attrib["settings"], 32, "signature settings")
    settings = f"0x{settings_value:x}"
    for actual, expected, name in (
        (layout, expected_layout, "layout"),
        (major, expected_major, "major"),
        (minor, expected_minor, "minor"),
        (settings, expected_settings, "settings"),
    ):
        if expected is not None and actual != expected:
            raise BSimEvidenceError(
                f"signature {name} mismatch: expected {expected!r}, found {actual!r}"
            )
    if any(child.tag != "execlist" for child in root):
        raise BSimEvidenceError("description contains a non-execlist child")

    primary_lists = []
    for executable_list in root.findall("execlist"):
        _require_exact_attributes(executable_list, set(), "execlist")
        executable = _one_child(executable_list, "exe")
        assert executable is not None
        if executable_list[0] is not executable:
            raise BSimEvidenceError("exe must be the first child of execlist")
        if executable.attrib.get("library") not in {None, "false", "true"}:
            raise BSimEvidenceError("invalid executable library attribute")
        if executable.attrib.get("library") != "true":
            primary_lists.append(executable_list)
    if len(primary_lists) != 1:
        raise BSimEvidenceError(
            f"expected exactly one primary executable, found {len(primary_lists)}"
        )
    executable_list = primary_lists[0]
    executable = executable_list[0]
    program = _parse_primary_executable(executable)
    expected_filename = f"sigs_{program['executable_md5']}"
    if path.name != expected_filename:
        raise BSimEvidenceError(
            f"signature filename mismatch: expected {expected_filename}, found {path.name}"
        )
    functions = []
    omitted_functions = []
    for child in executable_list[1:]:
        if child.tag != "fdesc":
            raise BSimEvidenceError("primary execlist contains a non-function child")
        disposition, function = _parse_function(child, str(program["name"]))
        if disposition == "vectorized":
            functions.append(function)
        else:
            omitted_functions.append(function)
    if not functions and not omitted_functions:
        raise BSimEvidenceError("signature file contains no primary functions")
    functions.sort(key=lambda row: (str(row["address"]), str(row["name"])))
    omitted_functions.sort(key=lambda row: (str(row["address"]), str(row["name"])))
    keys = [(row["name"], row["address"]) for row in [*functions, *omitted_functions]]
    if len(set(keys)) != len(keys):
        raise BSimEvidenceError("signature file contains duplicate function identities")
    semantic = {
        "schema_version": SEMANTIC_SCHEMA,
        "signature_version": {
            "layout": layout,
            "major": major,
            "minor": minor,
            "settings": settings,
        },
        "executable": program,
        "functions": functions,
        "omitted_functions": omitted_functions,
    }
    semantic_sha256 = _semantic_digest(b"fidb-bsim-program-semantic", semantic)
    return {
        "xml": {
            "member": path.name,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
        "semantic": semantic,
        "semantic_sha256": semantic_sha256,
        "functions_emitted": len(functions),
        "functions_omitted": len(omitted_functions),
        "functions_flagged": sum(
            row["flags"] != "00000000" for row in [*functions, *omitted_functions]
        ),
        "callgraph_edges": sum(
            len(row["calls"]) for row in [*functions, *omitted_functions]
        ),
        "feature_entries": sum(
            int(row["vector"]["feature_count"]) for row in functions
        ),
    }


def profile_signature_directory(
    directory: Path,
    *,
    expected_layout: int | None = None,
    expected_major: int | None = None,
    expected_minor: int | None = None,
    expected_settings: str | None = None,
) -> dict[str, object]:
    """Normalize every official XML member and preflight vector-hash collisions."""

    if not directory.is_dir() or directory.is_symlink():
        raise BSimEvidenceError(f"signature directory is unavailable: {directory}")
    candidates = sorted(directory.iterdir(), key=lambda item: item.name.encode("utf-8"))
    if any(
        not item.is_file() or item.is_symlink() or not item.name.startswith("sigs_")
        for item in candidates
    ):
        raise BSimEvidenceError("signature directory contains an unexpected entry")
    programs = [
        parse_signature_xml(
            path,
            expected_layout=expected_layout,
            expected_major=expected_major,
            expected_minor=expected_minor,
            expected_settings=expected_settings,
        )
        for path in candidates
    ]
    programs.sort(key=lambda row: str(row["semantic"]["executable"]["executable_md5"]))
    md5_values = [
        str(row["semantic"]["executable"]["executable_md5"]) for row in programs
    ]
    if len(set(md5_values)) != len(md5_values):
        raise BSimEvidenceError("signature directory repeats an executable MD5")

    vector_by_hash64: dict[str, set[str]] = defaultdict(set)
    occurrence_count = 0
    for program in programs:
        for function in program["semantic"]["functions"]:
            vector = function["vector"]
            vector_by_hash64[str(vector["vector_hash64"])].add(
                str(vector["vector_sha256"])
            )
            occurrence_count += 1
    collisions = [
        {"vector_hash64": key, "vector_sha256": sorted(values)}
        for key, values in sorted(vector_by_hash64.items())
        if len(values) > 1
    ]
    aggregate_core = {
        "schema_version": SEMANTIC_SCHEMA,
        "programs": [
            {
                "executable_md5": row["semantic"]["executable"]["executable_md5"],
                "semantic_sha256": row["semantic_sha256"],
            }
            for row in programs
        ],
    }
    return {
        "schema_version": SEMANTIC_SCHEMA,
        "semantic_sha256": _semantic_digest(
            b"fidb-bsim-asset-semantic", aggregate_core
        ),
        "programs": programs,
        "program_count": len(programs),
        "signature_count": occurrence_count,
        "omitted_function_count": sum(
            int(program["functions_omitted"]) for program in programs
        ),
        "unique_vector_count": len(
            {digest for digests in vector_by_hash64.values() for digest in digests}
        ),
        "vector_hash_collision_count": len(collisions),
        "vector_hash_collisions": collisions,
    }


def semantic_profile_summary(profile: Mapping[str, object]) -> dict[str, object]:
    """Project a normalized profile without duplicating its full vectors."""

    if profile.get("schema_version") != SEMANTIC_SCHEMA:
        raise BSimEvidenceError("unsupported normalized BSim profile")
    programs = profile.get("programs")
    if not isinstance(programs, list):
        raise BSimEvidenceError("normalized BSim profile lacks Programs")
    rows = []
    for program in programs:
        if not isinstance(program, dict):
            raise BSimEvidenceError("invalid normalized Program row")
        semantic = program["semantic"]
        executable = semantic["executable"]
        rows.append(
            {
                "executable_md5": executable["executable_md5"],
                "input_name": executable["name"],
                "language_id": executable["language_id"],
                "compiler_spec_id": executable["compiler_spec_id"],
                "xml": program["xml"],
                "semantic_sha256": program["semantic_sha256"],
                "signatures_emitted": program["functions_emitted"],
                "functions_omitted": program["functions_omitted"],
                "functions_flagged": program["functions_flagged"],
                "callgraph_edges": program["callgraph_edges"],
                "feature_entries": program["feature_entries"],
            }
        )
    rows.sort(key=lambda row: str(row["executable_md5"]))
    return {
        "schema_version": SEMANTIC_SUMMARY_SCHEMA,
        "semantic_schema_version": SEMANTIC_SCHEMA,
        "semantic_sha256": profile["semantic_sha256"],
        "program_count": profile["program_count"],
        "signature_count": profile["signature_count"],
        "omitted_function_count": profile["omitted_function_count"],
        "unique_vector_count": profile["unique_vector_count"],
        "vector_hash_collision_count": profile["vector_hash_collision_count"],
        "programs": rows,
    }


def vector_index_pairs(profile: Mapping[str, object]) -> list[tuple[str, str]]:
    """Return the candidate's unique hash64/full-vector mapping.

    The compact index is separate from the human-readable semantic summary so
    corpus-wide R5 conflict checks do not require unpacking retained bundles or
    duplicating every full vector in JSON.
    """

    if profile.get("schema_version") != SEMANTIC_SCHEMA:
        raise BSimEvidenceError("unsupported normalized BSim profile")
    programs = profile.get("programs")
    if not isinstance(programs, list):
        raise BSimEvidenceError("normalized BSim profile lacks Programs")
    mapping: dict[str, str] = {}
    for program in programs:
        if not isinstance(program, dict):
            raise BSimEvidenceError("invalid normalized Program row")
        semantic = program.get("semantic")
        if not isinstance(semantic, dict):
            raise BSimEvidenceError("normalized Program lacks semantic content")
        functions = semantic.get("functions")
        if not isinstance(functions, list):
            raise BSimEvidenceError("normalized Program lacks functions")
        for function in functions:
            if not isinstance(function, dict) or not isinstance(
                function.get("vector"), dict
            ):
                raise BSimEvidenceError("normalized function lacks a vector")
            vector = function["vector"]
            hash64 = _require_lower_hex(
                str(vector.get("vector_hash64", "")), 16, "vector hash64"
            )
            vector_sha256 = _require_lower_hex(
                str(vector.get("vector_sha256", "")), 64, "full-vector SHA-256"
            )
            previous = mapping.setdefault(hash64, vector_sha256)
            if previous != vector_sha256:
                raise BSimEvidenceError(
                    "one vector hash64 identifies multiple full-vector SHA-256 values"
                )
    return sorted(mapping.items())


def write_vector_index(path: Path, profile: Mapping[str, object]) -> dict[str, object]:
    """Atomically write a deterministic fixed-width corpus-conflict index."""

    pairs = vector_index_pairs(profile)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(VECTOR_INDEX_MAGIC)
            stream.write(len(pairs).to_bytes(8, "big"))
            for hash64, vector_sha256 in pairs:
                stream.write(bytes.fromhex(hash64))
                stream.write(bytes.fromhex(vector_sha256))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return {
        "schema_version": VECTOR_INDEX_SCHEMA,
        "record_count": len(pairs),
        **file_identity(path),
    }


def iter_vector_index(path: Path) -> Iterator[tuple[str, str]]:
    """Validate and stream a deterministic fixed-width vector index."""

    with path.open("rb") as stream:
        if stream.read(len(VECTOR_INDEX_MAGIC)) != VECTOR_INDEX_MAGIC:
            raise BSimEvidenceError("unsupported BSim vector-index header")
        count_bytes = stream.read(8)
        if len(count_bytes) != 8:
            raise BSimEvidenceError("truncated BSim vector-index count")
        count = int.from_bytes(count_bytes, "big")
        expected_bytes = len(VECTOR_INDEX_MAGIC) + 8 + count * VECTOR_INDEX_RECORD_BYTES
        if path.stat().st_size != expected_bytes:
            raise BSimEvidenceError("BSim vector-index length disagrees with its count")
        previous_hash = -1
        for _ in range(count):
            record = stream.read(VECTOR_INDEX_RECORD_BYTES)
            if len(record) != VECTOR_INDEX_RECORD_BYTES:
                raise BSimEvidenceError("truncated BSim vector-index record")
            hash_value = int.from_bytes(record[:8], "big")
            if hash_value <= previous_hash:
                raise BSimEvidenceError("BSim vector index is not strictly ordered")
            previous_hash = hash_value
            yield f"{hash_value:016x}", record[8:].hex()


def load_program_inventory(path: Path) -> dict[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BSimEvidenceError(f"invalid Program inventory: {path}") from error
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != INVENTORY_SCHEMA
    ):
        raise BSimEvidenceError("unsupported Program inventory schema")
    programs = document.get("programs")
    if not isinstance(programs, list) or not programs:
        raise BSimEvidenceError("Program inventory contains no Programs")
    return document


def _validate_inventory_program(program: Mapping[str, object]) -> None:
    required = {
        "domain_path",
        "name",
        "input_sha256",
        "executable_md5",
        "language_id",
        "compiler_spec_id",
        "functions",
    }
    if set(program) != required:
        raise BSimEvidenceError(
            f"Program inventory row fields differ: {sorted(set(program) ^ required)}"
        )
    domain_path = program["domain_path"]
    if not isinstance(domain_path, str) or not domain_path.startswith("/"):
        raise BSimEvidenceError(
            "Program domain path must be absolute within the project"
        )
    if PurePosixPath(domain_path).name != program["name"]:
        raise BSimEvidenceError("Program name does not match its domain-path basename")
    _require_lower_hex(str(program["input_sha256"]), 64, "Program input SHA-256")
    _require_lower_hex(str(program["executable_md5"]), 32, "Program executable MD5")
    functions = program["functions"]
    if not isinstance(functions, list):
        raise BSimEvidenceError("Program functions must be a list")
    function_keys = []
    for row in functions:
        if not isinstance(row, dict) or set(row) != {"name", "address", "eligibility"}:
            raise BSimEvidenceError("invalid Program function inventory row")
        if not isinstance(row["name"], str) or not row["name"]:
            raise BSimEvidenceError("inventoried function name is empty")
        _require_lower_hex(str(row["address"]), 16, "inventoried function address")
        reason = row["eligibility"]
        if reason != "eligible" and reason not in _INELIGIBLE_REASONS:
            raise BSimEvidenceError(f"unsupported function eligibility: {reason!r}")
        function_keys.append((row["name"], row["address"]))
    if len(set(function_keys)) != len(function_keys):
        raise BSimEvidenceError("Program inventory repeats a function identity")


def reconcile_profile(
    profile: Mapping[str, object],
    inventory: Mapping[str, object],
) -> dict[str, object]:
    """Reconcile official output with the exact static eligibility denominator."""

    if profile.get("schema_version") != SEMANTIC_SCHEMA:
        raise BSimEvidenceError("unsupported normalized BSim profile")
    if inventory.get("schema_version") != INVENTORY_SCHEMA:
        raise BSimEvidenceError("unsupported Program inventory schema")
    inventory_programs = inventory.get("programs")
    normalized_programs = profile.get("programs")
    if not isinstance(inventory_programs, list) or not isinstance(
        normalized_programs, list
    ):
        raise BSimEvidenceError("invalid inventory or normalized profile")
    for program in inventory_programs:
        if not isinstance(program, dict):
            raise BSimEvidenceError("invalid Program inventory row")
        _validate_inventory_program(program)

    by_md5: dict[str, list[Mapping[str, object]]] = defaultdict(list)
    for program in inventory_programs:
        by_md5[str(program["executable_md5"])].append(program)
    duplicate_conflicts = []
    for md5, rows in sorted(by_md5.items()):
        identities = {
            (
                str(row["input_sha256"]),
                str(row["language_id"]),
                str(row["compiler_spec_id"]),
                _semantic_digest(b"fidb-bsim-inventory-functions", row["functions"]),
            )
            for row in rows
        }
        if len(identities) > 1:
            duplicate_conflicts.append(md5)
    if duplicate_conflicts:
        raise BSimEvidenceError(
            "one executable MD5 maps to divergent Program inventories: "
            + ", ".join(duplicate_conflicts)
        )

    xml_by_md5 = {}
    for row in normalized_programs:
        if not isinstance(row, dict):
            raise BSimEvidenceError("invalid normalized Program row")
        md5 = str(row["semantic"]["executable"]["executable_md5"])
        if md5 in xml_by_md5:
            raise BSimEvidenceError("normalized profile repeats an executable MD5")
        xml_by_md5[md5] = row
    extra_md5 = sorted(set(xml_by_md5) - set(by_md5))
    if extra_md5:
        raise BSimEvidenceError(
            "signature XML contains Programs absent from inventory: "
            + ", ".join(extra_md5)
        )

    program_rows = []
    aggregate_reasons: Counter[str] = Counter()
    for md5, occurrences in sorted(by_md5.items()):
        ordered_occurrences = sorted(
            occurrences, key=lambda row: str(row["domain_path"])
        )
        canonical = ordered_occurrences[0]
        functions = canonical["functions"]
        total = len(functions)
        expected = {
            (str(row["name"]), str(row["address"]))
            for row in functions
            if row["eligibility"] == "eligible"
        }
        reasons = Counter(
            str(row["eligibility"])
            for row in functions
            if row["eligibility"] != "eligible"
        )
        aggregate_reasons.update(reasons)
        normalized = xml_by_md5.get(md5)
        emitted: set[tuple[str, str]] = set()
        omitted: set[tuple[str, str]] = set()
        if normalized is not None:
            executable = normalized["semantic"]["executable"]
            if executable["language_id"] != canonical["language_id"]:
                raise BSimEvidenceError(f"LanguageID mismatch for executable {md5}")
            if executable["compiler_spec_id"] != canonical["compiler_spec_id"]:
                raise BSimEvidenceError(f"CompilerSpecID mismatch for executable {md5}")
            emitted = {
                (str(row["name"]), str(row["address"]))
                for row in normalized["semantic"]["functions"]
            }
            omitted = {
                (str(row["name"]), str(row["address"]))
                for row in normalized["semantic"]["omitted_functions"]
            }
            if emitted & omitted:
                raise BSimEvidenceError(
                    f"executable {md5} both emits and omits one function"
                )
        missing = sorted(expected - emitted)
        unexpected = sorted((emitted | omitted) - expected)
        unexplained_missing = sorted((expected - emitted) - omitted)
        explicit_omissions = sorted((expected - emitted) & omitted)
        errors = len(missing) + len(unexpected)
        if normalized is not None and emitted and not missing and not unexpected:
            status = "vectorized"
        elif (
            normalized is not None
            and emitted
            and explicit_omissions
            and not unexplained_missing
            and not unexpected
        ):
            status = "partial-vectorized"
        elif normalized is not None and emitted:
            # The exporter produced useful signatures, but the Program did not
            # reconcile exactly.  Keep the exact missing/unexpected function
            # set instead of relabelling every eligible function as missing.
            status = "incomplete-vectorized"
        else:
            status = "zero-signature"
        if status == "zero-signature" and expected:
            missing = sorted(expected)
            unexplained_missing = sorted(expected - omitted)
        program_rows.append(
            {
                "program_key": f"md5:{md5}",
                "domain_path": canonical["domain_path"],
                "domain_path_aliases": sorted(
                    str(row["domain_path"]) for row in ordered_occurrences[1:]
                ),
                "name": canonical["name"],
                "input_sha256": canonical["input_sha256"],
                "executable_md5": md5,
                "language_id": canonical["language_id"],
                "compiler_spec_id": canonical["compiler_spec_id"],
                "status": status,
                "functions_total": total,
                "functions_eligible": len(expected),
                "signatures_emitted": len(emitted),
                "functions_flagged": (
                    0 if normalized is None else normalized["functions_flagged"]
                ),
                "callgraph_edges": (
                    0 if normalized is None else normalized["callgraph_edges"]
                ),
                "ineligible_reasons": dict(sorted(reasons.items())),
                "function_errors": errors,
                "explicit_function_omissions": [
                    {"name": name, "address": address}
                    for name, address in explicit_omissions
                ],
                "unexplained_missing_functions": [
                    {"name": name, "address": address}
                    for name, address in unexplained_missing
                ],
                "missing_eligible_functions": [
                    {"name": name, "address": address} for name, address in missing
                ],
                "unexpected_emitted_functions": [
                    {"name": name, "address": address} for name, address in unexpected
                ],
                "xml_member_sha256": (
                    None if normalized is None else normalized["xml"]["sha256"]
                ),
                "semantic_sha256": (
                    _semantic_digest(
                        b"fidb-bsim-zero-signature-program",
                        {
                            "executable_md5": md5,
                            "language_id": canonical["language_id"],
                            "compiler_spec_id": canonical["compiler_spec_id"],
                            "status": "zero-signature",
                        },
                    )
                    if normalized is None
                    else normalized["semantic_sha256"]
                ),
            }
        )

    totals = {
        "programs_expected": len(program_rows),
        "programs_vectorized": sum(
            row["status"]
            in {"vectorized", "partial-vectorized", "incomplete-vectorized"}
            for row in program_rows
        ),
        "programs_zero_signature": sum(
            row["status"] == "zero-signature" for row in program_rows
        ),
        "functions_total": sum(int(row["functions_total"]) for row in program_rows),
        "functions_eligible": sum(
            int(row["functions_eligible"]) for row in program_rows
        ),
        "signatures_emitted": sum(
            int(row["signatures_emitted"]) for row in program_rows
        ),
        "functions_flagged": sum(int(row["functions_flagged"]) for row in program_rows),
        "callgraph_edges": sum(int(row["callgraph_edges"]) for row in program_rows),
        "function_errors": sum(int(row["function_errors"]) for row in program_rows),
        "explicit_function_omissions": sum(
            len(row["explicit_function_omissions"]) for row in program_rows
        ),
        "unexplained_function_errors": sum(
            len(row["unexplained_missing_functions"])
            + len(row["unexpected_emitted_functions"])
            for row in program_rows
        ),
    }
    collision_count = int(profile.get("vector_hash_collision_count", 0))
    if totals["function_errors"] == 0 and collision_count == 0:
        status = "pass"
    elif (
        totals["function_errors"] == totals["explicit_function_omissions"]
        and totals["unexplained_function_errors"] == 0
        and collision_count == 0
    ):
        status = "partial"
    else:
        status = "quarantine"
    core = {
        "schema_version": RECONCILIATION_SCHEMA,
        "status": status,
        "profile_semantic_sha256": profile["semantic_sha256"],
        "totals": totals,
        "ineligible_reasons": dict(sorted(aggregate_reasons.items())),
        "vector_hash_collision_count": collision_count,
        "programs": program_rows,
    }
    return {
        **core,
        "reconciliation_sha256": _semantic_digest(b"fidb-bsim-reconciliation", core),
    }


def reconciliation_admission(
    reconciliation: Mapping[str, object],
    admission: Mapping[str, object],
    *,
    source_cell: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Apply the reviewed completeness policy to an exact reconciliation.

    A partial result is admissible only when every error is represented by a
    vectorless primary ``fdesc`` that Ghidra itself emitted and H2 can preserve.
    The absolute and rate limits are both fail-closed authority fields.
    """

    status = reconciliation.get("status")
    totals = reconciliation.get("totals")
    if not isinstance(totals, Mapping):
        raise BSimEvidenceError("reconciliation lacks totals")
    values = {
        key: totals.get(key)
        for key in (
            "function_errors",
            "explicit_function_omissions",
            "unexplained_function_errors",
            "functions_eligible",
        )
    }
    if any(
        isinstance(value, bool) or not isinstance(value, int)
        for value in values.values()
    ):
        raise BSimEvidenceError("reconciliation totals are invalid")
    errors = values["function_errors"]
    omissions = values["explicit_function_omissions"]
    unexplained = values["unexplained_function_errors"]
    eligible = values["functions_eligible"]
    if min(errors, omissions, unexplained, eligible) < 0:
        raise BSimEvidenceError("reconciliation totals are invalid")
    if status == "pass":
        if errors or omissions or unexplained:
            raise BSimEvidenceError("passing reconciliation contains errors")
        return {
            "status": "admitted-complete",
            "function_errors": 0,
            "explicit_function_omissions": 0,
            "omission_rate_ppm": 0,
        }
    if status != "partial":
        raise BSimEvidenceError("signature evidence failed reconciliation")
    if admission.get("allow_explicit_function_omissions") is not True:
        raise BSimEvidenceError("explicit function omissions are not admitted")
    if admission.get("require_zero_unexplained_function_errors") is not True:
        raise BSimEvidenceError(
            "explicit omission policy must require zero unexplained errors"
        )
    if admission.get("require_h2_round_trip_omission_identity") is not True:
        raise BSimEvidenceError(
            "explicit omission policy must require H2 omission identity"
        )
    maximum = admission.get("max_explicit_function_omissions_per_asset")
    maximum_rate = admission.get("max_explicit_function_omission_rate_ppm")
    if (
        not isinstance(maximum, int)
        or isinstance(maximum, bool)
        or maximum < 0
        or not isinstance(maximum_rate, int)
        or isinstance(maximum_rate, bool)
        or not 0 <= maximum_rate <= 1_000_000
    ):
        raise BSimEvidenceError("explicit omission limits are invalid")
    if errors != omissions or unexplained:
        raise BSimEvidenceError("partial reconciliation contains unexplained errors")
    exception_omissions, exception_ids = _exact_omission_exceptions(
        reconciliation,
        admission,
        source_cell=source_cell,
    )
    bounded_omissions = omissions - exception_omissions
    if bounded_omissions > maximum:
        raise BSimEvidenceError("explicit function omission count exceeds authority")
    if eligible == 0 or bounded_omissions * 1_000_000 > eligible * maximum_rate:
        raise BSimEvidenceError("explicit function omission rate exceeds authority")
    rate_ppm = (omissions * 1_000_000) // eligible
    bounded_rate_ppm = (bounded_omissions * 1_000_000) // eligible
    return {
        "status": "admitted-partial",
        "function_errors": errors,
        "explicit_function_omissions": omissions,
        "omission_rate_ppm": rate_ppm,
        "exact_exception_omissions": exception_omissions,
        "exact_exception_ids": exception_ids,
        "bounded_function_omissions": bounded_omissions,
        "bounded_omission_rate_ppm": bounded_rate_ppm,
        "max_explicit_function_omissions_per_asset": maximum,
        "max_explicit_function_omission_rate_ppm": maximum_rate,
    }


_OMISSION_EXCEPTION_KEYS = {
    "exception_id",
    "source_cell_id",
    "exact_identity",
    "cell_seal_sha256",
    "input_sha256",
    "executable_md5",
    "domain_path",
    "name",
    "language_id",
    "compiler_spec_id",
    "functions_eligible",
    "explicit_function_omissions",
}
_OMISSION_EXCEPTION_SOURCE_FIELDS = ("source_cell_id", "exact_identity")
_OMISSION_EXCEPTION_PROGRAM_FIELDS = (
    "input_sha256",
    "executable_md5",
    "domain_path",
    "name",
    "language_id",
    "compiler_spec_id",
    "functions_eligible",
)


def _exact_omission_exceptions(
    reconciliation: Mapping[str, object],
    admission: Mapping[str, object],
    *,
    source_cell: Mapping[str, object] | None,
) -> tuple[int, list[str]]:
    """Consume only byte- and function-exact omission exceptions.

    Exceptions do not replace the generic omission ceiling.  Their exact
    functions are removed first, then any residual omission must still fit the
    ordinary count and rate limits.
    """

    raw_exceptions = admission.get("explicit_function_omission_exceptions", [])
    if not isinstance(raw_exceptions, list):
        raise BSimEvidenceError("explicit function omission exceptions are invalid")
    if not raw_exceptions:
        return 0, []
    if not isinstance(source_cell, Mapping):
        raise BSimEvidenceError(
            "exact omission exceptions require source cell identity"
        )
    cell_seal = source_cell.get("cell_seal")
    if not isinstance(cell_seal, Mapping):
        raise BSimEvidenceError("exact omission exceptions require cell seal identity")
    source_identity = {
        "source_cell_id": source_cell.get("source_cell_id"),
        "exact_identity": source_cell.get("exact_identity"),
        "cell_seal_sha256": cell_seal.get("sha256"),
    }
    if any(
        not isinstance(value, str) or not value for value in source_identity.values()
    ):
        raise BSimEvidenceError("exact omission source cell identity is invalid")

    parsed: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    seen_scopes: set[tuple[object, ...]] = set()
    for raw in raw_exceptions:
        if not isinstance(raw, Mapping) or set(raw) != _OMISSION_EXCEPTION_KEYS:
            raise BSimEvidenceError("explicit function omission exception keys differ")
        exception = dict(raw)
        exception_id = exception["exception_id"]
        if (
            not isinstance(exception_id, str)
            or not exception_id
            or exception_id in seen_ids
        ):
            raise BSimEvidenceError(
                "explicit function omission exception ID is invalid"
            )
        seen_ids.add(exception_id)
        for field in (
            *_OMISSION_EXCEPTION_SOURCE_FIELDS,
            "cell_seal_sha256",
            "input_sha256",
            "executable_md5",
            "domain_path",
            "name",
            "language_id",
            "compiler_spec_id",
        ):
            if not isinstance(exception[field], str) or not exception[field]:
                raise BSimEvidenceError(
                    "explicit function omission exception identity is invalid"
                )
        for field, width in (
            ("cell_seal_sha256", 64),
            ("input_sha256", 64),
            ("executable_md5", 32),
        ):
            _require_lower_hex(
                str(exception[field]),
                width,
                f"omission exception {field}",
            )
        functions_eligible = exception["functions_eligible"]
        if (
            isinstance(functions_eligible, bool)
            or not isinstance(functions_eligible, int)
            or functions_eligible < 1
        ):
            raise BSimEvidenceError(
                "explicit function omission exception eligibility is invalid"
            )
        omissions = exception["explicit_function_omissions"]
        if not isinstance(omissions, list) or not omissions:
            raise BSimEvidenceError(
                "explicit function omission exception function set is invalid"
            )
        normalized_omissions: list[dict[str, str]] = []
        for omission in omissions:
            if not isinstance(omission, Mapping) or set(omission) != {
                "name",
                "address",
            }:
                raise BSimEvidenceError(
                    "explicit function omission exception function is invalid"
                )
            name = omission.get("name")
            address = omission.get("address")
            if not isinstance(name, str) or not name or not isinstance(address, str):
                raise BSimEvidenceError(
                    "explicit function omission exception function is invalid"
                )
            _require_lower_hex(address, 16, "omission exception function address")
            normalized_omissions.append({"name": name, "address": address})
        if normalized_omissions != sorted(
            normalized_omissions,
            key=lambda row: (row["name"], row["address"]),
        ) or len(
            {(row["name"], row["address"]) for row in normalized_omissions}
        ) != len(
            normalized_omissions
        ):
            raise BSimEvidenceError(
                "explicit function omission exception function set is not canonical"
            )
        exception["explicit_function_omissions"] = normalized_omissions
        scope = tuple(
            exception[field]
            for field in (
                *_OMISSION_EXCEPTION_SOURCE_FIELDS,
                "cell_seal_sha256",
                *_OMISSION_EXCEPTION_PROGRAM_FIELDS,
            )
        )
        if scope in seen_scopes:
            raise BSimEvidenceError(
                "explicit function omission exception scope repeats"
            )
        seen_scopes.add(scope)
        parsed.append(exception)

    programs = reconciliation.get("programs")
    if not isinstance(programs, list):
        raise BSimEvidenceError("exact omission exceptions require program evidence")
    exception_count = 0
    used_ids: list[str] = []
    observed_omissions = 0
    for raw_program in programs:
        if not isinstance(raw_program, Mapping):
            raise BSimEvidenceError("exact omission program evidence is invalid")
        program_omissions = raw_program.get("explicit_function_omissions")
        if not isinstance(program_omissions, list):
            raise BSimEvidenceError("exact omission program evidence is invalid")
        observed_omissions += len(program_omissions)
        if not program_omissions:
            continue
        matches = [
            exception
            for exception in parsed
            if all(
                exception[field] == source_identity[field]
                for field in (
                    *_OMISSION_EXCEPTION_SOURCE_FIELDS,
                    "cell_seal_sha256",
                )
            )
            and all(
                exception[field] == raw_program.get(field)
                for field in _OMISSION_EXCEPTION_PROGRAM_FIELDS
            )
        ]
        if len(matches) > 1:
            raise BSimEvidenceError(
                "multiple exact omission exceptions match one asset"
            )
        if not matches:
            continue
        exception = matches[0]
        if program_omissions != exception["explicit_function_omissions"]:
            raise BSimEvidenceError("exact omission exception function set differs")
        exception_count += len(program_omissions)
        used_ids.append(str(exception["exception_id"]))
    totals = reconciliation.get("totals")
    if not isinstance(totals, Mapping) or observed_omissions != totals.get(
        "explicit_function_omissions"
    ):
        raise BSimEvidenceError("exact omission program totals differ")
    return exception_count, sorted(used_ids)


def write_json_atomic(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.part")
    temporary.unlink(missing_ok=True)
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def content_manifest(root: Path) -> dict[str, object]:
    if not root.is_dir() or root.is_symlink():
        raise BSimEvidenceError(f"bundle staging root is unavailable: {root}")
    members = []
    for path in sorted(
        root.rglob("*"),
        key=lambda item: item.relative_to(root).as_posix().encode("utf-8"),
    ):
        metadata = path.lstat()
        relative = path.relative_to(root).as_posix()
        if stat.S_ISLNK(metadata.st_mode):
            raise BSimEvidenceError(f"bundle staging contains a symlink: {relative}")
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise BSimEvidenceError(
                f"bundle staging contains a special file: {relative}"
            )
        members.append(
            {
                "path": relative,
                "bytes": metadata.st_size,
                "sha256": sha256_file(path),
            }
        )
    if not members:
        raise BSimEvidenceError("bundle staging contains no files")
    core = {"schema_version": CONTENT_MANIFEST_SCHEMA, "members": members}
    return {
        **core,
        "content_sha256": _semantic_digest(b"fidb-bsim-bundle-content", core),
    }


def _iter_safe_tree(root: Path) -> Iterator[tuple[Path, str, str]]:
    for path in sorted(
        root.rglob("*"),
        key=lambda item: item.relative_to(root).as_posix().encode("utf-8"),
    ):
        metadata = path.lstat()
        relative = path.relative_to(root).as_posix()
        if stat.S_ISLNK(metadata.st_mode):
            raise BSimEvidenceError(f"tree contains a symlink: {path}")
        if stat.S_ISDIR(metadata.st_mode):
            yield path, relative, "directory"
        elif stat.S_ISREG(metadata.st_mode):
            yield path, relative, "file"
        else:
            raise BSimEvidenceError(f"tree contains a special entry: {path}")


def package_content_bundle(
    staging_root: Path,
    output: Path,
    *,
    source_date_epoch: int = 0,
    zstd_level: int = 19,
    zstd_threads: int = 1,
    zstd_executable: Path | str = "zstd",
    expected_zstd_sha256: str | None = None,
    expected_zstd_version: str | None = None,
    scratch_root: Path | None = None,
) -> dict[str, object]:
    """Write and reopen a deterministic POSIX-pax tar.zst content bundle."""

    if output.exists():
        raise BSimEvidenceError(f"bundle output already exists: {output}")
    if source_date_epoch < 0:
        raise BSimEvidenceError("source date epoch may not be negative")
    if not 1 <= zstd_level <= 22 or zstd_threads != 1:
        raise BSimEvidenceError("packaging requires zstd level 1..22 and one thread")
    if (
        expected_zstd_sha256 is not None or expected_zstd_version is not None
    ) and scratch_root is None:
        raise BSimEvidenceError(
            "sealed zstd packaging requires an explicit scratch root"
        )
    try:
        resolved_zstd = resolve_executable(zstd_executable)
    except BSimRuntimeError as error:
        raise BSimEvidenceError(str(error)) from error
    if (
        resolved_zstd.is_symlink()
        or not resolved_zstd.is_file()
        or not os.access(resolved_zstd, os.X_OK)
    ):
        raise BSimEvidenceError(
            f"zstd executable is unavailable or unsafe: {resolved_zstd}"
        )
    resolved_zstd = resolved_zstd.resolve()
    actual_zstd_sha256 = sha256_file(resolved_zstd)
    if expected_zstd_sha256 is not None and actual_zstd_sha256 != expected_zstd_sha256:
        # Do not execute a binary after its pinned identity has already failed.
        raise BSimEvidenceError("zstd executable digest differs from the plan")
    try:
        actual_zstd_version = zstd_version(resolved_zstd)
    except BSimRuntimeError as error:
        raise BSimEvidenceError(str(error)) from error
    if (
        expected_zstd_version is not None
        and actual_zstd_version != expected_zstd_version
    ):
        raise BSimEvidenceError("zstd version differs from the plan")
    zstd_environment = {
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "PATH": f"{resolved_zstd.parent}:/usr/bin:/bin",
    }
    if scratch_root is not None:
        if scratch_root.is_symlink():
            raise BSimEvidenceError(
                f"bundle scratch root cannot be a symlink: {scratch_root}"
            )
        try:
            scratch_root.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise BSimEvidenceError(
                f"bundle scratch root could not be created: {scratch_root}"
            ) from error
        if scratch_root.is_symlink() or not scratch_root.is_dir():
            raise BSimEvidenceError(
                f"bundle scratch root is unavailable or unsafe: {scratch_root}"
            )
        scratch_root = scratch_root.resolve()
        zstd_environment.update(
            {
                "TMPDIR": str(scratch_root),
                "TMP": str(scratch_root),
                "TEMP": str(scratch_root),
            }
        )
    manifest_path = staging_root / "content-manifest.json"
    if manifest_path.exists():
        raise BSimEvidenceError("staging root already contains content-manifest.json")
    manifest = content_manifest(staging_root)
    write_json_atomic(manifest_path, manifest)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="fidb-bsim-package-",
        dir=scratch_root,
    ) as temp_name:
        tar_path = Path(temp_name) / "bundle.tar"
        with tarfile.open(tar_path, "x", format=tarfile.PAX_FORMAT) as archive:
            for path, relative, kind in _iter_safe_tree(staging_root):
                info = tarfile.TarInfo(relative + ("/" if kind == "directory" else ""))
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = source_date_epoch
                info.mode = 0o755 if kind == "directory" else 0o644
                if kind == "directory":
                    info.type = tarfile.DIRTYPE
                    info.size = 0
                    archive.addfile(info)
                else:
                    info.type = tarfile.REGTYPE
                    info.size = path.stat().st_size
                    with path.open("rb") as stream:
                        archive.addfile(info, stream)
        temporary = output.with_name(f".{output.name}.part")
        temporary.unlink(missing_ok=True)
        try:
            with temporary.open("xb") as stream:
                completed = subprocess.run(
                    [
                        str(resolved_zstd),
                        "--quiet",
                        f"-{zstd_level}",
                        f"-T{zstd_threads}",
                        "--stdout",
                        str(tar_path),
                    ],
                    check=False,
                    stdout=stream,
                    stderr=subprocess.PIPE,
                    text=False,
                    env=zstd_environment,
                )
            if completed.returncode != 0:
                raise BSimEvidenceError(
                    "zstd packaging failed: "
                    + completed.stderr.decode("utf-8", errors="replace")
                )
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
        reopened = Path(temp_name) / "reopened.tar"
        with reopened.open("xb") as stream:
            completed = subprocess.run(
                [
                    str(resolved_zstd),
                    "--quiet",
                    "--decompress",
                    "--stdout",
                    str(output),
                ],
                check=False,
                stdout=stream,
                stderr=subprocess.PIPE,
                text=False,
                env=zstd_environment,
            )
        if completed.returncode != 0:
            raise BSimEvidenceError("created bundle could not be decompressed")
        expected = {
            row["path"]: (int(row["bytes"]), str(row["sha256"]))
            for row in manifest["members"]
        }
        expected["content-manifest.json"] = (
            manifest_path.stat().st_size,
            sha256_file(manifest_path),
        )
        observed = {}
        with tarfile.open(reopened, "r:") as archive:
            for member in archive.getmembers():
                name = member.name.rstrip("/")
                if member.isdir():
                    continue
                if (
                    not member.isfile()
                    or name.startswith("/")
                    or ".." in PurePosixPath(name).parts
                ):
                    raise BSimEvidenceError("bundle contains an unsafe member")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise BSimEvidenceError("bundle member could not be read")
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: extracted.read(1024 * 1024), b""):
                    size += len(chunk)
                    digest.update(chunk)
                if name in observed:
                    raise BSimEvidenceError("bundle repeats a member path")
                observed[name] = (size, digest.hexdigest())
        if observed != expected:
            raise BSimEvidenceError(
                "bundle reopen did not reproduce its content manifest"
            )
    result: dict[str, object] = {
        "schema_version": BUNDLE_SCHEMA,
        "bundle": file_identity(output),
        "content_manifest": file_identity(manifest_path),
        "content_sha256": manifest["content_sha256"],
        "members": len(expected),
        "source_date_epoch": source_date_epoch,
        "tar_format": "posix-pax",
        "file_mode": "0644",
        "directory_mode": "0755",
        "zstd_level": zstd_level,
        "zstd_threads": zstd_threads,
    }
    if expected_zstd_sha256 is not None or expected_zstd_version is not None:
        result["zstd"] = {
            **file_identity(resolved_zstd),
            "version": actual_zstd_version,
        }
    return result


def project_tree_snapshot(parent: Path, project_name: str) -> dict[str, object]:
    """Hash one .gpr/.rep pair using the reviewed path/size/file-hash schema."""

    if not project_name or Path(project_name).name != project_name:
        raise BSimEvidenceError("project name must be one safe path element")
    gpr = parent / f"{project_name}.gpr"
    repository = parent / f"{project_name}.rep"
    if not gpr.is_file() or gpr.is_symlink():
        raise BSimEvidenceError(f"unsafe or missing Ghidra project file: {gpr}")
    if not repository.is_dir() or repository.is_symlink():
        raise BSimEvidenceError(f"unsafe or missing Ghidra repository: {repository}")
    entries: list[tuple[Path, str, str]] = [(gpr, gpr.name, "file")]
    for path, relative, kind in _iter_safe_tree(repository):
        entries.append((path, f"{repository.name}/{relative}", kind))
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
        file_hash = bytes.fromhex(sha256_file(path))
        digest.update(size.to_bytes(8, "big"))
        digest.update(file_hash)
        files += 1
        total_bytes += size
    return {
        "schema_version": PROJECT_TREE_SCHEMA,
        "sha256": digest.hexdigest(),
        "files": files,
        "directories": directories,
        "bytes": total_bytes,
    }


def copy_frozen_project(
    source_parent: Path,
    project_name: str,
    target_parent: Path,
) -> tuple[dict[str, object], dict[str, object]]:
    source_before = project_tree_snapshot(source_parent, project_name)
    target_parent.mkdir(parents=True, exist_ok=False)
    shutil.copy2(
        source_parent / f"{project_name}.gpr",
        target_parent / f"{project_name}.gpr",
    )
    shutil.copytree(
        source_parent / f"{project_name}.rep",
        target_parent / f"{project_name}.rep",
        copy_function=shutil.copy2,
    )
    source_after = project_tree_snapshot(source_parent, project_name)
    copied = project_tree_snapshot(target_parent, project_name)
    if source_before != source_after:
        raise BSimEvidenceError("source Ghidra project changed while copied")
    if source_before != copied:
        raise BSimEvidenceError("copied Ghidra project differs from its source")
    return source_before, copied


def materialize_runtime_manifest(root: Path, output: Path) -> dict[str, object]:
    """Retain the exact ``./path`` SHA-256 manifest used by the BSim profile."""

    if not root.is_dir() or root.is_symlink():
        raise BSimEvidenceError(f"runtime root is unavailable: {root}")
    try:
        payload, file_count = regular_tree_manifest_payload(
            root,
            symlink_policy=GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
        )
    except BSimRuntimeError as error:
        raise BSimEvidenceError(str(error)) from error
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.part")
    temporary.unlink(missing_ok=True)
    try:
        with temporary.open("xb") as stream:
            stream.write(payload)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return {
        "schema_version": RUNTIME_MANIFEST_SCHEMA,
        "root": str(root),
        "path_spelling": "dot-slash-prefixed-posix-relative-paths",
        "symlink_policy": GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
        "files": file_count,
        "manifest": file_identity(output),
    }
