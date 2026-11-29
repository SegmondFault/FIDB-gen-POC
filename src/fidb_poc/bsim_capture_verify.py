"""Independent verification of a completed portable BSim capture.

The capture process is an evidence producer, not its own trust boundary.  This
module reopens the content-only bundle, reconstructs its semantic and vector
identities from the official Ghidra XML, and binds those bytes to the separate
pre-cleanup provenance receipt.  It deliberately performs no ledger writes.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
from typing import Any, Iterable, Mapping

from .bsim_capture_contract import (
    FreshWorkRetentionError,
    require_fresh_work_retention,
)
from .bsim_evidence import (
    BSimEvidenceError,
    CONTENT_MANIFEST_SCHEMA,
    RECONCILIATION_SCHEMA,
    RUNTIME_MANIFEST_SCHEMA,
    iter_vector_index,
    load_program_inventory,
    profile_signature_directory,
    reconcile_profile,
    reconciliation_admission,
    semantic_profile_summary,
    sha256_file,
    vector_index_pairs,
)
from .bsim_sealed_objects import (
    INVENTORY_SCHEMA as SEALED_INVENTORY_SCHEMA,
    PROGRAM_MAPPING_SCHEMA,
    STAGED_INVENTORY_SCHEMA,
)
from .bsim_runtime import (
    BSimRuntimeError,
    GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
    NATIVE_RUNTIME_LIBRARY_PATHS,
    RUNTIME_MANIFEST_ALGORITHM,
    RUNTIME_MANIFEST_PATH_SPELLING,
    RUNTIME_MANIFEST_STATE,
    SEALED_TOOL_EXECUTABLE_PATHS,
    regular_tree_manifest_payload,
    resolve_executable,
    sealed_runtime_requested,
    validate_recorded_execution_environment,
    validate_sealed_runtime_profile,
)

PROVENANCE_SCHEMA = "fidb-bsim-capture-pass-before-cleanup/v1"
FRESH_CAPTURE_METHOD = "fresh-sealed-object-import/v1"
FRESH_IMPORT_SCHEMA = "fidb-bsim-fresh-project-import/v1"
FRESH_PROJECT_SCHEMA = "fidb-ghidra-fresh-analyzed-project/v1"
_HEX = frozenset("0123456789abcdef")
_SIGNATURE_MEMBER = re.compile(r"signatures/sigs_[0-9a-f]{32}\Z")
_REQUIRED_BUNDLE_FILES = {
    "content-manifest.json",
    "profile/configuration.xml",
    "profile/weights.xml",
    "semantic-summary.json",
}
_ALLOWED_BUNDLE_DIRECTORIES = {"profile", "signatures"}
_FRESH_CODE_IDENTITY = {
    "capture_driver": "scripts/capture_bsim_objects.py",
    "capture_support_driver": "scripts/capture_bsim_project.py",
    "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
    "sealed_object_module": "src/fidb_poc/bsim_sealed_objects.py",
    "ghidra_fid_module": "src/fidb_poc/ghidra_fid.py",
    "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
    "program_inventory_exporter": "scripts/bsim_program_inventory.py",
    "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
    "evidence_module": "src/fidb_poc/bsim_evidence.py",
    "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
    "pipeline_module": "src/fidb_poc/pipeline.py",
    "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
}
_V12_CODE_IDENTITY = {"runtime_module": "src/fidb_poc/bsim_runtime.py"}
_PROFILE_FILES = {
    "bsim_jar": "bsim_jar_sha256",
    "generic_jar": "generic_jar_sha256",
    "decompiler_jar": "decompiler_jar_sha256",
    "software_modeling_jar": "software_modeling_jar_sha256",
    "base_jar": "base_jar_sha256",
    "native_decompiler": "native_decompiler_sha256",
    "configuration_path": "configuration_sha256",
    "weights_path": "weights_sha256",
}
_PROVENANCE_BINDINGS = {
    "plan": "plan",
    "source_cell": "source_cell",
    "runtime_manifest": "runtime_manifest",
    "normalized": "normalized",
    "vector_index": "vector_index",
    "reconciliation": "reconciliation",
    "h2_round_trip": "h2_round_trip",
    "input_objects": "input_objects",
    "bundle": "bundle",
}


class BSimCaptureVerificationError(BSimEvidenceError):
    """A completed capture cannot be independently verified."""


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise BSimCaptureVerificationError(f"{label} must be an object")
    return value


def _list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise BSimCaptureVerificationError(f"{label} must be a list")
    return value


def _lower_hex(value: object, width: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != width
        or any(character not in _HEX for character in value)
    ):
        raise BSimCaptureVerificationError(
            f"{label} must be {width} lowercase hexadecimal characters"
        )
    return value


def _nonnegative_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise BSimCaptureVerificationError(f"{label} must be a non-negative integer")
    return value


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BSimCaptureVerificationError(f"invalid {label}: {path}") from error
    return dict(_mapping(value, label))


def _canonical_json_bytes(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode("utf-8")


def _semantic_digest(domain: bytes, value: object) -> str:
    digest = hashlib.sha256()
    digest.update(domain)
    digest.update(b"\x00")
    digest.update(_canonical_json_bytes(value))
    return digest.hexdigest()


def _canonical_evidence_digest(domain: bytes, value: object) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return hashlib.sha256(domain + payload).hexdigest()


def _positive_int(value: object, label: str) -> int:
    result = _nonnegative_int(value, label)
    if result == 0:
        raise BSimCaptureVerificationError(f"{label} must be positive")
    return result


def _md5_file(path: Path) -> str:
    digest = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_relative_path(value: object, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise BSimCaptureVerificationError(f"{label} is not a portable relative path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise BSimCaptureVerificationError(f"{label} is not a safe relative path")
    return relative


def _regular_beneath(root: Path, relative: PurePosixPath, label: str) -> Path:
    current = root.resolve()
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise BSimCaptureVerificationError(f"{label} traverses a symlink")
    try:
        resolved = current.resolve(strict=True)
    except OSError as error:
        raise BSimCaptureVerificationError(f"{label} is unavailable") from error
    try:
        resolved.relative_to(root.resolve())
    except ValueError as error:
        raise BSimCaptureVerificationError(
            f"{label} escapes the project root"
        ) from error
    if not resolved.is_file() or resolved.is_symlink():
        raise BSimCaptureVerificationError(f"{label} is not a regular file")
    return resolved


def _inside(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise BSimCaptureVerificationError(f"{label} path is unavailable")
    candidate = Path(value)
    path = (candidate if candidate.is_absolute() else root / candidate).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise BSimCaptureVerificationError(
            f"{label} escapes the capture root"
        ) from error
    return path


def _add_external_authority(
    result: dict[Path, str],
    *,
    spelling: object,
    raw_sha256: object,
    label: str,
) -> None:
    if (
        not isinstance(spelling, str)
        or not spelling
        or not Path(spelling).is_absolute()
    ):
        raise BSimCaptureVerificationError(f"{label} must be an absolute path")
    expected_sha256 = _lower_hex(raw_sha256, 64, f"{label} SHA-256")
    raw_path = Path(spelling)
    path = raw_path.resolve()
    if raw_path != path:
        raise BSimCaptureVerificationError(f"{label} is unavailable or unsafe")
    previous = result.setdefault(path, expected_sha256)
    if previous != expected_sha256:
        raise BSimCaptureVerificationError(
            f"conflicting external authority for path: {path}"
        )


def _add_worker_fragment_authority(
    result: dict[Path, str],
    *,
    project_root: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
    expected_sandbox_schema: str | None = None,
) -> None:
    environment = capture.get("execution_environment")
    if not isinstance(environment, Mapping):
        return
    worker = environment.get("worker_runtime")
    if not isinstance(worker, Mapping):
        return
    document = worker.get("document")
    if not isinstance(document, Mapping):
        return
    sandbox = document.get("sandbox")
    if not isinstance(sandbox, Mapping):
        return
    service_keys = {
        "fidb-bsim-typed-canary-systemd-sandbox/v1": (
            "execution",
            "typed_canary_service_template",
            "typed_canary_service_template_sha256",
        ),
        "fidb-bsim-production-systemd-sandbox/v1": (
            "execution",
            "worker_service_template",
            "worker_service_template_sha256",
        ),
        "fidb-bsim-qualification-systemd-sandbox/v1": (
            "qualification_execution",
            "qualification_service_template",
            "qualification_service_template_sha256",
        ),
    }
    sandbox_schema = sandbox.get("schema_version")
    if (
        expected_sandbox_schema is not None
        and sandbox_schema != expected_sandbox_schema
    ):
        raise BSimCaptureVerificationError(
            "capture worker sandbox class differs from its output class"
        )
    selected = service_keys.get(sandbox_schema)
    if selected is None:
        return

    section_name, path_key, digest_key = selected
    authority = _mapping(plan.get(section_name), f"capture plan {section_name}")
    service_spelling = authority.get(path_key)
    service_relative = _safe_relative_path(service_spelling, f"capture plan {path_key}")
    service_path = _regular_beneath(
        project_root, service_relative, f"capture plan {path_key}"
    )
    service_sha256 = _lower_hex(
        authority.get(digest_key), 64, f"capture plan {path_key} SHA-256"
    )
    service_bytes = service_path.stat().st_size
    reviewed = _mapping(
        sandbox.get("reviewed_fragment"), "capture reviewed systemd fragment"
    )
    expected_reviewed = {
        "path": service_spelling,
        "bytes": service_bytes,
        "sha256": service_sha256,
    }
    if set(reviewed) != set(expected_reviewed) or reviewed != expected_reviewed:
        raise BSimCaptureVerificationError(
            "capture reviewed systemd fragment differs from the plan authority"
        )

    fragment = _mapping(sandbox.get("fragment"), "capture installed systemd fragment")
    fragment_spelling = fragment.get("path")
    if (
        set(fragment) != {"path", "bytes", "sha256"}
        or not isinstance(fragment_spelling, str)
        or not Path(fragment_spelling).is_absolute()
        or Path(fragment_spelling).name != service_path.name
        or fragment.get("bytes") != service_bytes
        or fragment.get("sha256") != service_sha256
    ):
        raise BSimCaptureVerificationError(
            "capture installed systemd fragment differs from the reviewed authority"
        )
    properties = _mapping(
        sandbox.get("properties"), "capture effective systemd properties"
    )
    if properties.get("FragmentPath") != fragment_spelling:
        raise BSimCaptureVerificationError(
            "capture installed systemd fragment path differs from systemd evidence"
        )
    _add_external_authority(
        result,
        spelling=fragment_spelling,
        raw_sha256=service_sha256,
        label="capture installed systemd fragment",
    )


def _expected_worker_sandbox_schema(
    *,
    project_root: Path,
    output: Path | None,
    plan: Mapping[str, Any],
) -> str | None:
    """Derive worker class from the plan-owned output root, not the receipt."""

    if output is None:
        return None
    outputs = plan.get("outputs")
    if not isinstance(outputs, Mapping):
        return None
    roots: list[tuple[Path, str]] = []
    for key, schema in (
        (
            "typed_canary_root",
            "fidb-bsim-typed-canary-systemd-sandbox/v1",
        ),
        (
            "production_root",
            "fidb-bsim-production-systemd-sandbox/v1",
        ),
    ):
        spelling = outputs.get(key)
        if isinstance(spelling, str) and spelling:
            roots.append(
                (_inside(project_root, spelling, f"plan outputs.{key}"), schema)
            )
    canary_spelling = outputs.get("canary_root")
    if isinstance(canary_spelling, str) and canary_spelling:
        qualification = plan.get("qualification_execution")
        canary_schema = (
            "fidb-bsim-qualification-systemd-sandbox/v1"
            if isinstance(qualification, Mapping)
            and isinstance(qualification.get("qualification_service_template"), str)
            else "fidb-bsim-production-systemd-sandbox/v1"
        )
        roots.append(
            (
                _inside(project_root, canary_spelling, "plan outputs.canary_root"),
                canary_schema,
            )
        )
    matches = [
        (root, schema)
        for root, schema in roots
        if output == root or output.is_relative_to(root)
    ]
    if not matches:
        return None
    return max(matches, key=lambda item: len(item[0].parts))[1]


def _allowed_external_paths(
    plan: Mapping[str, Any],
    *,
    project_root: Path | None = None,
    capture: Mapping[str, Any] | None = None,
    output: Path | None = None,
) -> dict[Path, str]:
    profile = _mapping(plan.get("profile"), "capture plan profile")
    result: dict[Path, str] = {}
    for path_key, digest_key in (
        (
            "ghidra_application_properties",
            "ghidra_application_properties_sha256",
        ),
        ("bsim_jar", "bsim_jar_sha256"),
        ("generic_jar", "generic_jar_sha256"),
        ("decompiler_jar", "decompiler_jar_sha256"),
        ("software_modeling_jar", "software_modeling_jar_sha256"),
        ("base_jar", "base_jar_sha256"),
        ("native_decompiler", "native_decompiler_sha256"),
        ("configuration_path", "configuration_sha256"),
        ("weights_path", "weights_sha256"),
        ("bsim_launcher", "bsim_launcher_sha256"),
        ("java_executable", "java_executable_sha256"),
        ("python_resolved_executable", "python_executable_sha256"),
        ("zstd_executable", "zstd_executable_sha256"),
    ):
        spelling = profile.get(path_key)
        raw_sha256 = profile.get(digest_key)
        if spelling is None and raw_sha256 is None:
            continue
        _add_external_authority(
            result,
            spelling=spelling,
            raw_sha256=raw_sha256,
            label=f"capture plan profile {path_key}",
        )

    raw_native_libraries = profile.get("native_runtime_libraries")
    if raw_native_libraries is not None:
        if not isinstance(raw_native_libraries, list) or len(
            raw_native_libraries
        ) != len(NATIVE_RUNTIME_LIBRARY_PATHS):
            raise BSimCaptureVerificationError(
                "capture plan native runtime-library authority is incomplete"
            )
        for ordinal, (raw, (expected_role, expected_path)) in enumerate(
            zip(
                raw_native_libraries,
                NATIVE_RUNTIME_LIBRARY_PATHS,
                strict=True,
            )
        ):
            if (
                not isinstance(raw, Mapping)
                or set(raw) != {"role", "path", "sha256"}
                or raw.get("role") != expected_role
                or raw.get("path") != expected_path
            ):
                raise BSimCaptureVerificationError(
                    f"capture plan native runtime library {ordinal} is malformed"
                )
            _add_external_authority(
                result,
                spelling=raw.get("path"),
                raw_sha256=raw.get("sha256"),
                label=f"capture plan native runtime library {expected_role}",
            )

    for role, expected_path in SEALED_TOOL_EXECUTABLE_PATHS:
        path_key = f"{role}_executable"
        digest_key = f"{path_key}_sha256"
        spelling = profile.get(path_key)
        raw_sha256 = profile.get(digest_key)
        if spelling is None and raw_sha256 is None:
            continue
        if spelling != expected_path:
            raise BSimCaptureVerificationError(
                f"capture plan sealed tool path differs: {role}"
            )
        _add_external_authority(
            result,
            spelling=spelling,
            raw_sha256=raw_sha256,
            label=f"capture plan sealed tool {role}",
        )

    if capture is not None:
        if project_root is None:
            raise BSimCaptureVerificationError(
                "capture external authority requires the project root"
            )
        _add_worker_fragment_authority(
            result,
            project_root=project_root,
            capture=capture,
            plan=plan,
            expected_sandbox_schema=_expected_worker_sandbox_schema(
                project_root=project_root,
                output=output,
                plan=plan,
            ),
        )
    return result


def _resolve_file_identity(
    project_root: Path,
    value: object,
    label: str,
    *,
    allowed_external_paths: Mapping[Path, str],
    expected_path: Path | None = None,
    allow_missing_bytes: bool = False,
    verified_identities: dict[Path, tuple[str, int]] | None = None,
) -> Path:
    reference = _mapping(value, label)
    spelling = reference.get("path")
    if not isinstance(spelling, str) or not spelling:
        raise BSimCaptureVerificationError(f"{label} lacks a path")
    candidate = Path(spelling)
    path = (
        candidate.resolve()
        if candidate.is_absolute()
        else (project_root / candidate).resolve()
    )
    expected_sha256 = _lower_hex(reference.get("sha256"), 64, f"{label} SHA-256")
    try:
        path.relative_to(project_root)
    except ValueError:
        external_sha256 = allowed_external_paths.get(path)
        if not candidate.is_absolute() or candidate != path or external_sha256 is None:
            raise BSimCaptureVerificationError(
                f"{label} references an unpinned external path: {path}"
            )
        if expected_sha256 != external_sha256:
            raise BSimCaptureVerificationError(
                f"{label} differs from its plan-pinned external identity"
            )
    if expected_path is not None and path != expected_path.resolve():
        raise BSimCaptureVerificationError(f"{label} path differs from the contract")
    expected_bytes = reference.get("bytes")
    if expected_bytes is None and not allow_missing_bytes:
        raise BSimCaptureVerificationError(f"{label} lacks a byte count")
    if expected_bytes is not None:
        expected_bytes = _nonnegative_int(expected_bytes, f"{label} byte count")
    previous = None if verified_identities is None else verified_identities.get(path)
    if previous is not None:
        if expected_sha256 != previous[0] or (
            expected_bytes is not None and expected_bytes != previous[1]
        ):
            raise BSimCaptureVerificationError(
                f"one file has conflicting provenance identities: {path}"
            )
        # Captures run under a read-only authority mount.  Re-stat duplicate
        # references to detect disappearance or size drift without repeatedly
        # hashing large runtime files duplicated in result and provenance.
        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_size != previous[1]
        ):
            raise BSimCaptureVerificationError(f"{label} file identity changed: {path}")
        return path
    if not path.is_file() or path.is_symlink():
        raise BSimCaptureVerificationError(f"{label} is unavailable or unsafe: {path}")
    observed_bytes = path.stat().st_size
    if (expected_bytes is not None and observed_bytes != expected_bytes) or sha256_file(
        path
    ) != expected_sha256:
        raise BSimCaptureVerificationError(f"{label} file identity changed: {path}")
    if verified_identities is not None:
        verified_identities[path] = (expected_sha256, observed_bytes)
    return path


def _walk_file_identities(
    value: object, trail: str = "capture"
) -> Iterable[tuple[str, object]]:
    if isinstance(value, dict):
        if "path" in value and "sha256" in value:
            yield trail, value
        for key, child in value.items():
            yield from _walk_file_identities(child, f"{trail}.{key}")
    elif isinstance(value, list):
        for ordinal, child in enumerate(value):
            yield from _walk_file_identities(child, f"{trail}[{ordinal}]")


def _verify_all_file_identities(
    project_root: Path,
    capture: Mapping[str, Any],
    provenance: Mapping[str, Any],
    plan: Mapping[str, Any],
    *,
    output: Path | None = None,
) -> int:
    allowed_external = _allowed_external_paths(
        plan, project_root=project_root, capture=capture, output=output
    )
    observed: dict[Path, tuple[str, int]] = {}
    count = 0
    for root_label, document in (("capture", capture), ("provenance", provenance)):
        for label, raw_reference in _walk_file_identities(document, root_label):
            reference = _mapping(raw_reference, label)
            _resolve_file_identity(
                project_root,
                reference,
                label,
                allowed_external_paths=allowed_external,
                allow_missing_bytes=label
                in {
                    "capture.fresh_import.inventory",
                    "provenance.fresh_import.inventory",
                },
                verified_identities=observed,
            )
            count += 1
    return count


def _verify_provenance_receipt(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> tuple[dict[str, Any], Path, int]:
    allowed_external = _allowed_external_paths(plan)
    receipt_path = _resolve_file_identity(
        project_root,
        capture.get("pre_cleanup_pass_receipt"),
        "capture provenance receipt",
        allowed_external_paths=allowed_external,
        expected_path=output / "evidence/capture-pass-before-cleanup.json",
    )
    provenance = _load_json(receipt_path, "capture provenance receipt")
    if (
        provenance.get("schema_version") != PROVENANCE_SCHEMA
        or provenance.get("status") != "pass"
    ):
        raise BSimCaptureVerificationError(
            "capture provenance receipt is not a passing supported receipt"
        )
    for receipt_key, capture_key in _PROVENANCE_BINDINGS.items():
        if receipt_key not in provenance:
            raise BSimCaptureVerificationError(
                f"capture provenance omits required binding: {receipt_key}"
            )
        if provenance[receipt_key] != capture.get(capture_key):
            raise BSimCaptureVerificationError(
                f"capture provenance differs from result: {receipt_key}"
            )
    capture_method = capture.get("capture_method")
    if capture_method == FRESH_CAPTURE_METHOD:
        if provenance.get("capture_method") != FRESH_CAPTURE_METHOD:
            raise BSimCaptureVerificationError(
                "fresh capture provenance omits its capture method"
            )
        source_cell = _mapping(capture.get("source_cell"), "capture source cell")
        expected_source = {
            "role": "sealed-object-authority",
            "cell_seal": source_cell.get("cell_seal"),
            "sealed_objects": capture.get("sealed_objects"),
        }
        fresh_bindings = {
            "code_identity": capture.get("code_identity"),
            "source_project": expected_source,
            "copied_project": capture.get("fresh_project_final"),
            "fresh_import": capture.get("fresh_import"),
            "program_inventory": capture.get("program_inventory"),
            "program_mapping": capture.get("program_mapping"),
            "profile_validation": capture.get("profile_validation"),
            "generation": capture.get("generation"),
            "retained_comparison": capture.get("retained_comparison"),
            "logs_manifest": capture.get("logs_manifest"),
        }
        profile = _mapping(plan.get("profile"), "capture plan profile")
        if sealed_runtime_requested(profile):
            fresh_bindings.update(
                {
                    "execution_manifest": capture.get("execution_manifest"),
                    "execution_environment": capture.get("execution_environment"),
                }
            )
        for receipt_key, expected in fresh_bindings.items():
            if receipt_key not in provenance or provenance[receipt_key] != expected:
                raise BSimCaptureVerificationError(
                    f"fresh capture provenance differs from result: {receipt_key}"
                )
        if capture.get("provenance_receipt") != capture.get("pre_cleanup_pass_receipt"):
            raise BSimCaptureVerificationError(
                "fresh capture has conflicting provenance receipt identities"
            )
    elif capture_method is None:
        legacy_bindings = {
            "source_project": "source",
            "copied_project": "copied_project_final",
        }
        for receipt_key, capture_key in legacy_bindings.items():
            if receipt_key in provenance and provenance[receipt_key] != capture.get(
                capture_key
            ):
                raise BSimCaptureVerificationError(
                    f"capture provenance differs from result: {receipt_key}"
                )
    else:
        raise BSimCaptureVerificationError(
            f"unsupported capture method: {capture_method!r}"
        )
    for receipt_key in ("source_project", "copied_project"):
        if receipt_key not in provenance:
            raise BSimCaptureVerificationError(
                f"capture provenance omits required binding: {receipt_key}"
            )
    identity_count = _verify_all_file_identities(
        project_root, capture, provenance, plan, output=output
    )
    return provenance, receipt_path, identity_count


def _safe_member_name(name: str) -> str:
    normalized = name.rstrip("/")
    path = PurePosixPath(normalized)
    if (
        not normalized
        or name.startswith("/")
        or path.is_absolute()
        or ".." in path.parts
        or "." in path.parts
        or path.as_posix() != normalized
    ):
        raise BSimCaptureVerificationError(f"bundle contains unsafe path: {name!r}")
    return normalized


def _allowed_bundle_file(name: str) -> bool:
    return (
        name in _REQUIRED_BUNDLE_FILES or _SIGNATURE_MEMBER.fullmatch(name) is not None
    )


def _extract_and_hash_bundle(
    bundle_path: Path,
    destination: Path,
    *,
    zstd_executable: Path,
    expected_zstd_sha256: str | None = None,
) -> dict[str, tuple[int, str]]:
    if expected_zstd_sha256 is not None and (
        zstd_executable.is_symlink()
        or not zstd_executable.is_file()
        or sha256_file(zstd_executable) != expected_zstd_sha256
    ):
        raise BSimCaptureVerificationError(
            "plan-pinned zstd executable changed immediately before decompression"
        )
    tar_path = destination.parent / "bundle.tar"
    with tar_path.open("xb") as stream:
        completed = subprocess.run(
            [
                str(zstd_executable),
                "--quiet",
                "--decompress",
                "--stdout",
                str(bundle_path),
            ],
            check=False,
            stdout=stream,
            stderr=subprocess.PIPE,
            text=False,
            env={
                "LC_ALL": "C",
                "LANG": "C",
                "TZ": "UTC",
                "TMPDIR": str(destination.parent),
                "TMP": str(destination.parent),
                "TEMP": str(destination.parent),
                "PATH": f"{zstd_executable.parent}:/usr/bin:/bin",
            },
        )
    if completed.returncode != 0:
        raise BSimCaptureVerificationError("capture bundle could not be decompressed")

    observed: dict[str, tuple[int, str]] = {}
    seen: set[str] = set()
    with tarfile.open(tar_path, "r:") as archive:
        for member in archive:
            name = _safe_member_name(member.name)
            if name in seen:
                raise BSimCaptureVerificationError(
                    f"bundle repeats a member path: {name}"
                )
            seen.add(name)
            if member.isdir():
                if name not in _ALLOWED_BUNDLE_DIRECTORIES:
                    raise BSimCaptureVerificationError(
                        f"bundle contains an unexpected directory: {name}"
                    )
                continue
            if not member.isfile() or not _allowed_bundle_file(name):
                raise BSimCaptureVerificationError(
                    f"bundle contains non-content or unexpected member: {name}"
                )
            source = archive.extractfile(member)
            if source is None:
                raise BSimCaptureVerificationError(
                    f"bundle member could not be read: {name}"
                )
            target = destination.joinpath(*PurePosixPath(name).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            size = 0
            with target.open("xb") as output_stream:
                while True:
                    block = source.read(1024 * 1024)
                    if not block:
                        break
                    size += len(block)
                    digest.update(block)
                    output_stream.write(block)
            if size != member.size:
                raise BSimCaptureVerificationError(
                    f"bundle member size changed while reading: {name}"
                )
            observed[name] = (size, digest.hexdigest())
    missing = sorted(_REQUIRED_BUNDLE_FILES - set(observed))
    if missing:
        raise BSimCaptureVerificationError(
            "bundle omits required content members: " + ", ".join(missing)
        )
    return observed


def _verify_content_manifest(
    *,
    project_root: Path,
    output: Path,
    bundle: Mapping[str, Any],
    extracted_root: Path,
    observed: Mapping[str, tuple[int, str]],
    plan: Mapping[str, Any],
) -> dict[str, Any]:
    embedded_path = extracted_root / "content-manifest.json"
    embedded = _load_json(embedded_path, "embedded bundle content manifest")
    if embedded.get("schema_version") != CONTENT_MANIFEST_SCHEMA:
        raise BSimCaptureVerificationError("unsupported bundle content manifest")
    rows = _list(embedded.get("members"), "bundle content-manifest members")
    expected: dict[str, tuple[int, str]] = {}
    for ordinal, raw_row in enumerate(rows):
        row = _mapping(raw_row, f"bundle content member {ordinal}")
        if set(row) != {"path", "bytes", "sha256"}:
            raise BSimCaptureVerificationError(
                "bundle content-manifest row has unsupported fields"
            )
        name = _safe_member_name(str(row.get("path", "")))
        if name == "content-manifest.json" or not _allowed_bundle_file(name):
            raise BSimCaptureVerificationError(
                f"content manifest names an unexpected member: {name}"
            )
        if name in expected:
            raise BSimCaptureVerificationError(
                f"content manifest repeats a member: {name}"
            )
        expected[name] = (
            _nonnegative_int(row.get("bytes"), f"bundle member {name} byte count"),
            _lower_hex(row.get("sha256"), 64, f"bundle member {name} SHA-256"),
        )
    actual_without_manifest = {
        name: identity
        for name, identity in observed.items()
        if name != "content-manifest.json"
    }
    if expected != actual_without_manifest:
        raise BSimCaptureVerificationError(
            "bundle bytes do not reproduce the embedded content manifest"
        )
    core = {"schema_version": CONTENT_MANIFEST_SCHEMA, "members": rows}
    content_sha256 = _semantic_digest(b"fidb-bsim-bundle-content", core)
    if embedded.get("content_sha256") != content_sha256:
        raise BSimCaptureVerificationError("bundle content digest is invalid")
    if bundle.get("content_sha256") != content_sha256:
        raise BSimCaptureVerificationError(
            "capture result content digest differs from the bundle"
        )
    if bundle.get("members") != len(observed):
        raise BSimCaptureVerificationError(
            "capture result bundle-member count differs from the bundle"
        )

    external_path = _resolve_file_identity(
        project_root,
        bundle.get("content_manifest"),
        "retained bundle content manifest",
        allowed_external_paths=_allowed_external_paths(plan),
        expected_path=output / "evidence/bundle-content-manifest.json",
    )
    if external_path.read_bytes() != embedded_path.read_bytes():
        raise BSimCaptureVerificationError(
            "retained content manifest differs from its embedded copy"
        )
    return embedded


def _verify_profile_files(
    plan: Mapping[str, Any], extracted_root: Path
) -> Mapping[str, Any]:
    profile = _mapping(plan.get("profile"), "capture plan profile")
    for relative, key in (
        ("profile/configuration.xml", "configuration_sha256"),
        ("profile/weights.xml", "weights_sha256"),
    ):
        expected = _lower_hex(profile.get(key), 64, f"profile {key}")
        if sha256_file(extracted_root / relative) != expected:
            raise BSimCaptureVerificationError(
                f"bundled profile member differs from the plan: {relative}"
            )
    return profile


def _ghidra_properties_identity(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BSimCaptureVerificationError(
            "Ghidra application properties are unreadable"
        ) from error
    properties: dict[str, str] = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        properties[name.strip()] = value.strip()
    version = properties.get("application.version", "")
    release = properties.get("application.release.name", "")
    build = properties.get("application.build.date", "")
    if not version or not release or not build:
        raise BSimCaptureVerificationError(
            "Ghidra application properties omit version, release, or build"
        )
    return {
        "version": " ".join((version, release)),
        "release": release,
        "build": build,
        "properties_sha256": sha256_file(path),
    }


def _runtime_manifest_bytes(root: Path) -> tuple[bytes, int]:
    if not root.is_dir() or root.is_symlink():
        raise BSimCaptureVerificationError(
            "plan-pinned Ghidra runtime root is unavailable or unsafe"
        )
    try:
        return regular_tree_manifest_payload(
            root,
            symlink_policy=GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY,
        )
    except BSimRuntimeError as error:
        raise BSimCaptureVerificationError(str(error)) from error


def _verify_v12_execution_manifest(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    profile: Mapping[str, Any],
) -> None:
    root_spelling = profile.get("ghidra_execution_root")
    if not isinstance(root_spelling, str) or not Path(root_spelling).is_absolute():
        raise BSimCaptureVerificationError(
            "capture plan lacks an absolute Ghidra execution root"
        )
    raw_root = Path(root_spelling)
    if raw_root.is_symlink() or not raw_root.is_dir():
        raise BSimCaptureVerificationError(
            "plan-pinned Ghidra execution root is unavailable or unsafe"
        )
    root = raw_root.resolve()
    wrapper = _mapping(
        capture.get("execution_manifest"), "capture Ghidra execution manifest"
    )
    if (
        profile.get("ghidra_execution_manifest_schema") != RUNTIME_MANIFEST_SCHEMA
        or profile.get("ghidra_execution_manifest_algorithm")
        != RUNTIME_MANIFEST_ALGORITHM
        or profile.get("ghidra_execution_manifest_path_spelling")
        != RUNTIME_MANIFEST_PATH_SPELLING
        or profile.get("ghidra_execution_manifest_symlink_policy")
        != GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY
        or profile.get("ghidra_execution_manifest_state") != RUNTIME_MANIFEST_STATE
        or wrapper.get("schema_version") != RUNTIME_MANIFEST_SCHEMA
        or wrapper.get("root") != root_spelling
        or wrapper.get("path_spelling") != RUNTIME_MANIFEST_PATH_SPELLING
        or wrapper.get("symlink_policy") != GHIDRA_EXECUTION_MANIFEST_SYMLINK_POLICY
    ):
        raise BSimCaptureVerificationError(
            "capture Ghidra execution-manifest contract differs from the plan"
        )
    manifest_path = _resolve_file_identity(
        project_root,
        wrapper.get("manifest"),
        "capture Ghidra execution manifest",
        allowed_external_paths={},
        expected_path=output / "profile/ghidra-execution.manifest",
    )
    payload, file_count = _runtime_manifest_bytes(root)
    expected_sha256 = _lower_hex(
        profile.get("ghidra_execution_manifest_sha256"),
        64,
        "plan Ghidra execution-manifest SHA-256",
    )
    manifest_reference = _mapping(
        wrapper.get("manifest"), "capture Ghidra execution manifest"
    )
    if (
        hashlib.sha256(payload).hexdigest() != expected_sha256
        or manifest_reference.get("sha256") != expected_sha256
        or manifest_path.read_bytes() != payload
        or wrapper.get("files") != file_count
    ):
        raise BSimCaptureVerificationError(
            "Ghidra execution-root manifest differs from the plan"
        )
    object_relative = _safe_relative_path(
        profile.get("ghidra_execution_manifest_object_key"),
        "plan Ghidra execution-manifest object key",
    )
    object_path = _regular_beneath(
        project_root,
        object_relative,
        "plan Ghidra execution-manifest object",
    )
    captured_object = _mapping(
        wrapper.get("authority_object"),
        "capture Ghidra execution-manifest authority object",
    )
    captured_path = _resolve_file_identity(
        project_root,
        captured_object,
        "capture Ghidra execution-manifest authority object",
        allowed_external_paths={},
        expected_path=object_path,
    )
    if (
        sha256_file(object_path) != expected_sha256
        or object_path.read_bytes() != payload
        or captured_object.get("sha256") != expected_sha256
        or captured_path.read_bytes() != payload
    ):
        raise BSimCaptureVerificationError(
            "Ghidra execution-manifest CAS object differs from the installed tree"
        )


def _verify_v12_runtime_and_worker(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> None:
    profile = _mapping(plan.get("profile"), "capture plan profile")
    try:
        expected_runtime = validate_sealed_runtime_profile(
            profile,
            project_root,
            require_current_python=False,
            require_isolated_python=False,
        )
    except BSimRuntimeError as error:
        raise BSimCaptureVerificationError(str(error)) from error
    if expected_runtime is None:
        return
    environment = _mapping(
        capture.get("execution_environment"), "capture execution environment"
    )
    if environment.get("sealed_runtime") != expected_runtime:
        raise BSimCaptureVerificationError(
            "capture sealed-runtime identity differs from the plan"
        )
    _verify_v12_execution_manifest(
        project_root=project_root,
        output=output,
        capture=capture,
        profile=profile,
    )
    worker = environment.get("worker_runtime")
    if profile.get("require_worker_cgroup_evidence") is True:
        wrapper = _mapping(worker, "capture worker runtime evidence")
        evidence_path = _resolve_file_identity(
            project_root,
            wrapper.get("file"),
            "capture worker runtime evidence",
            allowed_external_paths={},
        )
        document = _load_json(evidence_path, "capture worker runtime evidence")
        if (
            document != wrapper.get("document")
            or document.get("schema_version") != "fidb-bsim-worker-runtime/v1"
            or document.get("status") != "pass"
        ):
            raise BSimCaptureVerificationError(
                "capture worker runtime evidence is not a passing bound receipt"
            )
    elif worker is not None:
        raise BSimCaptureVerificationError(
            "capture records unrequested worker runtime evidence"
        )


def _verify_fresh_profile_and_runtime(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> None:
    """Recompute the plan-pinned native profile and runtime trust boundary."""

    profile = _mapping(plan.get("profile"), "capture plan profile")
    validation = _mapping(
        capture.get("profile_validation"), "capture profile validation"
    )
    if validation.get("profile_id") != profile.get("id"):
        raise BSimCaptureVerificationError(
            "capture profile validation differs from the plan"
        )

    properties_spelling = profile.get("ghidra_application_properties")
    if (
        not isinstance(properties_spelling, str)
        or not Path(properties_spelling).is_absolute()
    ):
        raise BSimCaptureVerificationError(
            "capture plan lacks an absolute Ghidra application-properties path"
        )
    raw_properties_path = Path(properties_spelling)
    if raw_properties_path.is_symlink() or not raw_properties_path.is_file():
        raise BSimCaptureVerificationError(
            "plan-pinned Ghidra application properties are unavailable or unsafe"
        )
    properties_path = raw_properties_path.resolve()
    expected_properties_sha256 = _lower_hex(
        profile.get("ghidra_application_properties_sha256"),
        64,
        "plan Ghidra application-properties SHA-256",
    )
    actual_ghidra = _ghidra_properties_identity(properties_path)
    expected_ghidra = {
        "version": profile.get("ghidra_version"),
        "release": actual_ghidra["release"],
        "build": profile.get("ghidra_build"),
        "properties_sha256": expected_properties_sha256,
    }
    if actual_ghidra != expected_ghidra or validation.get("ghidra") != expected_ghidra:
        raise BSimCaptureVerificationError(
            "Ghidra version, build, or application properties differ from the plan"
        )

    files = _mapping(validation.get("files"), "capture profile files")
    if set(files) != set(_PROFILE_FILES):
        raise BSimCaptureVerificationError(
            "capture profile file identity set is incomplete or unsupported"
        )
    allowed_external = _allowed_external_paths(plan)
    for path_key, digest_key in _PROFILE_FILES.items():
        spelling = profile.get(path_key)
        if not isinstance(spelling, str) or not Path(spelling).is_absolute():
            raise BSimCaptureVerificationError(
                f"capture plan lacks an absolute profile path: {path_key}"
            )
        raw_expected_path = Path(spelling)
        if raw_expected_path.is_symlink() or not raw_expected_path.is_file():
            raise BSimCaptureVerificationError(
                f"plan-pinned profile path is unavailable or unsafe: {path_key}"
            )
        expected_path = raw_expected_path.resolve()
        expected_sha256 = _lower_hex(
            profile.get(digest_key), 64, f"plan profile {path_key} SHA-256"
        )
        reference = _mapping(files.get(path_key), f"capture profile {path_key}")
        reference_spelling = reference.get("path")
        if (
            not isinstance(reference_spelling, str)
            or Path(reference_spelling).is_symlink()
            or reference_spelling != spelling
        ):
            raise BSimCaptureVerificationError(
                f"capture profile {path_key} path is unavailable or unsafe"
            )
        observed_path = _resolve_file_identity(
            project_root,
            reference,
            f"capture profile {path_key}",
            allowed_external_paths=allowed_external,
            expected_path=expected_path,
        )
        if (
            reference.get("sha256") != expected_sha256
            or sha256_file(observed_path) != expected_sha256
        ):
            raise BSimCaptureVerificationError(
                f"capture profile {path_key} differs from the plan"
            )

    runtime_spelling = profile.get("ghidra_runtime_root")
    if (
        not isinstance(runtime_spelling, str)
        or not Path(runtime_spelling).is_absolute()
    ):
        raise BSimCaptureVerificationError(
            "capture plan lacks an absolute Ghidra runtime root"
        )
    raw_runtime_root = Path(runtime_spelling)
    if raw_runtime_root.is_symlink() or not raw_runtime_root.is_dir():
        raise BSimCaptureVerificationError(
            "plan-pinned Ghidra runtime root is unavailable or unsafe"
        )
    runtime_root = raw_runtime_root.resolve()
    runtime = _mapping(capture.get("runtime_manifest"), "capture runtime manifest")
    captured_runtime_spelling = runtime.get("root")
    expected_schema = profile.get("ghidra_runtime_manifest_schema")
    expected_spelling = profile.get("ghidra_runtime_manifest_path_spelling")
    expected_algorithm = (
        "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
    )
    if (
        expected_schema != RUNTIME_MANIFEST_SCHEMA
        or profile.get("ghidra_runtime_manifest_algorithm") != expected_algorithm
        or expected_spelling != "dot-slash-prefixed-posix-relative-paths"
        or runtime.get("schema_version") != expected_schema
        or captured_runtime_spelling != runtime_spelling
        or Path(str(captured_runtime_spelling)).is_symlink()
        or runtime.get("path_spelling") != expected_spelling
    ):
        raise BSimCaptureVerificationError(
            "capture runtime-manifest contract differs from the plan"
        )
    manifest_path = _resolve_file_identity(
        project_root,
        runtime.get("manifest"),
        "capture Ghidra runtime manifest",
        allowed_external_paths={},
        expected_path=output / "profile/ghidra-runtime.manifest",
    )
    expected_manifest_sha256 = _lower_hex(
        profile.get("ghidra_runtime_manifest_sha256"),
        64,
        "plan Ghidra runtime-manifest SHA-256",
    )
    manifest_reference = _mapping(
        runtime.get("manifest"), "capture Ghidra runtime manifest"
    )
    payload, file_count = _runtime_manifest_bytes(runtime_root)
    actual_manifest_sha256 = hashlib.sha256(payload).hexdigest()
    if (
        manifest_reference.get("sha256") != expected_manifest_sha256
        or actual_manifest_sha256 != expected_manifest_sha256
        or manifest_path.read_bytes() != payload
        or runtime.get("files") != file_count
    ):
        raise BSimCaptureVerificationError(
            "Ghidra runtime manifest differs from the plan-pinned runtime"
        )

    if profile.get("ghidra_runtime_manifest_state") != (
        "materialized-and-sha256-verified"
    ):
        raise BSimCaptureVerificationError(
            "Ghidra runtime-manifest materialization state differs from the plan"
        )
    object_relative = _safe_relative_path(
        profile.get("ghidra_runtime_manifest_object_key"),
        "plan Ghidra runtime-manifest object key",
    )
    object_path = _regular_beneath(
        project_root,
        object_relative,
        "plan Ghidra runtime-manifest object",
    )
    captured_object = _mapping(
        runtime.get("authority_object"),
        "capture Ghidra runtime-manifest authority object",
    )
    captured_object_path = _resolve_file_identity(
        project_root,
        captured_object,
        "capture Ghidra runtime-manifest authority object",
        allowed_external_paths={},
        expected_path=object_path,
    )
    if (
        sha256_file(object_path) != expected_manifest_sha256
        or object_path.read_bytes() != payload
        or captured_object.get("sha256") != expected_manifest_sha256
        or captured_object_path.read_bytes() != payload
    ):
        raise BSimCaptureVerificationError(
            "Ghidra runtime-manifest object differs from the plan-pinned runtime"
        )

    launcher_spelling = profile.get("bsim_launcher")
    if (
        not isinstance(launcher_spelling, str)
        or not Path(launcher_spelling).is_absolute()
    ):
        raise BSimCaptureVerificationError(
            "capture plan lacks an absolute official BSim launcher path"
        )
    raw_launcher = Path(launcher_spelling)
    launcher_root = (
        Path(str(profile.get("ghidra_execution_root"))).resolve()
        if sealed_runtime_requested(profile)
        else runtime_root.parent
    )
    launcher = launcher_root / "support/bsim"
    expected_launcher_sha256 = _lower_hex(
        profile.get("bsim_launcher_sha256"),
        64,
        "plan official BSim launcher SHA-256",
    )
    launcher_identity = _mapping(
        validation.get("bsim_launcher_identity"),
        "capture official BSim launcher identity",
    )
    observed_launcher = _resolve_file_identity(
        project_root,
        launcher_identity,
        "capture official BSim launcher identity",
        allowed_external_paths=_allowed_external_paths(plan),
        expected_path=raw_launcher,
    )
    if (
        raw_launcher.is_symlink()
        or raw_launcher.resolve() != launcher.resolve()
        or validation.get("bsim_launcher") != str(launcher.resolve())
        or launcher_identity.get("path") != launcher_spelling
        or Path(str(launcher_identity.get("path", ""))).is_symlink()
        or not launcher.is_file()
        or launcher.is_symlink()
        or not os.access(launcher, os.X_OK)
        or launcher_identity.get("sha256") != expected_launcher_sha256
        or sha256_file(observed_launcher) != expected_launcher_sha256
        or profile.get("exporter_sha256") != profile.get("bsim_jar_sha256")
    ):
        raise BSimCaptureVerificationError(
            "official BSim launcher or exporter differs from the plan-pinned profile"
        )


def _verify_fresh_generation(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> None:
    """Bind the successful official exporter invocation to the fresh project."""

    profile = _mapping(plan.get("profile"), "capture plan profile")
    validation = _mapping(
        capture.get("profile_validation"), "capture profile validation"
    )
    fresh_import = _mapping(capture.get("fresh_import"), "fresh import evidence")
    receipt_path = _resolve_file_identity(
        project_root,
        fresh_import.get("receipt"),
        "fresh import receipt for generation",
        allowed_external_paths={},
        expected_path=output / "evidence/fresh-import-receipt.json",
    )
    receipt = _load_json(receipt_path, "fresh import receipt for generation")
    project = _mapping(receipt.get("project"), "fresh generation project")
    project_name = project.get("name")
    project_parent = output / "work/project"
    if (
        project.get("parent") != str(project_parent.resolve())
        or not isinstance(project_name, str)
        or not project_name
        or Path(project_name).name != project_name
    ):
        raise BSimCaptureVerificationError(
            "fresh generation identifies another Ghidra project"
        )
    launcher = validation.get("bsim_launcher")
    configuration_name = profile.get("configuration_name")
    if not isinstance(launcher, str) or not isinstance(configuration_name, str):
        raise BSimCaptureVerificationError(
            "fresh generation lacks its plan-pinned launcher or configuration"
        )
    expected_command = [
        launcher,
        "generatesigs",
        "ghidra:" + str((project_parent / project_name).resolve()),
        str((output / "work/signatures").resolve()),
        "--config",
        configuration_name,
        "--overwrite",
    ]
    generation = _mapping(capture.get("generation"), "fresh generation result")
    process_group = _mapping(
        generation.get("process_group"), "fresh generation process group"
    )
    if (
        generation.get("command") != expected_command
        or generation.get("returncode") != 0
        or generation.get("observed_process_returncode") != 0
        or generation.get("timed_out") is not False
        or generation.get("external_signal") is not None
        or process_group.get("cleanup_confirmed") is not True
        or isinstance(generation.get("timeout_seconds"), bool)
        or not isinstance(generation.get("timeout_seconds"), int)
        or generation["timeout_seconds"] <= 0
    ):
        raise BSimCaptureVerificationError(
            "fresh official BSim generation command or result differs"
        )
    _resolve_file_identity(
        project_root,
        generation.get("log"),
        "fresh generation log",
        allowed_external_paths={},
        expected_path=output / "logs/generatesigs.log",
    )


def guard_md5_identity_rows(
    rows: Iterable[Mapping[str, Any]],
) -> dict[str, tuple[str, str]]:
    """Reject one Ghidra MD5 associated with divergent cryptographic identity."""

    result: dict[str, tuple[str, str]] = {}
    for ordinal, row in enumerate(rows):
        executable_md5 = _lower_hex(
            row.get("executable_md5"), 32, f"Program {ordinal} executable MD5"
        )
        identity = (
            _lower_hex(row.get("input_sha256"), 64, f"Program {ordinal} input SHA-256"),
            _lower_hex(
                row.get("semantic_sha256"),
                64,
                f"Program {ordinal} semantic SHA-256",
            ),
        )
        previous = result.setdefault(executable_md5, identity)
        if previous != identity:
            raise BSimCaptureVerificationError(
                "one executable MD5 maps to different input or semantic SHA-256 values"
            )
    return result


def _verify_reconciliation(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    normalized: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, tuple[str, str]]]:
    wrapper = _mapping(capture.get("reconciliation"), "capture reconciliation")
    evidence_path = _resolve_file_identity(
        project_root,
        wrapper.get("evidence"),
        "capture reconciliation evidence",
        allowed_external_paths=_allowed_external_paths(plan),
        expected_path=output / "evidence/reconciliation.json",
    )
    document = _load_json(evidence_path, "capture reconciliation evidence")
    if (
        document.get("schema_version") != RECONCILIATION_SCHEMA
        or document.get("status") not in {"pass", "partial"}
        or document.get("profile_semantic_sha256") != normalized.get("semantic_sha256")
        or document.get("vector_hash_collision_count") != 0
    ):
        raise BSimCaptureVerificationError(
            "capture reconciliation does not describe a passing exact profile"
        )
    core_keys = {
        "schema_version",
        "status",
        "profile_semantic_sha256",
        "totals",
        "ineligible_reasons",
        "vector_hash_collision_count",
        "programs",
    }
    if set(document) != core_keys | {"reconciliation_sha256"}:
        raise BSimCaptureVerificationError(
            "capture reconciliation has unsupported or missing fields"
        )
    core = {key: document[key] for key in core_keys}
    reconciliation_sha256 = _semantic_digest(b"fidb-bsim-reconciliation", core)
    if (
        document.get("reconciliation_sha256") != reconciliation_sha256
        or wrapper.get("sha256") != reconciliation_sha256
        or wrapper.get("status") != document.get("status")
        or wrapper.get("totals") != document.get("totals")
    ):
        raise BSimCaptureVerificationError(
            "capture reconciliation digest or summary differs from its evidence"
        )
    programs = [
        _mapping(row, f"reconciliation Program {ordinal}")
        for ordinal, row in enumerate(
            _list(document.get("programs"), "reconciliation Programs")
        )
    ]
    totals = _mapping(document.get("totals"), "reconciliation totals")
    expected_totals = {
        "programs_expected": len(programs),
        "programs_vectorized": sum(
            row.get("status")
            in {"vectorized", "partial-vectorized", "incomplete-vectorized"}
            for row in programs
        ),
        "programs_zero_signature": sum(
            row.get("status") == "zero-signature" for row in programs
        ),
        "functions_total": sum(
            _nonnegative_int(
                row.get("functions_total"),
                f"reconciliation Program {ordinal} functions_total",
            )
            for ordinal, row in enumerate(programs)
        ),
        "functions_eligible": sum(
            _nonnegative_int(
                row.get("functions_eligible"),
                f"reconciliation Program {ordinal} functions_eligible",
            )
            for ordinal, row in enumerate(programs)
        ),
        "signatures_emitted": sum(
            _nonnegative_int(
                row.get("signatures_emitted"),
                f"reconciliation Program {ordinal} signatures_emitted",
            )
            for ordinal, row in enumerate(programs)
        ),
        "functions_flagged": sum(
            _nonnegative_int(
                row.get("functions_flagged"),
                f"reconciliation Program {ordinal} functions_flagged",
            )
            for ordinal, row in enumerate(programs)
        ),
        "callgraph_edges": sum(
            _nonnegative_int(
                row.get("callgraph_edges"),
                f"reconciliation Program {ordinal} callgraph_edges",
            )
            for ordinal, row in enumerate(programs)
        ),
        "function_errors": sum(
            _nonnegative_int(
                row.get("function_errors"),
                f"reconciliation Program {ordinal} function_errors",
            )
            for ordinal, row in enumerate(programs)
        ),
        "explicit_function_omissions": sum(
            len(
                _list(
                    row.get("explicit_function_omissions"),
                    f"reconciliation Program {ordinal} explicit omissions",
                )
            )
            for ordinal, row in enumerate(programs)
        ),
        "unexplained_function_errors": sum(
            len(
                _list(
                    row.get("unexplained_missing_functions"),
                    f"reconciliation Program {ordinal} unexplained missing",
                )
            )
            + len(
                _list(
                    row.get("unexpected_emitted_functions"),
                    f"reconciliation Program {ordinal} unexpected emitted",
                )
            )
            for ordinal, row in enumerate(programs)
        ),
    }
    if totals != expected_totals:
        raise BSimCaptureVerificationError(
            "reconciliation totals do not exactly reproduce its Program rows"
        )
    try:
        expected_admission = reconciliation_admission(
            document,
            _mapping(plan.get("admission"), "capture plan admission"),
            source_cell=_mapping(capture.get("source_cell"), "capture source cell"),
        )
    except BSimEvidenceError as error:
        raise BSimCaptureVerificationError(
            f"reconciliation is outside the reviewed admission policy: {error}"
        ) from error
    if wrapper.get("admission") != expected_admission:
        raise BSimCaptureVerificationError(
            "capture reconciliation admission differs from reviewed policy"
        )
    identities = guard_md5_identity_rows(programs)
    semantic_by_md5 = {
        str(row["semantic"]["executable"]["executable_md5"]): str(
            row["semantic_sha256"]
        )
        for row in _list(normalized.get("programs"), "normalized Programs")
    }
    reconciliation_by_md5 = {str(row.get("executable_md5")): row for row in programs}
    for executable_md5, semantic_sha256 in semantic_by_md5.items():
        row = reconciliation_by_md5.get(executable_md5)
        if row is None or row.get("semantic_sha256") != semantic_sha256:
            raise BSimCaptureVerificationError(
                "reconciliation Program semantics differ from the bundle"
            )
    for row in programs:
        if (
            row.get("status") in {"vectorized", "partial-vectorized"}
            and str(row.get("executable_md5")) not in semantic_by_md5
        ):
            raise BSimCaptureVerificationError(
                "reconciliation claims a vectorized Program absent from the bundle"
            )
    return document, identities


def _verify_input_objects(
    *,
    output: Path,
    capture: Mapping[str, Any],
    md5_identities: Mapping[str, tuple[str, str]],
) -> None:
    inputs = _mapping(capture.get("input_objects"), "capture input objects")
    rows = _list(inputs.get("objects"), "capture input-object rows")
    observed: dict[str, Path] = {}
    for ordinal, raw_row in enumerate(rows):
        row = _mapping(raw_row, f"capture input object {ordinal}")
        digest = _lower_hex(
            row.get("sha256"), 64, f"capture input object {ordinal} SHA-256"
        )
        object_key = row.get("object_key")
        path = _inside(output / "inputs", object_key, f"capture input object {ordinal}")
        if not path.is_file() or path.is_symlink():
            raise BSimCaptureVerificationError(
                f"retained capture input is unavailable or unsafe: {path}"
            )
        if (
            path.stat().st_size
            != _nonnegative_int(
                row.get("bytes"), f"capture input object {ordinal} byte count"
            )
            or sha256_file(path) != digest
        ):
            raise BSimCaptureVerificationError(
                f"retained capture input failed SHA-256 verification: {path}"
            )
        if digest in observed:
            raise BSimCaptureVerificationError(
                "capture input-object list repeats a SHA-256 object"
            )
        observed[digest] = path
    expected = {identity[0] for identity in md5_identities.values()}
    if set(observed) != expected:
        raise BSimCaptureVerificationError(
            "retained input-object set differs from reconciled Program identities"
        )
    for executable_md5, (input_sha256, _) in md5_identities.items():
        digest = hashlib.md5(usedforsecurity=False)
        with observed[input_sha256].open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != executable_md5:
            raise BSimCaptureVerificationError(
                "Ghidra executable MD5 differs from the retained SHA-256-bound input"
            )


def _verify_h2_round_trip(
    capture: Mapping[str, Any], normalized: Mapping[str, Any]
) -> None:
    h2 = _mapping(capture.get("h2_round_trip"), "capture H2 round trip")
    expected = {
        "status": "pass",
        "dump_mode": "single-process-bulk-signatures",
        "dump_process_count": 1,
        "semantic_sha256": normalized.get("semantic_sha256"),
        "program_count": normalized.get("program_count"),
        "signature_count": normalized.get("signature_count"),
        "omitted_function_count": normalized.get("omitted_function_count"),
    }
    for key, value in expected.items():
        if h2.get(key) != value:
            raise BSimCaptureVerificationError(
                f"H2 round trip differs from independently derived semantics: {key}"
            )
    commands = h2.get("commands")
    if not isinstance(commands, list) or len(commands) != 3:
        raise BSimCaptureVerificationError(
            "H2 round trip must use create, commit, and one bulk dump process"
        )
    bulk_command = _mapping(commands[2], "H2 bulk dump command")
    argv = bulk_command.get("command")
    if (
        not isinstance(argv, list)
        or not any(
            isinstance(value, str) and Path(value).name == "bsim_bulk_dumpsigs.py"
            for value in argv
        )
        or bulk_command.get("returncode") != 0
    ):
        raise BSimCaptureVerificationError("H2 bulk dump command evidence differs")


def _verify_fresh_code_identity(
    *,
    project_root: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> None:
    code_identity = _mapping(capture.get("code_identity"), "fresh code identity")
    execution = _mapping(plan.get("execution"), "capture plan execution")
    profile = _mapping(plan.get("profile"), "capture plan profile")
    expected_identity = dict(_FRESH_CODE_IDENTITY)
    if sealed_runtime_requested(profile):
        expected_identity.update(_V12_CODE_IDENTITY)
    if set(code_identity) != set(expected_identity):
        raise BSimCaptureVerificationError(
            "fresh capture code identity is incomplete or has unsupported entries"
        )
    for key, relative in expected_identity.items():
        reference = _mapping(code_identity.get(key), f"fresh code identity {key}")
        path = _resolve_file_identity(
            project_root,
            reference,
            f"fresh code identity {key}",
            allowed_external_paths={},
            expected_path=project_root / relative,
        )
        expected_sha256 = _lower_hex(
            execution.get(f"{key}_sha256"), 64, f"capture plan {key} SHA-256"
        )
        if (
            execution.get(key) != relative
            or reference.get("sha256") != expected_sha256
            or sha256_file(path) != expected_sha256
        ):
            raise BSimCaptureVerificationError(
                f"fresh capture code identity differs from the plan: {key}"
            )


def _verify_logs_manifest(
    *, project_root: Path, output: Path, capture: Mapping[str, Any]
) -> None:
    wrapper = _mapping(capture.get("logs_manifest"), "capture logs manifest")
    if (
        wrapper.get("schema_version") != RUNTIME_MANIFEST_SCHEMA
        or wrapper.get("root") != str((output / "logs").resolve())
        or wrapper.get("path_spelling") != "dot-slash-prefixed-posix-relative-paths"
    ):
        raise BSimCaptureVerificationError("capture logs manifest contract differs")
    manifest_path = _resolve_file_identity(
        project_root,
        wrapper.get("manifest"),
        "capture logs manifest file",
        allowed_external_paths={},
        expected_path=output / "evidence/logs.manifest",
    )
    try:
        lines = manifest_path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BSimCaptureVerificationError(
            "capture logs manifest is unreadable"
        ) from error
    expected_count = _positive_int(wrapper.get("files"), "capture log count")
    if len(lines) != expected_count:
        raise BSimCaptureVerificationError("capture logs manifest count differs")
    observed: list[tuple[bytes, Path]] = []
    names: set[str] = set()
    for ordinal, line in enumerate(lines, start=1):
        try:
            digest, spelling = line.split("  ", 1)
        except ValueError as error:
            raise BSimCaptureVerificationError(
                f"capture log manifest row {ordinal} is malformed"
            ) from error
        _lower_hex(digest, 64, f"capture log {ordinal} SHA-256")
        if not spelling.startswith("./") or spelling in names:
            raise BSimCaptureVerificationError(
                f"capture log manifest row {ordinal} has an unsafe path"
            )
        relative = _safe_relative_path(
            spelling[2:], f"capture log manifest row {ordinal} path"
        )
        log_path = _regular_beneath(
            output / "logs", relative, f"capture log manifest row {ordinal}"
        )
        if sha256_file(log_path) != digest:
            raise BSimCaptureVerificationError(
                f"capture log manifest row {ordinal} digest differs"
            )
        names.add(spelling)
        observed.append((spelling.encode("utf-8"), log_path))
    if observed != sorted(observed, key=lambda row: row[0]):
        raise BSimCaptureVerificationError("capture logs manifest is not ordered")
    actual = {
        path.resolve()
        for path in (output / "logs").rglob("*")
        if path.is_file() and not path.is_symlink()
    }
    if {path for _, path in observed} != actual:
        raise BSimCaptureVerificationError(
            "capture logs manifest does not cover the exact retained logs"
        )


def _verify_sealed_inventory(
    *, project_root: Path, output: Path, capture: Mapping[str, Any]
) -> tuple[dict[str, Any], list[Mapping[str, Any]]]:
    wrapper = _mapping(capture.get("sealed_objects"), "sealed-object evidence")
    inventory_path = _resolve_file_identity(
        project_root,
        wrapper.get("inventory"),
        "sealed-object inventory",
        allowed_external_paths={},
        expected_path=output / "evidence/sealed-object-inventory.json",
    )
    document = _load_json(inventory_path, "sealed-object inventory")
    expected_keys = {
        "schema_version",
        "cell_seal_sha256",
        "object_count",
        "object_bytes",
        "objects",
        "cell_seal",
        "attempt_root",
        "inventory_sha256",
    }
    if (
        set(document) != expected_keys
        or document.get("schema_version") != SEALED_INVENTORY_SCHEMA
    ):
        raise BSimCaptureVerificationError(
            "sealed-object inventory has an invalid shape"
        )
    rows = [
        _mapping(row, f"sealed object {ordinal}")
        for ordinal, row in enumerate(
            _list(document.get("objects"), "sealed-object inventory rows"), start=1
        )
    ]
    object_count = _positive_int(
        document.get("object_count"), "sealed-object inventory count"
    )
    if len(rows) != object_count:
        raise BSimCaptureVerificationError(
            "sealed-object inventory row count differs from its summary"
        )
    source_cell = _mapping(capture.get("source_cell"), "capture source cell")
    cell_seal_reference = _mapping(
        source_cell.get("cell_seal"), "capture source cell seal"
    )
    cell_seal_path = _resolve_file_identity(
        project_root,
        cell_seal_reference,
        "capture source cell seal",
        allowed_external_paths={},
    )
    if (
        document.get("cell_seal_sha256") != cell_seal_reference.get("sha256")
        or _inside(project_root, document.get("cell_seal"), "sealed cell seal")
        != cell_seal_path
    ):
        raise BSimCaptureVerificationError(
            "sealed-object inventory differs from its source cell seal"
        )
    attempt_relative = _safe_relative_path(
        document.get("attempt_root"), "sealed attempt root"
    )
    if (
        project_root.joinpath(*attempt_relative.parts)
    ).resolve() != cell_seal_path.parent.parent:
        raise BSimCaptureVerificationError(
            "sealed-object inventory identifies another attempt root"
        )

    object_bytes = 0
    names: set[str] = set()
    source_paths: set[Path] = set()
    row_keys = {
        "position",
        "attempt_relative_path",
        "project_relative_path",
        "import_name",
        "bytes",
        "sha256",
        "executable_md5",
    }
    for position, row in enumerate(rows, start=1):
        if set(row) != row_keys or row.get("position") != position:
            raise BSimCaptureVerificationError(
                "sealed-object inventory positions or row shape are invalid"
            )
        attempt_path = _safe_relative_path(
            row.get("attempt_relative_path"), f"sealed object {position} attempt path"
        )
        project_path = _safe_relative_path(
            row.get("project_relative_path"), f"sealed object {position} project path"
        )
        expected_project_path = PurePosixPath(
            *attempt_relative.parts, *attempt_path.parts
        )
        if project_path != expected_project_path:
            raise BSimCaptureVerificationError(
                f"sealed object {position} project and attempt paths differ"
            )
        source = _regular_beneath(
            project_root, project_path, f"sealed object {position}"
        )
        byte_count = _positive_int(
            row.get("bytes"), f"sealed object {position} byte count"
        )
        sha256 = _lower_hex(row.get("sha256"), 64, f"sealed object {position} SHA-256")
        executable_md5 = _lower_hex(
            row.get("executable_md5"), 32, f"sealed object {position} MD5"
        )
        import_name = row.get("import_name")
        if (
            not isinstance(import_name, str)
            or import_name != f"{position:04d}-{source.name}"
            or import_name in names
            or source in source_paths
        ):
            raise BSimCaptureVerificationError(
                f"sealed object {position} has an ambiguous import identity"
            )
        if (
            source.stat().st_size != byte_count
            or sha256_file(source) != sha256
            or _md5_file(source) != executable_md5
        ):
            raise BSimCaptureVerificationError(
                f"sealed object {position} bytes differ from the inventory"
            )
        names.add(import_name)
        source_paths.add(source)
        object_bytes += byte_count
    if document.get("object_bytes") != object_bytes:
        raise BSimCaptureVerificationError(
            "sealed-object inventory byte total differs from its rows"
        )
    core = {
        key: document[key]
        for key in (
            "schema_version",
            "cell_seal_sha256",
            "object_count",
            "object_bytes",
            "objects",
        )
    }
    inventory_sha256 = _canonical_evidence_digest(
        b"fidb-bsim-sealed-object-inventory\x00v1\x00", core
    )
    if (
        document.get("inventory_sha256") != inventory_sha256
        or wrapper.get("inventory_sha256") != inventory_sha256
        or wrapper.get("object_count") != object_count
        or wrapper.get("object_bytes") != object_bytes
    ):
        raise BSimCaptureVerificationError(
            "sealed-object inventory semantic identity differs from its result"
        )
    return document, rows


def _verify_staged_inventory(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    sealed: Mapping[str, Any],
    sealed_rows: list[Mapping[str, Any]],
) -> tuple[dict[str, Any], list[Mapping[str, Any]], Path]:
    wrapper = _mapping(capture.get("sealed_objects"), "sealed-object evidence")
    staged_path = _resolve_file_identity(
        project_root,
        wrapper.get("staged_inventory"),
        "staged-object inventory",
        allowed_external_paths={},
        expected_path=output / "evidence/staged-object-inventory.json",
    )
    document = _load_json(staged_path, "staged-object inventory")
    expected_keys = {
        "schema_version",
        "source_inventory_sha256",
        "object_count",
        "object_bytes",
        "objects",
        "inventory_sha256",
    }
    if (
        set(document) != expected_keys
        or document.get("schema_version") != STAGED_INVENTORY_SCHEMA
    ):
        raise BSimCaptureVerificationError(
            "staged-object inventory has an invalid shape"
        )
    rows = [
        _mapping(row, f"staged object {ordinal}")
        for ordinal, row in enumerate(
            _list(document.get("objects"), "staged-object inventory rows"), start=1
        )
    ]
    if (
        document.get("source_inventory_sha256") != sealed.get("inventory_sha256")
        or document.get("object_count") != len(sealed_rows)
        or len(rows) != len(sealed_rows)
        or document.get("object_bytes") != sealed.get("object_bytes")
    ):
        raise BSimCaptureVerificationError(
            "staged-object inventory differs from the sealed inventory"
        )
    row_keys = {"position", "name", "path", "bytes", "sha256", "executable_md5"}
    for position, (sealed_row, staged_row) in enumerate(
        zip(sealed_rows, rows, strict=True), start=1
    ):
        expected = {
            "position": position,
            "name": sealed_row.get("import_name"),
            "bytes": sealed_row.get("bytes"),
            "sha256": sealed_row.get("sha256"),
            "executable_md5": sealed_row.get("executable_md5"),
        }
        if set(staged_row) != row_keys or any(
            staged_row.get(key) != value for key, value in expected.items()
        ):
            raise BSimCaptureVerificationError(
                f"staged object {position} differs from its sealed object"
            )
        raw_path = staged_row.get("path")
        if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
            raise BSimCaptureVerificationError(
                f"staged object {position} path is not absolute"
            )
        expected_path = output / "work/inputs" / str(staged_row["name"])
        candidate = Path(raw_path)
        if candidate.resolve() != expected_path.resolve():
            raise BSimCaptureVerificationError(
                f"staged object {position} is outside the isolated import root"
            )
        if not candidate.exists() and not candidate.is_symlink():
            raise BSimCaptureVerificationError(
                f"staged object {position} is missing from retained work"
            )
        staged_file = _regular_beneath(
            output,
            PurePosixPath("work", "inputs", str(staged_row["name"])),
            f"staged object {position}",
        )
        if (
            staged_file.stat().st_size != staged_row.get("bytes")
            or sha256_file(staged_file) != staged_row.get("sha256")
            or _md5_file(staged_file) != staged_row.get("executable_md5")
        ):
            raise BSimCaptureVerificationError(
                f"staged object {position} bytes differ from its inventory"
            )
    core = {
        key: document[key]
        for key in (
            "schema_version",
            "source_inventory_sha256",
            "object_count",
            "object_bytes",
            "objects",
        )
    }
    inventory_sha256 = _canonical_evidence_digest(
        b"fidb-bsim-staged-object-inventory\x00v1\x00", core
    )
    if (
        document.get("inventory_sha256") != inventory_sha256
        or wrapper.get("staged_inventory_sha256") != inventory_sha256
    ):
        raise BSimCaptureVerificationError(
            "staged-object inventory semantic identity is invalid"
        )
    return document, rows, staged_path


def _verify_fresh_import(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    sealed: Mapping[str, Any],
    staged: Mapping[str, Any],
    staged_rows: list[Mapping[str, Any]],
    staged_path: Path,
    plan: Mapping[str, Any],
) -> list[Mapping[str, Any]]:
    wrapper = _mapping(capture.get("fresh_import"), "fresh import evidence")
    receipt_path = _resolve_file_identity(
        project_root,
        wrapper.get("receipt"),
        "fresh import receipt",
        allowed_external_paths={},
        expected_path=output / "evidence/fresh-import-receipt.json",
    )
    receipt = _load_json(receipt_path, "fresh import receipt")
    profile = _mapping(plan.get("profile"), "capture plan profile")
    if sealed_runtime_requested(profile):
        try:
            validate_recorded_execution_environment(
                receipt.get("execution_environment"),
                profile=profile,
                project_root=project_root,
                outer_user_home=output / "work/ghidra-user",
                stage_user_home=output / "evidence/fresh-import-ghidra-user",
            )
        except BSimRuntimeError as error:
            raise BSimCaptureVerificationError(str(error)) from error
    source_cell = _mapping(capture.get("source_cell"), "capture source cell")
    expected_header = {
        "schema_version": FRESH_IMPORT_SCHEMA,
        "status": "pass",
        "language_id": source_cell.get("language_id"),
        "compiler_spec_id": source_cell.get("compiler_spec_id"),
        "analysis_policy_id": source_cell.get("analysis_policy_id"),
        "object_count": staged.get("object_count"),
        "object_bytes": staged.get("object_bytes"),
        "program_count": staged.get("object_count"),
    }
    for key, expected in expected_header.items():
        if receipt.get(key) != expected:
            raise BSimCaptureVerificationError(f"fresh import receipt differs: {key}")
    project = _mapping(receipt.get("project"), "fresh import project")
    project_name = project.get("name")
    if (
        project.get("parent") != str((output / "work/project").resolve())
        or not isinstance(project_name, str)
        or not project_name
        or Path(project_name).name != project_name
    ):
        raise BSimCaptureVerificationError(
            "fresh import receipt identifies another project"
        )
    inventory = _mapping(receipt.get("inventory"), "fresh import inventory")
    expected_inventory = {
        "path": str(staged_path.resolve()),
        "sha256": sha256_file(staged_path),
        "inventory_sha256": staged.get("inventory_sha256"),
        "source_inventory_sha256": sealed.get("inventory_sha256"),
    }
    if (
        inventory != expected_inventory
        or wrapper.get("inventory") != expected_inventory
    ):
        raise BSimCaptureVerificationError(
            "fresh import receipt inventory binding differs"
        )
    rows = [
        _mapping(row, f"fresh import input {ordinal}")
        for ordinal, row in enumerate(
            _list(receipt.get("inputs"), "fresh import inputs"), start=1
        )
    ]
    if len(rows) != len(staged_rows):
        raise BSimCaptureVerificationError("fresh import input cardinality differs")
    program_paths: set[str] = set()
    for position, (staged_row, row) in enumerate(
        zip(staged_rows, rows, strict=True), start=1
    ):
        for key in ("position", "name", "path", "bytes", "sha256", "executable_md5"):
            if row.get(key) != staged_row.get(key):
                raise BSimCaptureVerificationError(
                    f"fresh import input {position} differs from staging: {key}"
                )
        program = _mapping(row.get("program"), f"fresh import Program {position}")
        expected_program = {
            "name": staged_row.get("name"),
            "input_sha256": staged_row.get("sha256"),
            "executable_md5": staged_row.get("executable_md5"),
            "language_id": source_cell.get("language_id"),
            "compiler_spec_id": source_cell.get("compiler_spec_id"),
        }
        if any(program.get(key) != value for key, value in expected_program.items()):
            raise BSimCaptureVerificationError(
                f"fresh import Program {position} differs from its input"
            )
        domain_path = program.get("domain_path")
        if (
            not isinstance(domain_path, str)
            or not domain_path
            or domain_path in program_paths
        ):
            raise BSimCaptureVerificationError(
                "fresh import Program mapping is missing or ambiguous"
            )
        program_paths.add(domain_path)
    imported = _mapping(receipt.get("import"), "fresh analyzed-project result")
    expected_import = {
        "schema_version": FRESH_PROJECT_SCHEMA,
        "status": "pass",
        "project": project,
        "language_id": source_cell.get("language_id"),
        "compiler_spec_id": source_cell.get("compiler_spec_id"),
        "analysis_policy_id": source_cell.get("analysis_policy_id"),
        "object_count": len(rows),
        "object_bytes": staged.get("object_bytes"),
        "program_count": len(rows),
        "inputs": receipt.get("inputs"),
    }
    if imported != expected_import:
        raise BSimCaptureVerificationError(
            "fresh importer result differs from its outer receipt"
        )
    for key in ("program_count", "object_count", "object_bytes"):
        if wrapper.get(key) != expected_header[key]:
            raise BSimCaptureVerificationError(
                f"fresh import result summary differs: {key}"
            )
    project_snapshot = _mapping(wrapper.get("project"), "fresh import project snapshot")
    final_snapshot = _mapping(
        capture.get("fresh_project_final"), "fresh final project snapshot"
    )
    for label, snapshot in (
        ("fresh import project", project_snapshot),
        ("fresh final project", final_snapshot),
    ):
        _lower_hex(snapshot.get("sha256"), 64, f"{label} SHA-256")
        for key in ("files", "directories", "bytes"):
            _nonnegative_int(snapshot.get(key), f"{label} {key}")
    return rows


def _files_equal(left: Path, right: Path) -> bool:
    if left.stat().st_size != right.stat().st_size:
        return False
    with left.open("rb") as left_stream, right.open("rb") as right_stream:
        while True:
            left_block = left_stream.read(1024 * 1024)
            right_block = right_stream.read(1024 * 1024)
            if left_block != right_block:
                return False
            if not left_block:
                return True


def _verify_unique_fresh_bsim_reconciliation(
    *,
    mapping_rows: list[Mapping[str, Any]],
    program_inventory: Mapping[str, Any],
    normalized: Mapping[str, Any],
    reconciliation: Mapping[str, Any],
) -> None:
    """Bind per-object Programs to BSim's unique canonical MD5 identities."""

    inventory_rows = [
        _mapping(row, f"fresh Program inventory {ordinal}")
        for ordinal, row in enumerate(
            _list(program_inventory.get("programs"), "fresh Program inventory"),
            start=1,
        )
    ]
    if len(inventory_rows) != len(mapping_rows):
        raise BSimCaptureVerificationError(
            "fresh Program inventory cardinality differs from object mapping"
        )
    inventory_by_path: dict[str, dict[str, Any]] = {}
    for row in inventory_rows:
        path = row.get("domain_path")
        if not isinstance(path, str) or path in inventory_by_path:
            raise BSimCaptureVerificationError(
                "fresh Program inventory has an ambiguous domain path"
            )
        inventory_by_path[path] = row

    sha_by_md5: dict[str, str] = {}
    paths_by_md5: dict[str, list[str]] = {}
    for ordinal, mapping in enumerate(mapping_rows, start=1):
        domain_path = str(mapping.get("domain_path"))
        inventory = inventory_by_path.get(domain_path)
        if inventory is None:
            raise BSimCaptureVerificationError(
                "fresh Program mapping is absent from Program inventory"
            )
        expected = {
            "name": mapping.get("import_name"),
            "input_sha256": mapping.get("input_sha256"),
            "executable_md5": mapping.get("executable_md5"),
            "language_id": mapping.get("language_id"),
            "compiler_spec_id": mapping.get("compiler_spec_id"),
        }
        if any(inventory.get(key) != value for key, value in expected.items()):
            raise BSimCaptureVerificationError(
                f"fresh Program inventory {ordinal} differs from object mapping"
            )
        executable_md5 = _lower_hex(
            mapping.get("executable_md5"), 32, "fresh canonical executable MD5"
        )
        input_sha256 = _lower_hex(
            mapping.get("input_sha256"), 64, "fresh canonical input SHA-256"
        )
        previous = sha_by_md5.setdefault(executable_md5, input_sha256)
        if previous != input_sha256:
            raise BSimCaptureVerificationError(
                "one fresh executable MD5 maps to nonidentical object bytes"
            )
        paths_by_md5.setdefault(executable_md5, []).append(domain_path)
    if set(inventory_by_path) != {str(row.get("domain_path")) for row in mapping_rows}:
        raise BSimCaptureVerificationError(
            "fresh Program inventory contains an unmapped Program"
        )

    try:
        expected_reconciliation = reconcile_profile(normalized, program_inventory)
    except BSimEvidenceError as error:
        raise BSimCaptureVerificationError(
            f"fresh Program aliases are not exact: {error}"
        ) from error
    if expected_reconciliation != dict(reconciliation):
        raise BSimCaptureVerificationError(
            "fresh reconciliation does not reproduce Program inventory and BSim output"
        )
    if reconciliation.get("status") not in {"pass", "partial"}:
        raise BSimCaptureVerificationError("fresh reconciliation is not admissible")

    reconciliation_rows = [
        _mapping(row, f"fresh canonical reconciliation {ordinal}")
        for ordinal, row in enumerate(
            _list(reconciliation.get("programs"), "fresh reconciliation Programs"),
            start=1,
        )
    ]
    reconciliation_by_md5: dict[str, dict[str, Any]] = {}
    vectorized_md5: set[str] = set()
    for row in reconciliation_rows:
        executable_md5 = str(row.get("executable_md5"))
        if executable_md5 in reconciliation_by_md5:
            raise BSimCaptureVerificationError(
                "fresh reconciliation repeats a canonical executable MD5"
            )
        reconciliation_by_md5[executable_md5] = row
        paths = sorted(paths_by_md5.get(executable_md5, []))
        if (
            not paths
            or row.get("input_sha256") != sha_by_md5.get(executable_md5)
            or row.get("domain_path") != paths[0]
            or row.get("domain_path_aliases") != paths[1:]
        ):
            raise BSimCaptureVerificationError(
                "fresh canonical Program aliases differ from object mappings"
            )
        status = row.get("status")
        if status in {"vectorized", "partial-vectorized"}:
            if (
                _nonnegative_int(
                    row.get("signatures_emitted"), "fresh emitted signatures"
                )
                < 1
            ):
                raise BSimCaptureVerificationError(
                    "fresh vectorized Program emitted no signatures"
                )
            if status == "partial-vectorized":
                errors = _nonnegative_int(
                    row.get("function_errors"), "fresh partial function errors"
                )
                explicit = _list(
                    row.get("explicit_function_omissions"),
                    "fresh partial explicit omissions",
                )
                if (
                    errors < 1
                    or len(explicit) != errors
                    or row.get("missing_eligible_functions") != explicit
                    or row.get("unexplained_missing_functions") != []
                    or row.get("unexpected_emitted_functions") != []
                ):
                    raise BSimCaptureVerificationError(
                        "fresh partial Program has unaccounted function errors"
                    )
            elif (
                row.get("function_errors") != 0
                or row.get("explicit_function_omissions") != []
                or row.get("unexplained_missing_functions") != []
            ):
                raise BSimCaptureVerificationError(
                    "fresh complete Program contains function errors"
                )
            vectorized_md5.add(executable_md5)
        elif status == "zero-signature":
            if (
                row.get("functions_eligible") != 0
                or row.get("signatures_emitted") != 0
                or row.get("function_errors") != 0
                or row.get("missing_eligible_functions") != []
                or row.get("unexpected_emitted_functions") != []
                or row.get("xml_member_sha256") is not None
            ):
                raise BSimCaptureVerificationError(
                    "fresh zero-signature Program is not clean"
                )
        else:
            raise BSimCaptureVerificationError(
                "fresh reconciliation has an unsupported Program status"
            )
    if set(reconciliation_by_md5) != set(sha_by_md5):
        raise BSimCaptureVerificationError(
            "fresh canonical reconciliation differs from mapped identities"
        )
    normalized_md5: set[str] = set()
    for ordinal, raw_row in enumerate(
        _list(normalized.get("programs"), "normalized fresh Programs"), start=1
    ):
        normalized_row = _mapping(raw_row, f"normalized fresh Program {ordinal}")
        semantic = _mapping(
            normalized_row.get("semantic"), f"normalized fresh semantic {ordinal}"
        )
        executable = _mapping(
            semantic.get("executable"), f"normalized fresh executable {ordinal}"
        )
        normalized_md5.add(
            _lower_hex(
                executable.get("executable_md5"),
                32,
                f"normalized fresh executable {ordinal} MD5",
            )
        )
    if normalized_md5 != vectorized_md5:
        raise BSimCaptureVerificationError(
            "fresh BSim output differs from vectorized canonical Programs"
        )
    if normalized.get("program_count") != len(vectorized_md5):
        raise BSimCaptureVerificationError(
            "fresh BSim Program count differs from unique vectorized identities"
        )


def _verify_fresh_program_mapping(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    sealed: Mapping[str, Any],
    sealed_rows: list[Mapping[str, Any]],
    import_rows: list[Mapping[str, Any]],
    program_inventory: Mapping[str, Any],
    normalized: Mapping[str, Any],
    reconciliation: Mapping[str, Any],
) -> None:
    wrapper = _mapping(capture.get("program_mapping"), "fresh Program mapping")
    mapping_path = _resolve_file_identity(
        project_root,
        wrapper.get("evidence"),
        "fresh Program mapping evidence",
        allowed_external_paths={},
        expected_path=output / "evidence/fresh-program-mapping.json",
    )
    document = _load_json(mapping_path, "fresh Program mapping evidence")
    expected_keys = {
        "schema_version",
        "sealed_inventory_sha256",
        "program_count",
        "language_id",
        "compiler_spec_id",
        "programs",
        "mapping_sha256",
    }
    source_cell = _mapping(capture.get("source_cell"), "capture source cell")
    rows = [
        _mapping(row, f"fresh Program mapping {ordinal}")
        for ordinal, row in enumerate(
            _list(document.get("programs"), "fresh Program mappings"), start=1
        )
    ]
    if (
        set(document) != expected_keys
        or document.get("schema_version") != PROGRAM_MAPPING_SCHEMA
        or document.get("sealed_inventory_sha256") != sealed.get("inventory_sha256")
        or document.get("program_count") != len(sealed_rows)
        or len(rows) != len(sealed_rows)
        or document.get("language_id") != source_cell.get("language_id")
        or document.get("compiler_spec_id") != source_cell.get("compiler_spec_id")
    ):
        raise BSimCaptureVerificationError(
            "fresh Program mapping summary differs from sealed and bundled Programs"
        )
    row_keys = {
        "position",
        "import_name",
        "domain_path",
        "input_sha256",
        "executable_md5",
        "language_id",
        "compiler_spec_id",
    }
    domain_paths: set[str] = set()
    names: set[str] = set()
    for position, (sealed_row, import_row, row) in enumerate(
        zip(sealed_rows, import_rows, rows, strict=True), start=1
    ):
        imported_program = _mapping(
            import_row.get("program"), f"fresh imported Program {position}"
        )
        expected = {
            "position": position,
            "import_name": sealed_row.get("import_name"),
            "domain_path": imported_program.get("domain_path"),
            "input_sha256": sealed_row.get("sha256"),
            "executable_md5": sealed_row.get("executable_md5"),
            "language_id": source_cell.get("language_id"),
            "compiler_spec_id": source_cell.get("compiler_spec_id"),
        }
        if set(row) != row_keys or row != expected:
            raise BSimCaptureVerificationError(
                f"fresh Program mapping {position} is not one-to-one"
            )
        if row["domain_path"] in domain_paths or row["import_name"] in names:
            raise BSimCaptureVerificationError("fresh Program mapping is ambiguous")
        domain_paths.add(str(row["domain_path"]))
        names.add(str(row["import_name"]))
    core = {
        key: document[key]
        for key in (
            "schema_version",
            "sealed_inventory_sha256",
            "program_count",
            "language_id",
            "compiler_spec_id",
            "programs",
        )
    }
    mapping_sha256 = _canonical_evidence_digest(
        b"fidb-bsim-fresh-program-mapping\x00v1\x00", core
    )
    if (
        document.get("mapping_sha256") != mapping_sha256
        or wrapper.get("mapping_sha256") != mapping_sha256
        or wrapper.get("program_count") != len(rows)
    ):
        raise BSimCaptureVerificationError("fresh Program mapping digest is invalid")
    aliases: dict[tuple[str, str], list[Path]] = {}
    for position, (sealed_row, row) in enumerate(
        zip(sealed_rows, rows, strict=True), start=1
    ):
        source = _regular_beneath(
            project_root,
            _safe_relative_path(
                sealed_row.get("project_relative_path"),
                f"sealed alias {position} path",
            ),
            f"sealed alias {position}",
        )
        aliases.setdefault(
            (str(row["input_sha256"]), str(row["executable_md5"])), []
        ).append(source)
    for paths in aliases.values():
        canonical = paths[0]
        for alias in paths[1:]:
            if not _files_equal(canonical, alias):
                raise BSimCaptureVerificationError(
                    "fresh Program aliases are not byte-identical"
                )
    _verify_unique_fresh_bsim_reconciliation(
        mapping_rows=rows,
        program_inventory=program_inventory,
        normalized=normalized,
        reconciliation=reconciliation,
    )


def _verify_fresh_capture_chain(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    normalized: Mapping[str, Any],
    reconciliation: Mapping[str, Any],
    plan: Mapping[str, Any],
) -> None:
    sealed, sealed_rows = _verify_sealed_inventory(
        project_root=project_root, output=output, capture=capture
    )
    staged, staged_rows, staged_path = _verify_staged_inventory(
        project_root=project_root,
        output=output,
        capture=capture,
        sealed=sealed,
        sealed_rows=sealed_rows,
    )
    import_rows = _verify_fresh_import(
        project_root=project_root,
        output=output,
        capture=capture,
        sealed=sealed,
        staged=staged,
        staged_rows=staged_rows,
        staged_path=staged_path,
        plan=plan,
    )
    program_inventory_path = _resolve_file_identity(
        project_root,
        capture.get("program_inventory"),
        "fresh Program inventory",
        allowed_external_paths={},
        expected_path=output / "evidence/program-inventory.json",
    )
    program_inventory = load_program_inventory(program_inventory_path)
    profile = _mapping(plan.get("profile"), "capture plan profile")
    if sealed_runtime_requested(profile):
        try:
            validate_recorded_execution_environment(
                program_inventory.get("execution_environment"),
                profile=profile,
                project_root=project_root,
                outer_user_home=output / "work/ghidra-user",
                stage_user_home=output / "evidence/inventory-ghidra-user",
            )
        except BSimRuntimeError as error:
            raise BSimCaptureVerificationError(str(error)) from error
    _verify_fresh_program_mapping(
        project_root=project_root,
        output=output,
        capture=capture,
        sealed=sealed,
        sealed_rows=sealed_rows,
        import_rows=import_rows,
        program_inventory=program_inventory,
        normalized=normalized,
        reconciliation=reconciliation,
    )


def _verify_bundle_semantics(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
    scratch_root: Path | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    bundle = _mapping(capture.get("bundle"), "capture bundle")
    profile = _mapping(plan.get("profile"), "capture plan profile")
    if sealed_runtime_requested(profile):
        zstd_executable = Path(str(profile.get("zstd_executable", "")))
        expected_zstd_sha256 = _lower_hex(
            profile.get("zstd_executable_sha256"),
            64,
            "plan zstd executable SHA-256",
        )
        recorded_zstd = _mapping(bundle.get("zstd"), "capture bundle zstd identity")
        expected_zstd = {
            "path": str(zstd_executable),
            "bytes": (
                zstd_executable.stat().st_size if zstd_executable.is_file() else -1
            ),
            "sha256": expected_zstd_sha256,
            "version": profile.get("zstd_version"),
        }
        if recorded_zstd != expected_zstd:
            raise BSimCaptureVerificationError(
                "capture bundle zstd identity differs from the plan"
            )
    else:
        expected_zstd_sha256 = None
        try:
            zstd_executable = resolve_executable("zstd").resolve()
        except BSimRuntimeError as error:
            raise BSimCaptureVerificationError(str(error)) from error
    bundle_path = _resolve_file_identity(
        project_root,
        bundle.get("bundle"),
        "capture bundle object",
        allowed_external_paths=_allowed_external_paths(plan),
        expected_path=output / "objects/bsim-signatures.tar.zst",
    )
    with tempfile.TemporaryDirectory(
        prefix="fidb-bsim-verify-",
        dir=scratch_root,
    ) as temporary:
        temporary_root = Path(temporary)
        extracted_root = temporary_root / "content"
        extracted_root.mkdir()
        observed = _extract_and_hash_bundle(
            bundle_path,
            extracted_root,
            zstd_executable=zstd_executable,
            expected_zstd_sha256=expected_zstd_sha256,
        )
        manifest = _verify_content_manifest(
            project_root=project_root,
            output=output,
            bundle=bundle,
            extracted_root=extracted_root,
            observed=observed,
            plan=plan,
        )
        profile = _verify_profile_files(plan, extracted_root)
        try:
            normalized = profile_signature_directory(
                extracted_root / "signatures",
                expected_layout=int(profile["xml_layout_version"]),
                expected_major=int(profile["decompiler_signature_major"]),
                expected_minor=int(profile["decompiler_signature_minor"]),
                expected_settings=str(profile["settings"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise BSimCaptureVerificationError(
                "bundle does not match the plan's BSim semantic profile"
            ) from error
        summary = semantic_profile_summary(normalized)
        embedded_summary = _load_json(
            extracted_root / "semantic-summary.json", "bundled semantic summary"
        )
        if embedded_summary != summary:
            raise BSimCaptureVerificationError(
                "bundled semantic summary does not reproduce the signature XML"
            )
        external_summary_path = _resolve_file_identity(
            project_root,
            _mapping(capture.get("normalized"), "capture normalized evidence").get(
                "evidence"
            ),
            "retained semantic summary",
            allowed_external_paths=_allowed_external_paths(plan),
            expected_path=output / "evidence/semantic-summary.json",
        )
        if _load_json(external_summary_path, "retained semantic summary") != summary:
            raise BSimCaptureVerificationError(
                "retained semantic summary differs from the bundle"
            )
        return normalized, manifest


def verify_capture_output(
    *,
    project_root: Path,
    output: Path,
    capture: Mapping[str, Any],
    plan: Mapping[str, Any],
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    """Independently verify one completed capture without changing runtime state."""

    project_root = project_root.expanduser().resolve()
    output = output.expanduser().resolve()
    try:
        output.relative_to(project_root)
    except ValueError as error:
        raise BSimCaptureVerificationError(
            "capture output is outside the project root"
        ) from error
    if not output.is_dir() or output.is_symlink():
        raise BSimCaptureVerificationError("capture output directory is unavailable")
    profile = _mapping(plan.get("profile"), "capture plan profile")
    if sealed_runtime_requested(profile) and scratch_root is None:
        raise BSimCaptureVerificationError(
            "sealed capture verification requires an explicit scratch root"
        )
    if scratch_root is not None:
        raw_scratch = scratch_root.expanduser()
        if raw_scratch.is_symlink():
            raise BSimCaptureVerificationError(
                f"verification scratch root cannot be a symlink: {raw_scratch}"
            )
        try:
            raw_scratch.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise BSimCaptureVerificationError(
                f"verification scratch root could not be created: {raw_scratch}"
            ) from error
        if raw_scratch.is_symlink() or not raw_scratch.is_dir():
            raise BSimCaptureVerificationError(
                "verification scratch root is unavailable or unsafe"
            )
        scratch_root = raw_scratch.resolve()
        try:
            scratch_root.relative_to(project_root)
        except ValueError as error:
            raise BSimCaptureVerificationError(
                "verification scratch root is outside the project root"
            ) from error
    if capture.get("status") != "pass":
        raise BSimCaptureVerificationError("only a passing capture can be verified")

    provenance, receipt_path, identity_count = _verify_provenance_receipt(
        project_root=project_root,
        output=output,
        capture=capture,
        plan=plan,
    )
    _verify_v12_runtime_and_worker(
        project_root=project_root,
        output=output,
        capture=capture,
        plan=plan,
    )
    normalized, manifest = _verify_bundle_semantics(
        project_root=project_root,
        output=output,
        capture=capture,
        plan=plan,
        scratch_root=scratch_root,
    )
    normalized_wrapper = _mapping(
        capture.get("normalized"), "capture normalized evidence"
    )
    expected_normalized = {
        "semantic_sha256": normalized["semantic_sha256"],
        "program_count": normalized["program_count"],
        "signature_count": normalized["signature_count"],
        "omitted_function_count": normalized["omitted_function_count"],
        "unique_vector_count": normalized["unique_vector_count"],
        "vector_hash_collision_count": normalized["vector_hash_collision_count"],
    }
    for key, expected in expected_normalized.items():
        if normalized_wrapper.get(key) != expected:
            raise BSimCaptureVerificationError(
                f"capture normalized summary differs from bundle: {key}"
            )
    if normalized["vector_hash_collision_count"] != 0:
        raise BSimCaptureVerificationError(
            "bundle contains a 64-bit/full-vector SHA-256 collision"
        )

    vector_reference = _mapping(capture.get("vector_index"), "capture vector index")
    vector_path = _resolve_file_identity(
        project_root,
        vector_reference,
        "capture vector index",
        allowed_external_paths=_allowed_external_paths(plan),
        expected_path=output / "evidence/vector-index.bin",
    )
    expected_pairs = vector_index_pairs(normalized)
    actual_pairs = list(iter_vector_index(vector_path))
    if actual_pairs != expected_pairs or vector_reference.get("record_count") != len(
        expected_pairs
    ):
        raise BSimCaptureVerificationError(
            "capture vector index does not reproduce the bundled full vectors"
        )

    reconciliation, md5_identities = _verify_reconciliation(
        project_root=project_root,
        output=output,
        capture=capture,
        normalized=normalized,
        plan=plan,
    )
    _verify_input_objects(output=output, capture=capture, md5_identities=md5_identities)
    _verify_h2_round_trip(capture, normalized)
    if capture.get("capture_method") == FRESH_CAPTURE_METHOD:
        try:
            require_fresh_work_retention(capture.get("work_cleanup"), output)
        except FreshWorkRetentionError as error:
            raise BSimCaptureVerificationError(str(error)) from error
        _verify_fresh_code_identity(
            project_root=project_root, capture=capture, plan=plan
        )
        _verify_fresh_profile_and_runtime(
            project_root=project_root,
            output=output,
            capture=capture,
            plan=plan,
        )
        _verify_fresh_generation(
            project_root=project_root,
            output=output,
            capture=capture,
            plan=plan,
        )
        _verify_logs_manifest(project_root=project_root, output=output, capture=capture)
        _verify_fresh_capture_chain(
            project_root=project_root,
            output=output,
            capture=capture,
            normalized=normalized,
            reconciliation=reconciliation,
            plan=plan,
        )

    profile = _mapping(plan.get("profile"), "capture plan profile")
    profile_validation = _mapping(
        capture.get("profile_validation"), "capture profile validation"
    )
    if profile_validation.get("profile_id") != profile.get("id"):
        raise BSimCaptureVerificationError(
            "capture profile validation differs from the plan"
        )
    return {
        "schema_version": "fidb-bsim-independent-capture-verification/v1",
        "status": "pass",
        "provenance_receipt_sha256": sha256_file(receipt_path),
        "verified_file_identity_references": identity_count,
        "content_sha256": manifest["content_sha256"],
        "semantic_sha256": normalized["semantic_sha256"],
        "program_count": normalized["program_count"],
        "signature_count": normalized["signature_count"],
        "omitted_function_count": normalized["omitted_function_count"],
        "unique_vector_count": normalized["unique_vector_count"],
        "md5_identity_count": len(md5_identities),
        "provenance_schema_version": provenance["schema_version"],
    }
