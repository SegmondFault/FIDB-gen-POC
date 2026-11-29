"""Reviewed, provenance-bound policies for native FID construction."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import tomllib

from .config import Library, Route, SAFE_PATH_COMPONENT, Treatment
from .validation_analysis import (
    FID_BUILD_ANALYSIS_POLICY,
    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
    FID_BUILD_RECOVERY_ANALYSIS_POLICY,
    GHIDRA_DEFAULT_DIAGNOSTIC_POLICY,
    GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
)

SCHEMA = "fidb-fid-build-policy/v4"
DEFAULT_PATH = Path("performance/fid-build-analysis.toml")
_TOP_LEVEL_FIELDS = {
    "schema_version",
    "default_analysis_policy",
    "default_diagnostic_policy",
    "rule",
    "object_override",
}
_RULE_FIELDS = {
    "id",
    "enabled",
    "libraries",
    "route_prefixes",
    "artifact_shapes",
    "analysis_policy",
    "diagnostic_policy",
}
_OBJECT_OVERRIDE_FIELDS = {
    "id",
    "enabled",
    "libraries",
    "routes",
    "treatments",
    "artifact_shapes",
    "source_sha256",
    "object_name",
    "observed_object_sha256s",
    "analysis_policy",
    "progress_stall_seconds",
    "reason",
}
_ANALYSIS_POLICIES = {
    FID_BUILD_ANALYSIS_POLICY,
    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
    FID_BUILD_RECOVERY_ANALYSIS_POLICY,
}
_DIAGNOSTIC_POLICIES = {
    GHIDRA_DEFAULT_DIAGNOSTIC_POLICY,
    GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
}


@dataclass(frozen=True)
class FidBuildPolicyRule:
    id: str
    enabled: bool
    libraries: tuple[str, ...]
    route_prefixes: tuple[str, ...]
    artifact_shapes: tuple[str, ...]
    analysis_policy: str
    diagnostic_policy: str

    def matches(self, library: Library, route: Route, treatment: Treatment) -> bool:
        return (
            self.enabled
            and (library.name in self.libraries or library.identifier in self.libraries)
            and any(route.id.startswith(prefix) for prefix in self.route_prefixes)
            and treatment.artifact_shape in self.artifact_shapes
        )


@dataclass(frozen=True)
class FidBuildObjectOverride:
    id: str
    enabled: bool
    libraries: tuple[str, ...]
    routes: tuple[str, ...]
    treatments: tuple[str, ...]
    artifact_shapes: tuple[str, ...]
    source_sha256: str
    object_name: str
    observed_object_sha256s: tuple[str, ...]
    analysis_policy: str
    progress_stall_seconds: int
    reason: str

    def matches(self, library: Library, route: Route, treatment: Treatment) -> bool:
        return (
            self.enabled
            and (library.name in self.libraries or library.identifier in self.libraries)
            and library.sha256 == self.source_sha256
            and route.id in self.routes
            and treatment.id in self.treatments
            and treatment.artifact_shape in self.artifact_shapes
        )


@dataclass(frozen=True)
class FidBuildPolicySelection:
    rule_id: str
    analysis_policy: str
    diagnostic_policy: str
    authority_path: str
    authority_sha256: str
    object_overrides: tuple[FidBuildObjectOverride, ...]


@dataclass(frozen=True)
class FidBuildPolicyAuthority:
    default_analysis_policy: str
    default_diagnostic_policy: str
    rules: tuple[FidBuildPolicyRule, ...]
    object_overrides: tuple[FidBuildObjectOverride, ...]
    authority_path: str
    authority_sha256: str

    def select(
        self, library: Library, route: Route, treatment: Treatment
    ) -> FidBuildPolicySelection:
        matches = [
            rule for rule in self.rules if rule.matches(library, route, treatment)
        ]
        if len(matches) > 1:
            raise ValueError(
                "multiple FID-build policy rules match "
                f"{library.identifier}/{route.id}/{treatment.id}: "
                + ", ".join(rule.id for rule in matches)
            )
        rule = matches[0] if matches else None
        object_overrides = tuple(
            override
            for override in self.object_overrides
            if override.matches(library, route, treatment)
        )
        names = [override.object_name for override in object_overrides]
        if len(set(names)) != len(names):
            raise ValueError(
                "multiple FID-build object overrides match the same object name for "
                f"{library.identifier}/{route.id}/{treatment.id}"
            )
        return FidBuildPolicySelection(
            rule_id=rule.id if rule else "default",
            analysis_policy=(
                rule.analysis_policy if rule else self.default_analysis_policy
            ),
            diagnostic_policy=(
                rule.diagnostic_policy if rule else self.default_diagnostic_policy
            ),
            authority_path=self.authority_path,
            authority_sha256=self.authority_sha256,
            object_overrides=object_overrides,
        )


def _strings(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"FID-build policy {field} must be a non-empty array")
    result = tuple(str(item) for item in value)
    if any(not item for item in result) or len(set(result)) != len(result):
        raise ValueError(f"FID-build policy {field} must contain unique text values")
    return result


def _validate_policy(value: object, allowed: set[str], field: str) -> str:
    policy = str(value)
    if policy not in allowed:
        raise ValueError(f"unsupported FID-build {field}: {policy}")
    return policy


def _bounded_integer(value: object, field: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"FID-build policy {field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"FID-build policy {field} must be {minimum}-{maximum}")
    return value


def load_fid_build_policy(
    project_root: Path, path: Path = DEFAULT_PATH
) -> FidBuildPolicyAuthority:
    """Load one strict TOML authority without allowing it to escape the project."""

    root = project_root.expanduser().resolve()
    source = path if path.is_absolute() else root / path
    source = source.resolve()
    try:
        relative = source.relative_to(root)
    except ValueError as error:
        raise ValueError("FID-build policy authority escaped the project") from error
    raw = tomllib.loads(source.read_text(encoding="utf-8"))
    if set(raw) != _TOP_LEVEL_FIELDS:
        raise ValueError("FID-build policy authority has unsupported or missing fields")
    if raw["schema_version"] != SCHEMA:
        raise ValueError("unsupported FID-build policy schema")
    default_analysis = _validate_policy(
        raw["default_analysis_policy"], _ANALYSIS_POLICIES, "analysis policy"
    )
    default_diagnostics = _validate_policy(
        raw["default_diagnostic_policy"],
        _DIAGNOSTIC_POLICIES,
        "diagnostic policy",
    )
    rows = raw["rule"]
    if not isinstance(rows, list):
        raise ValueError("FID-build policy rule must be an array of tables")
    rules = []
    identifiers = set()
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or set(row) != _RULE_FIELDS:
            raise ValueError(
                f"FID-build policy rule {index} is incomplete or unsupported"
            )
        identifier = str(row["id"])
        if not identifier or identifier in identifiers:
            raise ValueError("FID-build policy rules need unique non-empty ids")
        if not isinstance(row["enabled"], bool):
            raise ValueError(
                f"FID-build policy rule {identifier} enabled must be boolean"
            )
        identifiers.add(identifier)
        rules.append(
            FidBuildPolicyRule(
                id=identifier,
                enabled=row["enabled"],
                libraries=_strings(row["libraries"], f"rule {identifier} libraries"),
                route_prefixes=_strings(
                    row["route_prefixes"], f"rule {identifier} route_prefixes"
                ),
                artifact_shapes=_strings(
                    row["artifact_shapes"], f"rule {identifier} artifact_shapes"
                ),
                analysis_policy=_validate_policy(
                    row["analysis_policy"], _ANALYSIS_POLICIES, "analysis policy"
                ),
                diagnostic_policy=_validate_policy(
                    row["diagnostic_policy"],
                    _DIAGNOSTIC_POLICIES,
                    "diagnostic policy",
                ),
            )
        )
    object_rows = raw["object_override"]
    if not isinstance(object_rows, list):
        raise ValueError("FID-build policy object_override must be an array of tables")
    object_overrides = []
    for index, row in enumerate(object_rows, start=1):
        if not isinstance(row, dict) or set(row) != _OBJECT_OVERRIDE_FIELDS:
            raise ValueError(
                f"FID-build object override {index} is incomplete or unsupported"
            )
        identifier = str(row["id"])
        if not identifier or identifier in identifiers:
            raise ValueError(
                "FID-build rules and object overrides need unique non-empty ids"
            )
        if not isinstance(row["enabled"], bool):
            raise ValueError(
                f"FID-build object override {identifier} enabled must be boolean"
            )
        source_digest = str(row["source_sha256"])
        if len(source_digest) != 64 or any(
            character not in "0123456789abcdef" for character in source_digest
        ):
            raise ValueError(
                f"FID-build object override {identifier} has an invalid source SHA-256"
            )
        object_name = str(row["object_name"])
        if SAFE_PATH_COMPONENT.fullmatch(object_name) is None:
            raise ValueError(
                f"FID-build object override {identifier} object_name must be a safe "
                "path component"
            )
        observed_digests = _strings(
            row["observed_object_sha256s"],
            f"object override {identifier} observed_object_sha256s",
        )
        if any(
            len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
            for digest in observed_digests
        ):
            raise ValueError(
                f"FID-build object override {identifier} has an invalid observed SHA-256"
            )
        reason = str(row["reason"]).strip()
        if not reason:
            raise ValueError(
                f"FID-build object override {identifier} reason must be non-empty"
            )
        identifiers.add(identifier)
        object_overrides.append(
            FidBuildObjectOverride(
                id=identifier,
                enabled=row["enabled"],
                libraries=_strings(
                    row["libraries"], f"object override {identifier} libraries"
                ),
                routes=_strings(row["routes"], f"object override {identifier} routes"),
                treatments=_strings(
                    row["treatments"], f"object override {identifier} treatments"
                ),
                artifact_shapes=_strings(
                    row["artifact_shapes"],
                    f"object override {identifier} artifact_shapes",
                ),
                source_sha256=source_digest,
                object_name=object_name,
                observed_object_sha256s=observed_digests,
                analysis_policy=_validate_policy(
                    row["analysis_policy"], _ANALYSIS_POLICIES, "analysis policy"
                ),
                progress_stall_seconds=_bounded_integer(
                    row["progress_stall_seconds"],
                    f"object override {identifier} progress_stall_seconds",
                    minimum=1,
                    maximum=7200,
                ),
                reason=reason,
            )
        )
    return FidBuildPolicyAuthority(
        default_analysis_policy=default_analysis,
        default_diagnostic_policy=default_diagnostics,
        rules=tuple(rules),
        object_overrides=tuple(object_overrides),
        authority_path=str(relative),
        authority_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )
