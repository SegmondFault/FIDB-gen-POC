#!/usr/bin/env python3
"""Run v41 scratch qualification through the sealed Python/runtime boundary.

The historical C10 supervisor remains byte-for-byte unchanged because completed
evidence pins it.  This entrypoint authenticates the v41 plan and import trees
before importing that implementation, then supplies isolated commands and a
minimal environment to its resolver and runner children.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tomllib
from typing import Any, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"


class V37SupervisorError(ValueError):
    """The v41 qualification launcher differs from its sealed authority."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_regular_file_once(path: Path, label: str) -> bytes:
    """Read one stable regular-file identity without following its final link."""

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise V37SupervisorError(f"{label} is unreadable") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise V37SupervisorError(f"{label} is not a regular file")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise V37SupervisorError(f"{label} changed while it was read") from error
    identity = lambda value: (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise V37SupervisorError(f"{label} changed while it was read")
    return b"".join(chunks)


def _option(argv: Sequence[str], name: str) -> str:
    indexes = [index for index, value in enumerate(argv) if value == name]
    if len(indexes) != 1 or indexes[0] + 1 >= len(argv):
        raise V37SupervisorError(f"v41 supervisor requires one {name}")
    value = argv[indexes[0] + 1]
    if not value or value.startswith("-"):
        raise V37SupervisorError(f"v41 supervisor has an invalid {name}")
    return value


def _project_file(root: Path, spelling: object, label: str) -> Path:
    if not isinstance(spelling, str) or not spelling:
        raise V37SupervisorError(f"{label} has no path")
    candidate = Path(spelling)
    path = candidate if candidate.is_absolute() else root / candidate
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise V37SupervisorError(f"{label} escapes the project") from error
    current = root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            raise V37SupervisorError(f"{label} traverses a symlink")
    if not path.is_file():
        raise V37SupervisorError(f"{label} is unavailable: {path}")
    return path.resolve()


def _sealed_file(
    root: Path,
    section: Mapping[str, object],
    key: str,
    expected: str,
) -> Path:
    path = _project_file(root, section.get(key), key)
    expected_path = (root / expected).resolve()
    digest = section.get(f"{key}_sha256")
    if (
        path != expected_path
        or not isinstance(digest, str)
        or len(digest) != 64
        or _sha256_file(path) != digest
    ):
        raise V37SupervisorError(f"{key} differs from generated authority")
    return path


def _require_scripts_namespace_anchor_absent(root: Path) -> None:
    for relative in ("scripts.py", "scripts/__init__.py"):
        candidate = root / relative
        if candidate.exists() or candidate.is_symlink():
            raise V37SupervisorError(
                f"scripts namespace anchor must be absent: {relative}"
            )


def _reduce_environment() -> None:
    preserved = {
        name: value
        for name, value in os.environ.items()
        if name
        in {
            "HOME",
            "INVOCATION_ID",
            "JOURNAL_STREAM",
            "TEMP",
            "TMP",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
        }
        and value
    }
    preserved.update({"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin", "TZ": "UTC"})
    os.environ.clear()
    os.environ.update(preserved)


def _qualification_invocation_id() -> str:
    invocation_id = os.environ.get("INVOCATION_ID", "")
    if len(invocation_id) != 32 or any(
        character not in "0123456789abcdef" for character in invocation_id
    ):
        raise V37SupervisorError(
            "qualification runtime lacks an exact systemd invocation ID"
        )
    return invocation_id


def _require_qualification_service_boundary(
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> str:
    invocation_id = _qualification_invocation_id()
    try:
        rows = [
            row
            for row in proc_cgroup.read_text(encoding="utf-8").splitlines()
            if row.startswith("0::")
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise V37SupervisorError(
            "qualification cgroup identity is unreadable"
        ) from error
    if len(rows) != 1:
        raise V37SupervisorError(
            "qualification supervisor is not in one cgroup-v2 hierarchy"
        )
    cgroup_path = rows[0][3:]
    if (
        not cgroup_path.startswith("/")
        or ".." in Path(cgroup_path).parts
        or Path(cgroup_path).name != "fidb-bsim-qualification-v41.service"
    ):
        raise V37SupervisorError(
            "qualification supervisor is outside the reviewed systemd unit"
        )
    return invocation_id


def _requested_command(argv: Sequence[str]) -> str | None:
    value_options = {"--project-root", "--plan", "--manifest"}
    index = 0
    while index < len(argv):
        value = argv[index]
        if value in value_options:
            index += 2
            continue
        if value.startswith("-"):
            index += 1
            continue
        return value
    return None


def _qualification_terminal_summary(
    authority: Any,
    ledger_status: Mapping[str, object],
    preflight_checks: Any,
) -> dict[str, Any] | None:
    """Validate the durable service result only after all ten canaries pass."""

    qualifications = ledger_status.get("qualifications")
    scope = preflight_checks._qualification_scope(authority.manifest)
    if not (
        isinstance(qualifications, list)
        and len(qualifications) == scope["libraries"]
        and all(
            isinstance(row, Mapping) and row.get("state") == "qualified"
            for row in qualifications
        )
    ):
        return None
    c10_binding = preflight_checks.verify_c10_ledger(
        authority.project_root,
        authority.plan,
        authority.manifest,
        authority.ledger,
        authority.plan_path,
        authority.manifest_path,
    )
    return preflight_checks.verify_qualification_terminal_evidence(
        authority.project_root,
        authority.plan,
        authority.manifest,
        authority.plan_path,
        authority.manifest_path,
        c10_binding,
    )


def _load_isolated_launcher(path: Path):
    specification = importlib.util.spec_from_file_location(
        "_fidb_bsim_isolated_bootstrap", path
    )
    if specification is None or specification.loader is None:
        raise V37SupervisorError("could not load the sealed import bootstrap")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def _authenticate_plan_manifest(
    root: Path, plan: Path, manifest: Path
) -> dict[str, object]:
    """Authenticate plan bytes before any plan-selected code is imported."""

    expected_plan = root / "bsim/backfill-c10-fresh-v41.toml"
    expected_manifest = (
        root
        / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v41/materialized-plan.json"
    )
    if plan != expected_plan.resolve():
        raise V37SupervisorError("v41 supervisor uses another generated plan")
    if manifest != expected_manifest.resolve():
        raise V37SupervisorError("v41 supervisor uses another materialized manifest")
    manifest_payload = _read_regular_file_once(manifest, "materialized v41 manifest")
    try:
        manifest_document = json.loads(manifest_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise V37SupervisorError("materialized v41 manifest is unreadable") from error
    plan_payload = _read_regular_file_once(plan, "generated v41 plan")
    plan_reference = (
        manifest_document.get("plan") if isinstance(manifest_document, dict) else None
    )
    if (
        not isinstance(manifest_document, dict)
        or manifest_document.get("schema_version")
        != "fidb-bsim-c10-materialized-work-plan/v1"
        or manifest_document.get("state") != "materialized-disarmed"
        or manifest_document.get("campaign_id")
        != "c10-bsim-fresh-sealed-generation-v41"
        or not isinstance(plan_reference, dict)
        or plan_reference.get("path") != "bsim/backfill-c10-fresh-v41.toml"
        or plan_reference.get("sha256") != hashlib.sha256(plan_payload).hexdigest()
    ):
        raise V37SupervisorError(
            "materialized v41 manifest does not authenticate the generated plan"
        )
    try:
        document = tomllib.loads(plan_payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise V37SupervisorError("generated v41 plan is unreadable") from error
    return document


def _bootstrap(argv: Sequence[str]):
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        raise V37SupervisorError(
            "v41 supervisor requires pinned Python with -I -S -B and pycache seal"
        )
    root = Path(_option(argv, "--project-root"))
    if root != PROJECT_ROOT or root.is_symlink() or not root.is_dir():
        raise V37SupervisorError("v41 supervisor requires the exact project root")
    expected_python = root / ".venv/bin/python"
    if Path(sys.executable) != expected_python:
        raise V37SupervisorError("v41 supervisor uses another Python interpreter")
    plan = _project_file(root, _option(argv, "--plan"), "generated v41 plan")
    manifest = _project_file(
        root, _option(argv, "--manifest"), "materialized v41 manifest"
    )
    document = _authenticate_plan_manifest(root, plan, manifest)
    profile = document.get("profile")
    execution = document.get("execution")
    qualification = document.get("qualification_execution")
    if not all(
        isinstance(section, dict) for section in (profile, execution, qualification)
    ):
        raise V37SupervisorError("generated v41 plan is incomplete")
    assert isinstance(profile, dict)
    assert isinstance(execution, dict)
    assert isinstance(qualification, dict)
    self_path = _sealed_file(
        root,
        qualification,
        "campaign_supervisor",
        "scripts/supervise_bsim_c10_v41.py",
    )
    if self_path != Path(__file__).resolve():
        raise V37SupervisorError("running v41 supervisor differs from its plan")
    legacy_path = _sealed_file(
        root,
        qualification,
        "legacy_campaign_supervisor",
        "scripts/supervise_bsim_c10.py",
    )
    legacy_runner = _sealed_file(
        root,
        qualification,
        "legacy_work_runner",
        "scripts/bsim_c10_work.py",
    )
    v41_runner = _sealed_file(
        root,
        qualification,
        "work_runner",
        "scripts/bsim_c10_work_v41.py",
    )
    if (
        qualification.get("qualification_systemd_unit")
        != "fidb-bsim-qualification-v41.service"
    ):
        raise V37SupervisorError("qualification systemd unit differs from authority")
    _sealed_file(
        root,
        qualification,
        "qualification_service_template",
        "operations/fidb-bsim-qualification-v41.service",
    )
    _sealed_file(
        root,
        qualification,
        "qualification_terminal_recorder",
        "scripts/record_bsim_qualification_terminal_v41.py",
    )
    launcher = _sealed_file(
        root,
        execution,
        "isolated_cli_launcher",
        "scripts/bsim_isolated_cli.py",
    )
    _reduce_environment()
    bootstrap = _load_isolated_launcher(launcher)
    source_root = root / "src"
    site_packages = root / ".venv/lib/python3.14/site-packages"
    bootstrap._seal_import_path(source_root, site_packages)
    roots = {
        "python_stdlib_manifest": Path("/usr/lib/python3.14"),
        "python_project_source_manifest": source_root,
        "python_site_packages_manifest": site_packages,
    }
    for (
        prefix,
        schema,
        _spelling,
        excluded_paths,
        excluded_names,
    ) in bootstrap._SEALED_TREE_AUTHORITIES:
        bootstrap._verify_tree_authority(
            project_root=root,
            profile=profile,
            prefix=prefix,
            schema=schema,
            root=roots[prefix],
            excluded_paths=excluded_paths,
            excluded_directory_names=excluded_names,
        )
    bootstrap._verify_source_revision(root, profile)
    _require_scripts_namespace_anchor_absent(root)
    sys.path.append(str(root))
    return (
        root,
        plan,
        document,
        profile,
        qualification,
        legacy_path,
        legacy_runner,
        v41_runner,
    )


def _install_v41_adapter(
    *,
    root: Path,
    plan_path: Path,
    plan: Mapping[str, object],
    profile: Mapping[str, object],
    qualification: Mapping[str, object],
    legacy_path: Path,
    legacy_runner: Path,
    v41_runner: Path,
):
    if (
        _sealed_file(
            root,
            qualification,
            "campaign_supervisor",
            "scripts/supervise_bsim_c10_v41.py",
        )
        != Path(__file__).resolve()
        or _sealed_file(
            root,
            qualification,
            "legacy_campaign_supervisor",
            "scripts/supervise_bsim_c10.py",
        )
        != legacy_path
        or _sealed_file(
            root,
            qualification,
            "legacy_work_runner",
            "scripts/bsim_c10_work.py",
        )
        != legacy_runner
        or _sealed_file(
            root,
            qualification,
            "work_runner",
            "scripts/bsim_c10_work_v41.py",
        )
        != v41_runner
        or _sealed_file(
            root,
            qualification,
            "qualification_service_template",
            "operations/fidb-bsim-qualification-v41.service",
        )
        != (root / "operations/fidb-bsim-qualification-v41.service").resolve()
        or _sealed_file(
            root,
            qualification,
            "qualification_terminal_recorder",
            "scripts/record_bsim_qualification_terminal_v41.py",
        )
        != (root / "scripts/record_bsim_qualification_terminal_v41.py").resolve()
    ):
        raise V37SupervisorError("qualification scripts changed before import")
    legacy = importlib.import_module("scripts.supervise_bsim_c10")
    if Path(legacy.__file__).resolve() != legacy_path:
        raise V37SupervisorError("historical supervisor imported from another path")
    imported_runner = getattr(legacy, "runner_processes", None)
    imported_runner_file = getattr(imported_runner, "__file__", None)
    if (
        not isinstance(imported_runner_file, str)
        or Path(imported_runner_file).resolve() != legacy_runner
    ):
        raise V37SupervisorError("historical supervisor imported another work runner")
    original_load_toml = legacy._load_toml
    original_load_authority = legacy.load_authority

    def load_authority(project_root: Path, candidate: Path, manifest: Path):
        def compatible_load_toml(path: Path, label: str):
            value = original_load_toml(path, label)
            if path.resolve() == plan_path:
                value = dict(value)
                section = dict(value["qualification_execution"])
                section["campaign_supervisor"] = section["legacy_campaign_supervisor"]
                section["campaign_supervisor_sha256"] = section[
                    "legacy_campaign_supervisor_sha256"
                ]
                section["work_runner"] = section["legacy_work_runner"]
                section["work_runner_sha256"] = section["legacy_work_runner_sha256"]
                value["qualification_execution"] = section
            return value

        previous = legacy._load_toml
        legacy._load_toml = compatible_load_toml
        try:
            return original_load_authority(project_root, candidate, manifest)
        finally:
            legacy._load_toml = previous

    from fidb_poc.bsim_runtime import (
        BSimRuntimeError,
        isolated_python_command,
        minimal_runtime_environment,
        validate_runtime_identity,
    )
    from dataclasses import replace

    class V37CampaignSupervisor(legacy.CampaignSupervisor):
        def __init__(self, authority, **kwargs):
            authority = replace(authority, runner=v41_runner)
            super().__init__(authority, **kwargs)
            try:
                self.runtime_identity = validate_runtime_identity(root, plan)
            except BSimRuntimeError as error:
                raise legacy.SupervisorError(str(error)) from error

        def canaries(self, *, execute: bool):
            try:
                _qualification_invocation_id()
            except V37SupervisorError as error:
                raise legacy.SupervisorError(str(error)) from error
            return super().canaries(execute=execute)

        def status(self) -> dict[str, Any]:
            result = dict(super().status())
            terminal = None
            ledger_status = result.get("ledger_status")
            if isinstance(ledger_status, Mapping):
                try:
                    terminal = _qualification_terminal_summary(
                        self.authority,
                        ledger_status,
                        legacy.preflight_checks,
                    )
                except (OSError, ValueError) as error:
                    raise legacy.SupervisorError(
                        f"qualification terminal evidence is invalid: {error}"
                    ) from error
            result["qualification_terminal"] = terminal
            return result

        def _isolated(self, command: list[str]) -> list[str]:
            if len(command) < 2 or command[0] != sys.executable:
                raise legacy.SupervisorError(
                    "qualification child command is not Python"
                )
            script = Path(command[1]).resolve()
            if script not in {self.authority.runner, self.authority.resolver}:
                raise legacy.SupervisorError("qualification child is not plan-pinned")
            sealed = self.runtime_identity.get("sealed_runtime")
            if not isinstance(sealed, Mapping):
                raise legacy.SupervisorError("sealed runtime identity is incomplete")
            return isolated_python_command(sealed, script, *command[2:])

        def _normalized(self, command: list[str]) -> list[str]:
            sealed = self.runtime_identity.get("sealed_runtime")
            python = sealed.get("python") if isinstance(sealed, Mapping) else None
            executable = (
                python.get("executable") if isinstance(python, Mapping) else None
            )
            prefix = [
                executable,
                "-I",
                "-S",
                "-B",
                "-X",
                f"pycache_prefix={PYCACHE_PREFIX}",
            ]
            if command[: len(prefix)] != prefix or len(command) <= len(prefix):
                raise legacy.SupervisorError("qualification child lost isolation flags")
            return [sys.executable, *command[len(prefix) :]]

        def _runner_registry_request(self, command: list[str]):
            return super()._runner_registry_request(self._normalized(command))

        def _invoke(self, stage: str, command: list[str], timeout_seconds: int):
            try:
                refreshed = validate_runtime_identity(root, plan)
            except BSimRuntimeError as error:
                raise legacy.SupervisorError(str(error)) from error
            if refreshed != self.runtime_identity:
                raise legacy.SupervisorError(
                    "qualification runtime changed before spawn"
                )
            for key in (
                "work_runner",
                "hardware_worker_resolver",
                "capture_driver",
                "capture_support_driver",
                "sealed_import_driver",
                "program_inventory_exporter",
                "qualification_service_template",
                "qualification_terminal_recorder",
            ):
                _sealed_file(root, qualification, key, str(qualification[key]))
            isolated = self._isolated(command)
            private = self.authority.runtime_root / ".qualification-runtime"
            environment = minimal_runtime_environment(
                profile,
                private / "home",
                temp_root=private / "tmp",
            )
            try:
                invocation_id = _qualification_invocation_id()
            except V37SupervisorError as error:
                raise legacy.SupervisorError(str(error)) from error
            environment["INVOCATION_ID"] = invocation_id
            previous = dict(os.environ)
            os.environ.clear()
            os.environ.update(environment)
            try:
                return super()._invoke(stage, isolated, timeout_seconds)
            finally:
                os.environ.clear()
                os.environ.update(previous)

    legacy.load_authority = load_authority
    legacy.CampaignSupervisor = V37CampaignSupervisor
    return legacy


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        if _requested_command(arguments) == "canaries" and "--execute" in arguments:
            _require_qualification_service_boundary()
        (
            root,
            plan_path,
            plan,
            profile,
            qualification,
            legacy_path,
            legacy_runner,
            v41_runner,
        ) = _bootstrap(arguments)
        legacy = _install_v41_adapter(
            root=root,
            plan_path=plan_path,
            plan=plan,
            profile=profile,
            qualification=qualification,
            legacy_path=legacy_path,
            legacy_runner=legacy_runner,
            v41_runner=v41_runner,
        )
        return legacy.main(arguments)
    except (OSError, V37SupervisorError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
