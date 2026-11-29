#!/usr/bin/env python3
"""Run v12 C10 qualification while preserving the historical runner bytes."""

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
from typing import Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
CAMPAIGN_ID = "c10-bsim-fresh-sealed-generation-v12"


class V12RunnerError(ValueError):
    """The v12 qualification runner differs from sealed authority."""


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
        raise V12RunnerError(f"{label} is unreadable") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise V12RunnerError(f"{label} is not a regular file")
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
        raise V12RunnerError(f"{label} changed while it was read") from error
    identity = lambda value: (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise V12RunnerError(f"{label} changed while it was read")
    return b"".join(chunks)


def _option(argv: Sequence[str], name: str) -> str:
    indexes = [index for index, value in enumerate(argv) if value == name]
    if len(indexes) != 1 or indexes[0] + 1 >= len(argv):
        raise V12RunnerError(f"v12 runner requires one {name}")
    value = argv[indexes[0] + 1]
    if not value or value.startswith("-"):
        raise V12RunnerError(f"v12 runner has an invalid {name}")
    return value


def _project_file(root: Path, spelling: object, label: str) -> Path:
    if not isinstance(spelling, str) or not spelling:
        raise V12RunnerError(f"{label} has no path")
    candidate = Path(spelling)
    path = candidate if candidate.is_absolute() else root / candidate
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise V12RunnerError(f"{label} escapes the project") from error
    current = root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            raise V12RunnerError(f"{label} traverses a symlink")
    if not path.is_file():
        raise V12RunnerError(f"{label} is unavailable: {path}")
    return path.resolve()


def _authenticate(root: Path, plan: Path, manifest: Path) -> dict[str, object]:
    if plan != (root / "bsim/backfill-c10-fresh-v12.toml").resolve():
        raise V12RunnerError("v12 runner uses another generated plan")
    expected_manifest = (
        root / f"var/fidb-bsim/{CAMPAIGN_ID}/materialized-plan.json"
    ).resolve()
    if manifest != expected_manifest:
        raise V12RunnerError("v12 runner uses another materialized manifest")
    manifest_payload = _read_regular_file_once(manifest, "materialized v12 manifest")
    try:
        authority = json.loads(manifest_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise V12RunnerError("materialized v12 manifest is unreadable") from error
    plan_payload = _read_regular_file_once(plan, "generated v12 plan")
    reference = authority.get("plan") if isinstance(authority, dict) else None
    if (
        not isinstance(authority, dict)
        or authority.get("schema_version") != "fidb-bsim-c10-materialized-work-plan/v1"
        or authority.get("state") != "materialized-disarmed"
        or authority.get("campaign_id") != CAMPAIGN_ID
        or not isinstance(reference, dict)
        or reference.get("path") != "bsim/backfill-c10-fresh-v12.toml"
        or reference.get("sha256") != hashlib.sha256(plan_payload).hexdigest()
    ):
        raise V12RunnerError("materialized manifest does not authenticate the plan")
    try:
        document = tomllib.loads(plan_payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise V12RunnerError("generated v12 plan is unreadable") from error
    if document.get("id") != CAMPAIGN_ID:
        raise V12RunnerError("generated v12 plan has another campaign identity")
    return document


def _sealed_file(
    root: Path, section: Mapping[str, object], key: str, expected: str
) -> Path:
    path = _project_file(root, section.get(key), key)
    digest = section.get(f"{key}_sha256")
    if (
        path != (root / expected).resolve()
        or not isinstance(digest, str)
        or len(digest) != 64
        or _sha256_file(path) != digest
    ):
        raise V12RunnerError(f"{key} differs from generated authority")
    return path


def _require_scripts_namespace_anchor_absent(root: Path) -> None:
    for relative in ("scripts.py", "scripts/__init__.py"):
        candidate = root / relative
        if candidate.exists() or candidate.is_symlink():
            raise V12RunnerError(f"scripts namespace anchor must be absent: {relative}")


def _bootstrap_arguments(argv: Sequence[str]) -> tuple[Path, Path, Path, list[str]]:
    values = list(argv)
    if values[:1] == ["--v12-bootstrap-project-root"]:
        if len(values) < 7:
            raise V12RunnerError("v12 capture launcher bootstrap is incomplete")
        root = Path(values[1])
        if values[2] != "--v12-bootstrap-plan":
            raise V12RunnerError("v12 capture launcher lacks its plan")
        plan = Path(values[3])
        if values[4] != "--v12-bootstrap-manifest":
            raise V12RunnerError("v12 capture launcher lacks its manifest")
        manifest = Path(values[5])
        if values[6] != "--":
            raise V12RunnerError("v12 capture launcher lacks its delimiter")
        forwarded = values[7:]
    else:
        root = Path(_option(values, "--project-root"))
        plan = Path(_option(values, "--plan"))
        manifest = Path(_option(values, "--manifest"))
        forwarded = values
    if root != PROJECT_ROOT or root.is_symlink() or not root.is_dir():
        raise V12RunnerError("v12 runner requires the exact project root")
    for path, label in ((plan, "plan"), (manifest, "manifest")):
        if not path.is_absolute():
            path = root / path
        if label == "plan":
            plan = _project_file(root, str(path), "generated v12 plan")
        else:
            manifest = _project_file(root, str(path), "materialized v12 manifest")
    return root, plan, manifest, forwarded


def _bootstrap(argv: Sequence[str]):
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        raise V12RunnerError(
            "v12 runner requires pinned Python with -I -S -B and pycache seal"
        )
    root, plan_path, manifest_path, forwarded = _bootstrap_arguments(argv)
    if Path(sys.executable) != root / ".venv/bin/python":
        raise V12RunnerError("v12 runner uses another Python interpreter")
    plan = _authenticate(root, plan_path, manifest_path)
    execution = plan.get("execution")
    qualification = plan.get("qualification_execution")
    profile = plan.get("profile")
    if not all(
        isinstance(value, dict) for value in (execution, qualification, profile)
    ):
        raise V12RunnerError("generated v12 plan lacks execution authority")
    assert isinstance(execution, dict)
    assert isinstance(qualification, dict)
    assert isinstance(profile, dict)
    self_path = _sealed_file(
        root, qualification, "work_runner", "scripts/bsim_c10_work_v12.py"
    )
    if self_path != Path(__file__).resolve():
        raise V12RunnerError("running v12 work runner differs from its plan")
    legacy_path = _sealed_file(
        root, qualification, "legacy_work_runner", "scripts/bsim_c10_work.py"
    )
    supervisor_bootstrap = _sealed_file(
        root,
        qualification,
        "campaign_supervisor",
        "scripts/supervise_bsim_c10_v12.py",
    )
    launcher = _sealed_file(
        root, execution, "isolated_cli_launcher", "scripts/bsim_isolated_cli.py"
    )
    if (
        _sealed_file(
            root,
            qualification,
            "campaign_supervisor",
            "scripts/supervise_bsim_c10_v12.py",
        )
        != supervisor_bootstrap
    ):
        raise V12RunnerError("qualification supervisor changed before import")
    specification = importlib.util.spec_from_file_location(
        "_fidb_bsim_supervisor_bootstrap", supervisor_bootstrap
    )
    if specification is None or specification.loader is None:
        raise V12RunnerError("could not load sealed qualification bootstrap")
    bootstrap = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(bootstrap)
    bootstrap._reduce_environment()
    isolated = bootstrap._load_isolated_launcher(launcher)
    source_root = root / "src"
    site_packages = root / ".venv/lib/python3.14/site-packages"
    isolated._seal_import_path(source_root, site_packages)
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
    ) in isolated._SEALED_TREE_AUTHORITIES:
        isolated._verify_tree_authority(
            project_root=root,
            profile=profile,
            prefix=prefix,
            schema=schema,
            root=roots[prefix],
            excluded_paths=excluded_paths,
            excluded_directory_names=excluded_names,
        )
    isolated._verify_source_revision(root, profile)
    _require_scripts_namespace_anchor_absent(root)
    sys.path.append(str(root))
    return (
        root,
        plan_path,
        manifest_path,
        plan,
        profile,
        qualification,
        legacy_path,
        forwarded,
    )


def _install_adapter(
    *,
    root: Path,
    plan_path: Path,
    manifest_path: Path,
    plan: Mapping[str, object],
    profile: Mapping[str, object],
    qualification: Mapping[str, object],
    legacy_path: Path,
):
    if (
        _sealed_file(
            root,
            qualification,
            "work_runner",
            "scripts/bsim_c10_work_v12.py",
        )
        != Path(__file__).resolve()
        or _sealed_file(
            root,
            qualification,
            "legacy_work_runner",
            "scripts/bsim_c10_work.py",
        )
        != legacy_path
    ):
        raise V12RunnerError("qualification runners changed before import")
    legacy = importlib.import_module("scripts.bsim_c10_work")
    if Path(legacy.__file__).resolve() != legacy_path:
        raise V12RunnerError("historical work runner imported from another path")
    original_load_toml = legacy._load_toml
    original_load_context = legacy.load_context
    original_capture_command = legacy.capture_command
    original_spawn = legacy._spawn_capture
    original_verify = legacy.verify_capture_output

    from fidb_poc.bsim_runtime import (
        BSimRuntimeError,
        isolated_python_command,
        minimal_runtime_environment,
        validate_runtime_identity,
    )

    def compatible_load_toml(path: Path, label: str):
        value = original_load_toml(path, label)
        if path.resolve() == plan_path:
            value = dict(value)
            section = dict(value["qualification_execution"])
            section["work_runner"] = section["legacy_work_runner"]
            section["work_runner_sha256"] = section["legacy_work_runner_sha256"]
            value["qualification_execution"] = section
        return value

    def load_context(**kwargs):
        previous = legacy._load_toml
        legacy._load_toml = compatible_load_toml
        try:
            context = original_load_context(**kwargs)
        finally:
            legacy._load_toml = previous
        try:
            runtime = validate_runtime_identity(root, plan)
        except BSimRuntimeError as error:
            raise ValueError(str(error)) from error
        object.__setattr__(context, "v12_runtime_identity", runtime)
        return context

    def capture_command(context, item, output):
        command = original_capture_command(context, item, output)
        runtime = getattr(context, "v12_runtime_identity", None)
        sealed = runtime.get("sealed_runtime") if isinstance(runtime, Mapping) else None
        if not isinstance(sealed, Mapping) or len(command) < 2:
            raise ValueError("v12 runner lacks sealed capture runtime")
        return isolated_python_command(sealed, Path(command[1]), *command[2:])

    def rehash(context) -> Mapping[str, object]:
        if (
            _sha256_file(context.plan_path) != context.plan_sha256
            or _sha256_file(context.manifest_path) != context.manifest_sha256
            or _sha256_file(context.dispatch_path) != context.dispatch_sha256
        ):
            raise ValueError("v12 qualification authority changed before capture")
        for key in (
            "work_runner",
            "legacy_work_runner",
            "hardware_worker_resolver",
            "capture_driver",
            "capture_support_driver",
            "sealed_import_driver",
            "program_inventory_exporter",
        ):
            _sealed_file(root, qualification, key, str(qualification[key]))
        try:
            refreshed = validate_runtime_identity(root, plan)
        except BSimRuntimeError as error:
            raise ValueError(str(error)) from error
        if refreshed != getattr(context, "v12_runtime_identity", None):
            raise ValueError("v12 qualification runtime changed before capture")
        return refreshed

    def spawn(context, job, ordinal, **kwargs):
        runtime = rehash(context)
        sealed = runtime.get("sealed_runtime")
        if not isinstance(sealed, Mapping):
            raise ValueError("v12 qualification runtime identity is incomplete")
        private = context.chunk_output / ".capture-runtime" / f"{ordinal:04d}"
        environment = minimal_runtime_environment(
            profile, private / "home", temp_root=private / "tmp"
        )
        process_factory = kwargs["process_factory"]

        def isolated_factory(command, **options):
            options["env"] = environment
            if len(command) >= 2 and Path(command[1]).resolve() == legacy_path:
                forwarded = [
                    "--v12-bootstrap-project-root",
                    str(root),
                    "--v12-bootstrap-plan",
                    str(plan_path),
                    "--v12-bootstrap-manifest",
                    str(manifest_path),
                    "--",
                    *command[2:],
                ]
                command = isolated_python_command(
                    sealed, Path(__file__).resolve(), *forwarded
                )
            return process_factory(command, **options)

        kwargs["process_factory"] = isolated_factory
        return original_spawn(context, job, ordinal, **kwargs)

    def verify_capture_output(**kwargs):
        output = Path(kwargs["output"])
        kwargs.setdefault("scratch_root", output / "work/verification-tmp")
        return original_verify(**kwargs)

    legacy.load_context = load_context
    legacy.capture_command = capture_command
    legacy._spawn_capture = spawn
    legacy.verify_capture_output = verify_capture_output
    return legacy


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        (
            root,
            plan_path,
            manifest_path,
            plan,
            profile,
            qualification,
            legacy_path,
            forwarded,
        ) = _bootstrap(arguments)
        legacy = _install_adapter(
            root=root,
            plan_path=plan_path,
            manifest_path=manifest_path,
            plan=plan,
            profile=profile,
            qualification=qualification,
            legacy_path=legacy_path,
        )
        previous = sys.argv
        sys.argv = [str(Path(__file__).resolve()), *forwarded]
        try:
            return legacy.main()
        finally:
            sys.argv = previous
    except (OSError, V12RunnerError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
