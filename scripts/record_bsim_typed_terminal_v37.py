#!/usr/bin/env python3
"""Record durable systemd terminal evidence for the v37 typed BSim canary.

The service manager supplies the main process result to ``ExecStopPost=`` via
``SERVICE_RESULT``, ``EXIT_CODE`` and ``EXIT_STATUS``.  Successful static units
may be garbage-collected immediately, so this helper publishes those values as
create-only evidence before the unit state can disappear.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TYPED_ROOT = (
    PROJECT_ROOT / "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v37/typed-canary"
)
RESULT_PATH = TYPED_ROOT / "typed-canary-result.json"
OUTPUT_PATH = TYPED_ROOT / "terminal-evidence.json"
UNIT = "fidb-bsim-typed-canary-v37.service"
UNIT_FRAGMENT = Path(
    "/home/grayadmin/.config/systemd/user/fidb-bsim-typed-canary-v37.service"
)
PYCACHE_PREFIX = "/proc/fidb-bsim-disabled-pycache"
SCHEMA = "fidb-bsim-typed-canary-terminal-evidence/v1"
DOMAIN = "fidb-bsim-typed-canary-terminal-evidence-v1"
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}\Z")


class TerminalEvidenceError(ValueError):
    """The terminal recorder was invoked outside its reviewed boundary."""


def _canonical_sha256(value: object) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _stable_reference(
    path: Path, *, relative_to: Path | None
) -> dict[str, object] | None:
    """Return one stable regular-file identity without following its final link."""

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            return None
        digest = hashlib.sha256()
        size = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError:
        return None

    def identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )

    if (
        identity(before) != identity(after)
        or identity(after) != identity(current)
        or size != after.st_size
    ):
        return None
    spelling = str(path)
    if relative_to is not None:
        try:
            spelling = path.resolve().relative_to(relative_to.resolve()).as_posix()
        except ValueError:
            return None
    return {"path": spelling, "bytes": size, "sha256": digest.hexdigest()}


def _write_create_only_atomic(path: Path, document: dict[str, Any]) -> None:
    """Publish one durable JSON document without replacing an existing path."""

    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise TerminalEvidenceError("typed-canary evidence directory is unavailable")
    body = (
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".terminal-evidence.", suffix=".part", dir=parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError as error:
            raise TerminalEvidenceError(
                "refusing to replace existing typed-canary terminal evidence"
            ) from error
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--typed-root", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--unit", required=True)
    parser.add_argument("--unit-fragment", type=Path, required=True)
    return parser


def _exact_path(candidate: Path, expected: Path, label: str) -> Path:
    if not candidate.is_absolute() or candidate != expected:
        raise TerminalEvidenceError(f"{label} differs from the v37 authority")
    return candidate


def record(argv: list[str] | None = None) -> dict[str, Any]:
    arguments = _parser().parse_args(argv)
    root = _exact_path(arguments.project_root, PROJECT_ROOT, "project root")
    typed_root = _exact_path(arguments.typed_root, TYPED_ROOT, "typed-canary root")
    result_path = _exact_path(arguments.result, RESULT_PATH, "typed-canary result")
    output = _exact_path(arguments.output, OUTPUT_PATH, "terminal evidence output")
    fragment_path = _exact_path(
        arguments.unit_fragment, UNIT_FRAGMENT, "installed unit fragment"
    )
    if arguments.unit != UNIT:
        raise TerminalEvidenceError("systemd unit differs from the v37 authority")
    if root.is_symlink() or not root.is_dir():
        raise TerminalEvidenceError("project root is unavailable or unsafe")
    if typed_root.is_symlink() or not typed_root.is_dir():
        raise TerminalEvidenceError("typed-canary root is unavailable or unsafe")
    root_metadata = typed_root.stat()
    if root_metadata.st_uid != os.getuid() or root_metadata.st_mode & 0o777 != 0o700:
        raise TerminalEvidenceError(
            "typed-canary root must remain operator-owned mode 0700"
        )

    service_result = os.environ.get("SERVICE_RESULT", "")
    exit_code = os.environ.get("EXIT_CODE", "")
    exit_status = os.environ.get("EXIT_STATUS", "")
    invocation_id = os.environ.get("INVOCATION_ID", "")
    recorder = _stable_reference(Path(__file__).resolve(), relative_to=root)
    result = _stable_reference(result_path, relative_to=root)
    fragment = _stable_reference(fragment_path, relative_to=None)
    failures: list[str] = []
    if (
        sys.flags.isolated != 1
        or sys.flags.no_site != 1
        or sys.flags.ignore_environment != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.pycache_prefix != PYCACHE_PREFIX
    ):
        failures.append("python-isolation")
    if service_result != "success":
        failures.append("service-result")
    if exit_code != "exited":
        failures.append("exit-code")
    if exit_status != "0":
        failures.append("exit-status")
    if _INVOCATION_ID.fullmatch(invocation_id) is None:
        failures.append("invocation-id")
    if result is None:
        failures.append("typed-canary-result")
    if recorder is None:
        failures.append("recorder")
    if fragment is None:
        failures.append("unit-fragment")

    core: dict[str, Any] = {
        "schema_version": SCHEMA,
        "status": "pass" if not failures else "fail",
        "recorded_at": datetime.now(UTC).isoformat(),
        "systemd_unit": UNIT,
        "invocation_id": invocation_id,
        "service_result": service_result,
        "exit_code": exit_code,
        "exit_status": exit_status,
        "typed_canary_result": result,
        "recorder": recorder,
        "unit_fragment": fragment,
        "failures": failures,
    }
    document = {
        **core,
        "evidence_id": _canonical_sha256({"domain": DOMAIN, "evidence": core}),
    }
    _write_create_only_atomic(output, document)
    return document


def main(argv: list[str] | None = None) -> int:
    try:
        document = record(argv)
    except (OSError, TerminalEvidenceError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(document, indent=2, sort_keys=True))
    # A recorded non-pass must preserve the main service result rather than
    # replace it with an ExecStopPost failure.  Validators reject its status.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
