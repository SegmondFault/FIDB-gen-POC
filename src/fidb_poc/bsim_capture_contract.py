"""Small shared contracts at the fresh BSim capture/publication boundary."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

FRESH_WORK_RETENTION = {
    "status": "retained-fid-retention-gates-pending",
    "relative_path": "work",
    "exists_after": True,
}


class FreshWorkRetentionError(ValueError):
    """Fresh capture work is absent or does not match its exact contract."""


def require_fresh_work_retention(value: object, capture_output: Path) -> dict[str, Any]:
    """Require the exact retained-work receipt and a real, non-symlink directory."""

    if not isinstance(value, Mapping) or dict(value) != FRESH_WORK_RETENTION:
        raise FreshWorkRetentionError(
            "fresh capture work retention contract differs from the required policy"
        )
    work = capture_output / FRESH_WORK_RETENTION["relative_path"]
    if work.is_symlink() or not work.is_dir():
        raise FreshWorkRetentionError(
            "fresh capture work directory is unavailable or unsafe"
        )
    return dict(FRESH_WORK_RETENTION)


def fresh_work_retention(capture_output: Path) -> dict[str, Any]:
    """Construct the exact contract only after validating retained work."""

    return require_fresh_work_retention(FRESH_WORK_RETENTION, capture_output)
