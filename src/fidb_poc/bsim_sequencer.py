"""Guarded, single-step successor control for sealed BSim library batches.

The policy in this module is deliberately independent of systemd and SQLite.
The production adapter owns those effects; tests can therefore prove the
ordering and crash/restart behaviour without manufacturing execution evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol


class SequencerStop(RuntimeError):
    """A fail-closed sequencer gate refused to advance."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class WorkerAllocation:
    workers: int
    receipt: str


@dataclass(frozen=True)
class Admission:
    admission_id: str
    batch_id: str
    chunk_id: str


class SequencerBackend(Protocol):
    def authority_token(self) -> str: ...

    def snapshot(self) -> Mapping[str, object]: ...

    def finish(self, batch_id: str, expected_terminal: int) -> None: ...

    def doctor(self, batch_id: str) -> None: ...

    def operations_preflight(self) -> None: ...

    def resolution_preflight(self, batch_id: str) -> None: ...

    def resolve_workers(self, batch_id: str) -> WorkerAllocation: ...

    def active_admission(self, batch_id: str) -> Admission: ...

    def admit(self, batch_id: str, expected_jobs: int) -> Admission: ...

    def install_worker_configuration(
        self, admission: Admission, allocation: WorkerAllocation
    ) -> str: ...

    def launch_workers(self, workers: int) -> tuple[str, ...]: ...

    def record(
        self,
        admission: Admission,
        allocation: WorkerAllocation,
        configuration: str,
        units: tuple[str, ...],
    ) -> str: ...


_STATES = ("blocked", "complete", "failed", "leased", "queued", "running")


def _counts(batch: Mapping[str, object]) -> dict[str, int]:
    value = batch.get("counts")
    if not isinstance(value, Mapping):
        raise SequencerStop("integrity", "batch state lacks counts")
    result: dict[str, int] = {}
    for state in _STATES:
        count = value.get(state)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise SequencerStop("integrity", f"batch has invalid {state} count")
        result[state] = count
    return result


def _batches(snapshot: Mapping[str, object]) -> list[Mapping[str, object]]:
    value = snapshot.get("batches")
    if not isinstance(value, list) or not value:
        raise SequencerStop("integrity", "coordinator has no active batches")
    result: list[Mapping[str, object]] = []
    previous = -1
    identifiers: set[str] = set()
    for batch in value:
        if not isinstance(batch, Mapping):
            raise SequencerStop("integrity", "coordinator returned an invalid batch")
        batch_id = batch.get("batch_id")
        position = batch.get("position")
        if (
            not isinstance(batch_id, str)
            or not batch_id
            or batch_id in identifiers
            or isinstance(position, bool)
            or not isinstance(position, int)
            or position <= previous
        ):
            raise SequencerStop("integrity", "batch order or identity is invalid")
        _counts(batch)
        expected = batch.get("expected_jobs")
        if (
            isinstance(expected, bool)
            or not isinstance(expected, int)
            or expected < 1
            or sum(_counts(batch).values()) != expected
        ):
            raise SequencerStop(
                "integrity", f"{batch_id} population differs from authority"
            )
        quarantined = batch.get("active_quarantines")
        if (
            isinstance(quarantined, bool)
            or not isinstance(quarantined, int)
            or quarantined < 0
        ):
            raise SequencerStop("integrity", "batch quarantine count is invalid")
        identifiers.add(batch_id)
        previous = position
        result.append(batch)
    return result


def _block(snapshot: Mapping[str, object]) -> Mapping[str, object]:
    value = snapshot.get("execution_block")
    if not isinstance(value, Mapping) or not isinstance(value.get("active"), bool):
        raise SequencerStop("integrity", "execution block is invalid")
    return value


def _batch_id(batch: Mapping[str, object]) -> str:
    value = batch.get("batch_id")
    assert isinstance(value, str)
    return value


def _expected(batch: Mapping[str, object]) -> int:
    value = batch.get("expected_jobs")
    assert isinstance(value, int) and not isinstance(value, bool)
    return value


def _quarantined(batch: Mapping[str, object]) -> int:
    value = batch.get("active_quarantines")
    assert isinstance(value, int) and not isinstance(value, bool)
    return value


def _validate_terminal(batch: Mapping[str, object]) -> None:
    counts = _counts(batch)
    if counts["blocked"]:
        raise SequencerStop("runtime", f"{_batch_id(batch)} contains blocked work")
    if counts["failed"] != _quarantined(batch):
        raise SequencerStop(
            "integrity", f"{_batch_id(batch)} has unquarantined failed work"
        )


def _guard(snapshot: Mapping[str, object]) -> None:
    if snapshot.get("armed") is not True:
        raise SequencerStop("authority", "coordinator is not armed")
    if snapshot.get("paused") is not False:
        raise SequencerStop("pause", "coordinator is paused")
    if snapshot.get("sync_generation") != 2:
        raise SequencerStop("authority", "coordinator generation is not exactly two")
    arm = snapshot.get("arm_authority_id")
    if not isinstance(arm, str) or not arm:
        raise SequencerStop("authority", "coordinator lacks an arm authority")


def advance_once(backend: SequencerBackend) -> dict[str, object]:
    """Advance or resume at most one batch, stopping closed at every gate."""

    try:
        authority = backend.authority_token()
        snapshot = backend.snapshot()
        _guard(snapshot)
        batches = _batches(snapshot)
        block = _block(snapshot)
        active_id = block.get("batch_id") if block.get("active") else None
        if active_id is not None and not isinstance(active_id, str):
            raise SequencerStop("integrity", "active block has an invalid batch")
        by_id = {_batch_id(batch): batch for batch in batches}
        if active_id is not None and active_id not in by_id:
            raise SequencerStop("integrity", "active block is outside the queue")

        target: Mapping[str, object] | None = None
        admission: Admission | None = None
        if active_id is not None:
            active = by_id[active_id]
            counts = _counts(active)
            _validate_terminal(active)
            if counts["leased"] or counts["running"]:
                return {"status": "waiting", "batch_id": active_id, "reason": "live"}
            if not counts["queued"]:
                expected = _expected(active)
                if counts["complete"] + counts["failed"] != expected:
                    raise SequencerStop("integrity", "drained block is not terminal")
                backend.finish(active_id, expected)
                snapshot = backend.snapshot()
                _guard(snapshot)
                batches = _batches(snapshot)
                block = _block(snapshot)
                if block.get("active"):
                    raise SequencerStop("integrity", "finished block remained active")
            else:
                target = active
                admission = backend.active_admission(active_id)

        if target is None:
            if block.get("active"):
                raise SequencerStop("integrity", "unexpected active successor block")
            for batch in batches:
                counts = _counts(batch)
                _validate_terminal(batch)
                if counts["leased"] or counts["running"]:
                    raise SequencerStop("integrity", "live work exists without a block")
                if counts["queued"]:
                    target = batch
                    break
                if counts["complete"] + counts["failed"] != _expected(batch):
                    raise SequencerStop(
                        "integrity", "earlier batch is not accounted for"
                    )
        if target is None:
            return {"status": "complete", "reason": "all-batches-terminal"}

        target_id = _batch_id(target)
        backend.doctor(target_id)
        backend.operations_preflight()
        backend.resolution_preflight(target_id)
        allocation = backend.resolve_workers(target_id)
        if allocation.workers < 1 or allocation.workers > 10:
            raise SequencerStop("resource", "resolved worker count is outside 1..10")
        if backend.authority_token() != authority:
            raise SequencerStop("authority", "authority changed during preflight")
        current = backend.snapshot()
        _guard(current)
        current_block = _block(current)
        current_id = (
            current_block.get("batch_id") if current_block.get("active") else None
        )
        if current_id not in (None, target_id):
            raise SequencerStop("integrity", "another block became active")
        if admission is None:
            if current_id == target_id:
                admission = backend.active_admission(target_id)
            else:
                admission = backend.admit(target_id, _expected(target))
        configuration = backend.install_worker_configuration(admission, allocation)
        units = backend.launch_workers(allocation.workers)
        receipt = backend.record(admission, allocation, configuration, units)
        return {
            "status": "launched",
            "batch_id": target_id,
            "admission_id": admission.admission_id,
            "chunk_id": admission.chunk_id,
            "resolved_workers": allocation.workers,
            "allocation_receipt": allocation.receipt,
            "configuration_sha256": configuration,
            "units": list(units),
            "receipt": receipt,
        }
    except SequencerStop as error:
        return {
            "status": "stopped",
            "category": error.category,
            "reason": str(error),
        }
    except Exception as error:  # The successor must fail closed on unknown faults.
        return {
            "status": "stopped",
            "category": "unknown",
            "reason": f"{type(error).__name__}: {error}",
        }
