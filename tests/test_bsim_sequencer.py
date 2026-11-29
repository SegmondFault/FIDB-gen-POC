from __future__ import annotations

import copy
import unittest

from fidb_poc.bsim_sequencer import (
    Admission,
    SequencerStop,
    WorkerAllocation,
    advance_once,
)


def batch(
    batch_id: str,
    position: int,
    *,
    queued: int = 0,
    complete: int = 0,
    failed: int = 0,
    quarantined: int = 0,
) -> dict[str, object]:
    expected = queued + complete + failed
    return {
        "batch_id": batch_id,
        "position": position,
        "expected_jobs": expected,
        "counts": {
            "blocked": 0,
            "complete": complete,
            "failed": failed,
            "leased": 0,
            "queued": queued,
            "running": 0,
        },
        "active_quarantines": quarantined,
    }


class FakeBackend:
    def __init__(self, batches: list[dict[str, object]]) -> None:
        self.state: dict[str, object] = {
            "armed": True,
            "paused": False,
            "sync_generation": 2,
            "arm_authority_id": "arm-1",
            "execution_block": {"active": False, "batch_id": None},
            "batches": batches,
        }
        self.calls: list[str] = []
        self.admissions = 0
        self.fail_resource = False
        self.crash_after_admit = False

    def authority_token(self) -> str:
        self.calls.append("authority")
        return "authority-1"

    def snapshot(self) -> dict[str, object]:
        self.calls.append("snapshot")
        return copy.deepcopy(self.state)

    def finish(self, batch_id: str, expected_terminal: int) -> None:
        self.calls.append(f"finish:{batch_id}:{expected_terminal}")
        self.state["execution_block"] = {"active": False, "batch_id": None}

    def doctor(self, batch_id: str) -> None:
        self.calls.append(f"doctor:{batch_id}")

    def operations_preflight(self) -> None:
        self.calls.append("operations")

    def resolution_preflight(self, batch_id: str) -> None:
        self.calls.append(f"resolution:{batch_id}")

    def resolve_workers(self, batch_id: str) -> WorkerAllocation:
        self.calls.append(f"resources:{batch_id}")
        if self.fail_resource:
            raise SequencerStop("resource", "memory reserve is unavailable")
        return WorkerAllocation(3, f"{batch_id}-allocation.json")

    def active_admission(self, batch_id: str) -> Admission:
        self.calls.append(f"reuse:{batch_id}")
        return Admission(f"admission-{batch_id}", batch_id, f"chunk-{batch_id}")

    def admit(self, batch_id: str, expected_jobs: int) -> Admission:
        self.calls.append(f"admit:{batch_id}:{expected_jobs}")
        self.admissions += 1
        self.state["execution_block"] = {
            "active": True,
            "batch_id": batch_id,
            "admission_id": f"admission-{batch_id}",
        }
        if self.crash_after_admit:
            self.crash_after_admit = False
            raise RuntimeError("simulated crash")
        return Admission(f"admission-{batch_id}", batch_id, f"chunk-{batch_id}")

    def install_worker_configuration(
        self, admission: Admission, allocation: WorkerAllocation
    ) -> str:
        self.calls.append(f"install:{admission.batch_id}:{allocation.workers}")
        return "f" * 64

    def launch_workers(self, workers: int) -> tuple[str, ...]:
        self.calls.append(f"launch:{workers}")
        return tuple(f"worker@{value}" for value in range(1, workers + 1))

    def record(
        self,
        admission: Admission,
        allocation: WorkerAllocation,
        configuration: str,
        units: tuple[str, ...],
    ) -> str:
        self.calls.append(f"record:{admission.batch_id}")
        return f"receipt-{admission.batch_id}.json"


class SequencerTests(unittest.TestCase):
    def test_advances_after_exact_terminal_predecessor(self) -> None:
        backend = FakeBackend(
            [batch("c10-a", 1, complete=2), batch("c10-b", 2, queued=4)]
        )
        result = advance_once(backend)
        self.assertEqual("launched", result["status"])
        self.assertEqual("c10-b", result["batch_id"])
        self.assertLess(
            backend.calls.index("operations"), backend.calls.index("admit:c10-b:4")
        )
        self.assertLess(
            backend.calls.index("resources:c10-b"), backend.calls.index("launch:3")
        )

    def test_quarantined_terminal_failure_does_not_halt_successor(self) -> None:
        backend = FakeBackend(
            [
                batch("c10-a", 1, complete=2, failed=1, quarantined=1),
                batch("c10-b", 2, queued=3),
            ]
        )
        backend.state["execution_block"] = {
            "active": True,
            "batch_id": "c10-a",
            "admission_id": "admission-c10-a",
        }
        result = advance_once(backend)
        self.assertEqual("launched", result["status"])
        self.assertEqual(1, backend.admissions)
        self.assertIn("finish:c10-a:3", backend.calls)

    def test_pause_stops_before_preflight_or_admission(self) -> None:
        backend = FakeBackend([batch("c10-a", 1, queued=2)])
        backend.state["paused"] = True
        result = advance_once(backend)
        self.assertEqual(
            {
                "status": "stopped",
                "category": "pause",
                "reason": "coordinator is paused",
            },
            result,
        )
        self.assertEqual(0, backend.admissions)

    def test_invalid_authority_stops_closed(self) -> None:
        backend = FakeBackend([batch("c10-a", 1, queued=2)])
        backend.state["arm_authority_id"] = None
        result = advance_once(backend)
        self.assertEqual("authority", result["category"])
        self.assertNotIn("operations", backend.calls)

    def test_resource_refusal_preserves_inactive_queue(self) -> None:
        backend = FakeBackend([batch("c10-a", 1, queued=2)])
        backend.fail_resource = True
        result = advance_once(backend)
        self.assertEqual("resource", result["category"])
        self.assertEqual(0, backend.admissions)
        self.assertFalse(backend.state["execution_block"]["active"])

    def test_crash_after_admission_restarts_without_duplicate_admission(self) -> None:
        backend = FakeBackend([batch("c10-a", 1, queued=2)])
        backend.crash_after_admit = True
        first = advance_once(backend)
        self.assertEqual("unknown", first["category"])
        second = advance_once(backend)
        self.assertEqual("launched", second["status"])
        self.assertEqual(1, backend.admissions)
        self.assertIn("reuse:c10-a", backend.calls)


if __name__ == "__main__":
    unittest.main()
