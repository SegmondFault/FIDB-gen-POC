from __future__ import annotations

import unittest

from fidb_poc.operations_policy import StageCeiling, StageWatchdogPolicy
from fidb_poc.stage_watchdog import StageWatchdog
from fidb_poc.timing import CellStage, ProgressEvent, ProgressStatus


class _ManualTimer:
    instances: list["_ManualTimer"] = []

    def __init__(self, delay: float, callback) -> None:
        self.delay = delay
        self.callback = callback
        self.daemon = False
        self.cancelled = False
        self.started = False
        self.instances.append(self)

    def start(self) -> None:
        self.started = True

    def cancel(self) -> None:
        self.cancelled = True

    def fire(self) -> None:
        if not self.cancelled:
            self.callback()


def _event(status: ProgressStatus) -> ProgressEvent:
    return ProgressEvent(
        stage=CellStage.GHIDRA_IMPORT_ANALYSIS,
        status=status,
        message="analysis",
        duration_ns=None if status is ProgressStatus.STARTED else 5_000_000_000,
        metrics={},
        started_at="2026-09-11T10:00:00Z",
        finished_at=(
            None if status is ProgressStatus.STARTED else "2026-09-11T10:00:05Z"
        ),
    )


class StageWatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        _ManualTimer.instances.clear()
        self.policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 11),),
        )

    def test_stage_deadline_requests_cancellation_then_terminal_event_fences_fallback(
        self,
    ) -> None:
        cancellations: list[str] = []
        hard_timeouts = []
        watchdog = StageWatchdog(
            self.policy,
            cancel_stage=lambda stage: not cancellations.append(stage),
            hard_timeout=hard_timeouts.append,
            timer_factory=_ManualTimer,
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        self.assertEqual(_ManualTimer.instances[0].delay, 11)
        _ManualTimer.instances[0].fire()

        self.assertEqual(cancellations, ["ghidra-import-analysis"])
        self.assertTrue(watchdog.expiry.cancellation_requested)
        self.assertEqual(_ManualTimer.instances[1].delay, 7)

        watchdog.observe(_event(ProgressStatus.FAILED))
        _ManualTimer.instances[1].fire()
        self.assertEqual(hard_timeouts, [])
        self.assertIsNotNone(watchdog.expiry)

    def test_unresponsive_stage_invokes_hard_timeout_after_grace(self) -> None:
        hard_timeouts = []
        watchdog = StageWatchdog(
            self.policy,
            cancel_stage=lambda _stage: False,
            hard_timeout=hard_timeouts.append,
            timer_factory=_ManualTimer,
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        _ManualTimer.instances[0].fire()
        _ManualTimer.instances[1].fire()

        self.assertEqual(len(hard_timeouts), 1)
        self.assertFalse(hard_timeouts[0].cancellation_requested)
        self.assertIn("no cooperative cancellation target", hard_timeouts[0].message)

    def test_disabled_policy_allocates_no_timers(self) -> None:
        watchdog = StageWatchdog(
            StageWatchdogPolicy(),
            cancel_stage=lambda _stage: True,
            hard_timeout=lambda _expiry: None,
            timer_factory=_ManualTimer,
        )

        watchdog.observe(_event(ProgressStatus.STARTED))

        self.assertEqual(_ManualTimer.instances, [])


if __name__ == "__main__":
    unittest.main()
