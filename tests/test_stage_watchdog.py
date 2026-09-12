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
        self.now = [0.0]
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
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        self.assertEqual(_ManualTimer.instances[0].delay, 11)
        self.now[0] = 11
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
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        self.now[0] = 11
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
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))

        self.assertEqual(_ManualTimer.instances, [])

    def test_progress_receipt_extends_long_stage_until_it_stalls(self) -> None:
        tokens = [None]
        cancellations: list[str] = []
        policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 30, 10),),
        )
        watchdog = StageWatchdog(
            policy,
            cancel_stage=lambda stage: not cancellations.append(stage),
            hard_timeout=lambda _expiry: None,
            progress_token=lambda _stage: tokens[0],
            timer_factory=_ManualTimer,
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        self.assertEqual(_ManualTimer.instances[0].delay, 10)
        tokens[0] = "object-1"
        self.now[0] = 10
        _ManualTimer.instances[0].fire()
        tokens[0] = "object-2"
        self.now[0] = 20
        _ManualTimer.instances[1].fire()
        tokens[0] = "object-3"
        self.now[0] = 30
        _ManualTimer.instances[2].fire()

        self.assertIsNone(watchdog.expiry)
        self.now[0] = 40
        _ManualTimer.instances[3].fire()

        self.assertEqual(cancellations, ["ghidra-import-analysis"])
        self.assertEqual(watchdog.expiry.reason, "progress-stall")
        self.assertIn("10s stall boundary", watchdog.expiry.message)

    def test_missing_progress_receipt_retains_absolute_stage_ceiling(self) -> None:
        policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 30, 10),),
        )
        watchdog = StageWatchdog(
            policy,
            cancel_stage=lambda _stage: False,
            hard_timeout=lambda _expiry: None,
            progress_token=lambda _stage: None,
            timer_factory=_ManualTimer,
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        self.now[0] = 30
        _ManualTimer.instances[0].fire()

        self.assertEqual(watchdog.expiry.reason, "stage-ceiling")

    def test_exact_object_can_extend_only_its_progress_stall_boundary(self) -> None:
        tokens = [None]
        object_stall = [None]
        policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 40, 10),),
        )
        watchdog = StageWatchdog(
            policy,
            cancel_stage=lambda _stage: True,
            hard_timeout=lambda _expiry: None,
            progress_token=lambda _stage: tokens[0],
            progress_stall_override=lambda _stage: object_stall[0],
            timer_factory=_ManualTimer,
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        tokens[0] = "large-object"
        object_stall[0] = 25
        self.now[0] = 10
        _ManualTimer.instances[0].fire()
        self.now[0] = 34
        _ManualTimer.instances[1].fire()

        self.assertIsNone(watchdog.expiry)
        self.now[0] = 35
        _ManualTimer.instances[2].fire()

        self.assertEqual(watchdog.expiry.reason, "progress-stall")
        self.assertEqual(watchdog.expiry.progress_stall_seconds, 25)
        self.assertIn("25s stall boundary", watchdog.expiry.message)

    def test_exact_object_cannot_shorten_queue_progress_stall_boundary(self) -> None:
        tokens = [None]
        object_stall = [5]
        policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 40, 10),),
        )
        watchdog = StageWatchdog(
            policy,
            cancel_stage=lambda _stage: True,
            hard_timeout=lambda _expiry: None,
            progress_token=lambda _stage: tokens[0],
            progress_stall_override=lambda _stage: object_stall[0],
            timer_factory=_ManualTimer,
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        tokens[0] = "object-1"
        self.now[0] = 10
        _ManualTimer.instances[0].fire()
        self.now[0] = 19
        _ManualTimer.instances[1].fire()

        self.assertIsNone(watchdog.expiry)
        self.now[0] = 20
        _ManualTimer.instances[2].fire()

        self.assertEqual(watchdog.expiry.reason, "progress-stall")
        self.assertEqual(watchdog.expiry.progress_stall_seconds, 10)

    def test_object_override_cannot_introduce_unreviewed_stall_boundary(self) -> None:
        tokens = [None]
        policy = StageWatchdogPolicy(
            enabled=True,
            cancel_grace_seconds=7,
            stages=(StageCeiling("ghidra-import-analysis", 30),),
        )
        watchdog = StageWatchdog(
            policy,
            cancel_stage=lambda _stage: True,
            hard_timeout=lambda _expiry: None,
            progress_token=lambda _stage: tokens[0],
            progress_stall_override=lambda _stage: 5,
            timer_factory=_ManualTimer,
            clock=lambda: self.now[0],
        )

        watchdog.observe(_event(ProgressStatus.STARTED))
        tokens[0] = "object-1"
        self.now[0] = 30
        _ManualTimer.instances[0].fire()

        self.assertEqual(watchdog.expiry.reason, "stage-ceiling")
        self.assertIsNone(watchdog.expiry.progress_stall_seconds)


if __name__ == "__main__":
    unittest.main()
