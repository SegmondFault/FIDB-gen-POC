"""Per-stage worker deadlines with cooperative cancellation and hard fallback."""

from __future__ import annotations

from dataclasses import dataclass
import time
import threading
from typing import Callable, Protocol

from .operations_policy import StageCeiling, StageWatchdogPolicy
from .timing import ProgressEvent, ProgressStatus


class _Timer(Protocol):
    daemon: bool

    def start(self) -> None: ...

    def cancel(self) -> None: ...


TimerFactory = Callable[[float, Callable[[], None]], _Timer]
ProgressToken = Callable[[str], str | None]
ProgressStallOverride = Callable[[str], int | None]
Clock = Callable[[], float]


@dataclass(frozen=True)
class WatchdogExpiry:
    stage: str
    ceiling_seconds: int
    cancel_grace_seconds: int
    cancellation_requested: bool
    reason: str = "stage-ceiling"
    progress_stall_seconds: int | None = None
    cancellation_error: str | None = None

    @property
    def message(self) -> str:
        if self.reason == "progress-stall":
            result = (
                f"stage {self.stage!r} made no object progress for its reviewed "
                f"{self.progress_stall_seconds}s stall boundary"
            )
        else:
            result = (
                f"stage {self.stage!r} exceeded its reviewed "
                f"{self.ceiling_seconds}s ceiling"
            )
        if self.cancellation_error:
            return (
                f"{result}; cooperative cancellation failed: {self.cancellation_error}"
            )
        if self.cancellation_requested:
            return f"{result}; cooperative cancellation was requested"
        return f"{result}; no cooperative cancellation target was active"


class StageWatchdog:
    """Observe sequential timing events and enforce the reviewed stage policy."""

    def __init__(
        self,
        policy: StageWatchdogPolicy,
        *,
        cancel_stage: Callable[[str], bool],
        hard_timeout: Callable[[WatchdogExpiry], None],
        progress_token: ProgressToken | None = None,
        progress_stall_override: ProgressStallOverride | None = None,
        timer_factory: TimerFactory = threading.Timer,
        clock: Clock = time.monotonic,
    ) -> None:
        self.policy = policy
        self.cancel_stage = cancel_stage
        self.hard_timeout = hard_timeout
        self.progress_token = progress_token or (lambda _stage: None)
        self.progress_stall_override = progress_stall_override or (lambda _stage: None)
        self.timer_factory = timer_factory
        self.clock = clock
        self._lock = threading.Lock()
        self._stage: str | None = None
        self._stage_timer: _Timer | None = None
        self._hard_timer: _Timer | None = None
        self._expiry: WatchdogExpiry | None = None
        self._stage_policy: StageCeiling | None = None
        self._stage_started_at: float | None = None
        self._last_progress_at: float | None = None
        self._last_progress_token: str | None = None
        self._progress_seen = False
        self._closed = False

    @property
    def expiry(self) -> WatchdogExpiry | None:
        with self._lock:
            return self._expiry

    def observe(self, event: ProgressEvent) -> None:
        if not self.policy.enabled:
            return
        stage = event.stage.value
        if event.status is ProgressStatus.STARTED:
            stage_policy = self.policy.stage_policy_for(stage)
            if stage_policy is None:
                return
            started_at = self.clock()
            token = self._read_progress_token(stage)
            with self._lock:
                if self._closed:
                    return
                if self._stage is not None:
                    raise RuntimeError(
                        f"watchdog stage {self._stage!r} remained open before {stage!r}"
                    )
                self._stage = stage
                self._stage_policy = stage_policy
                self._stage_started_at = started_at
                self._last_progress_at = started_at
                self._last_progress_token = token
                self._progress_seen = token is not None
                delay = self._next_check_delay(stage_policy)
                timer = self.timer_factory(
                    delay,
                    lambda: self._check(stage),
                )
                timer.daemon = True
                self._stage_timer = timer
            timer.start()
            return

        with self._lock:
            if stage != self._stage:
                return
            stage_timer = self._stage_timer
            hard_timer = self._hard_timer
            self._stage = None
            self._stage_policy = None
            self._stage_started_at = None
            self._last_progress_at = None
            self._last_progress_token = None
            self._progress_seen = False
            self._stage_timer = None
            self._hard_timer = None
        if stage_timer is not None:
            stage_timer.cancel()
        if hard_timer is not None:
            hard_timer.cancel()

    def _next_check_delay(self, stage_policy: StageCeiling) -> float:
        if stage_policy.progress_stall_seconds is None:
            return float(stage_policy.ceiling_seconds)
        return float(min(60, stage_policy.progress_stall_seconds))

    def _read_progress_token(self, stage: str) -> str | None:
        try:
            return self.progress_token(stage)
        except Exception:
            return None

    def _progress_stall_seconds(
        self, stage: str, stage_policy: StageCeiling
    ) -> int | None:
        baseline = stage_policy.progress_stall_seconds
        if baseline is None:
            return None
        try:
            override = self.progress_stall_override(stage)
        except Exception:
            override = None
        if override is None:
            return baseline
        if isinstance(override, bool) or not isinstance(override, int) or override < 1:
            return baseline
        return min(max(baseline, override), stage_policy.ceiling_seconds)

    def _check(self, stage: str) -> None:
        token = self._read_progress_token(stage)
        now = self.clock()
        with self._lock:
            if self._closed or self._stage != stage or self._expiry is not None:
                return
            stage_policy = self._stage_policy
            started_at = self._stage_started_at
            last_progress_at = self._last_progress_at
            if stage_policy is None or started_at is None or last_progress_at is None:
                return
            self._stage_timer = None
            if token is not None and token != self._last_progress_token:
                self._last_progress_token = token
                self._last_progress_at = now
                self._progress_seen = True
                last_progress_at = now
            progress_stall_seconds = self._progress_stall_seconds(stage, stage_policy)
            if self._progress_seen and progress_stall_seconds is not None:
                expired = now - last_progress_at >= progress_stall_seconds
                reason = "progress-stall"
                remaining = progress_stall_seconds - (now - last_progress_at)
            else:
                expired = now - started_at >= stage_policy.ceiling_seconds
                reason = "stage-ceiling"
                remaining = stage_policy.ceiling_seconds - (now - started_at)
            if not expired:
                delay = min(self._next_check_delay(stage_policy), max(0.001, remaining))
                timer = self.timer_factory(delay, lambda: self._check(stage))
                timer.daemon = True
                self._stage_timer = timer
            else:
                timer = None
        if timer is not None:
            timer.start()
            return
        self._expire(
            stage,
            stage_policy,
            reason,
            progress_stall_seconds=(
                progress_stall_seconds if reason == "progress-stall" else None
            ),
        )

    def _expire(
        self,
        stage: str,
        stage_policy: StageCeiling,
        reason: str,
        *,
        progress_stall_seconds: int | None = None,
    ) -> None:
        with self._lock:
            if self._closed or self._stage != stage or self._expiry is not None:
                return
            self._stage_timer = None
        cancellation_requested = False
        cancellation_error = None
        try:
            cancellation_requested = self.cancel_stage(stage)
        except Exception as error:  # hard fallback must still be armed
            cancellation_error = f"{type(error).__name__}: {error}"
        expiry = WatchdogExpiry(
            stage=stage,
            ceiling_seconds=stage_policy.ceiling_seconds,
            cancel_grace_seconds=self.policy.cancel_grace_seconds,
            cancellation_requested=cancellation_requested,
            reason=reason,
            progress_stall_seconds=progress_stall_seconds,
            cancellation_error=cancellation_error,
        )
        with self._lock:
            if self._closed or self._stage != stage:
                return
            self._expiry = expiry
            timer = self.timer_factory(
                self.policy.cancel_grace_seconds,
                lambda: self._hard_expire(expiry),
            )
            timer.daemon = True
            self._hard_timer = timer
        timer.start()

    def _hard_expire(self, expiry: WatchdogExpiry) -> None:
        with self._lock:
            if self._closed or self._stage != expiry.stage:
                return
            self._hard_timer = None
        self.hard_timeout(expiry)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            stage_timer = self._stage_timer
            hard_timer = self._hard_timer
            self._stage = None
            self._stage_policy = None
            self._stage_started_at = None
            self._last_progress_at = None
            self._last_progress_token = None
            self._progress_seen = False
            self._stage_timer = None
            self._hard_timer = None
        if stage_timer is not None:
            stage_timer.cancel()
        if hard_timer is not None:
            hard_timer.cancel()
