"""Per-stage worker deadlines with cooperative cancellation and hard fallback."""

from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Callable, Protocol

from .operations_policy import StageWatchdogPolicy
from .timing import ProgressEvent, ProgressStatus


class _Timer(Protocol):
    daemon: bool

    def start(self) -> None: ...

    def cancel(self) -> None: ...


TimerFactory = Callable[[float, Callable[[], None]], _Timer]


@dataclass(frozen=True)
class WatchdogExpiry:
    stage: str
    ceiling_seconds: int
    cancel_grace_seconds: int
    cancellation_requested: bool
    cancellation_error: str | None = None

    @property
    def message(self) -> str:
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
        timer_factory: TimerFactory = threading.Timer,
    ) -> None:
        self.policy = policy
        self.cancel_stage = cancel_stage
        self.hard_timeout = hard_timeout
        self.timer_factory = timer_factory
        self._lock = threading.Lock()
        self._stage: str | None = None
        self._stage_timer: _Timer | None = None
        self._hard_timer: _Timer | None = None
        self._expiry: WatchdogExpiry | None = None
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
            ceiling = self.policy.ceiling_for(stage)
            if ceiling is None:
                return
            with self._lock:
                if self._closed:
                    return
                if self._stage is not None:
                    raise RuntimeError(
                        f"watchdog stage {self._stage!r} remained open before {stage!r}"
                    )
                self._stage = stage
                timer = self.timer_factory(
                    ceiling,
                    lambda: self._expire(stage, ceiling),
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
            self._stage_timer = None
            self._hard_timer = None
        if stage_timer is not None:
            stage_timer.cancel()
        if hard_timer is not None:
            hard_timer.cancel()

    def _expire(self, stage: str, ceiling_seconds: int) -> None:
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
            ceiling_seconds=ceiling_seconds,
            cancel_grace_seconds=self.policy.cancel_grace_seconds,
            cancellation_requested=cancellation_requested,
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
            self._stage_timer = None
            self._hard_timer = None
        if stage_timer is not None:
            stage_timer.cancel()
        if hard_timer is not None:
            hard_timer.cancel()
