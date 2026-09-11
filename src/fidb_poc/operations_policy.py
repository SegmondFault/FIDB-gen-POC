"""Validated scheduling, admission and notification policy for queue workers."""

from __future__ import annotations

import fcntl
import json
import os
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Mapping, Sequence
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .timing import CellStage

DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
NOTIFICATION_EVENTS = (
    "job-failed",
    "job-requeued",
    "queue-drained",
    "resource-blocked",
    "schedule-cutoff",
)


def _only_keys(row: Mapping[str, object], allowed: set[str], context: str) -> None:
    unknown = set(row) - allowed
    if unknown:
        raise ValueError(f"{context} contains unsupported fields: {sorted(unknown)}")


def _nonnegative_number(value: object, context: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{context} must be a non-negative number")
    return float(value)


def _clock(value: object, context: str) -> time:
    if not isinstance(value, str):
        raise ValueError(f"{context} must use HH:MM")
    try:
        parsed = time.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"{context} must use HH:MM") from error
    if parsed.second or parsed.microsecond or len(value) != 5:
        raise ValueError(f"{context} must use HH:MM")
    return parsed


def _table(document: Mapping[str, object], name: str) -> Mapping[str, object]:
    value = document.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"queue {name} must be a table")
    return value


@dataclass(frozen=True)
class ScheduleState:
    claims_allowed: bool
    reason: str
    window_started_at: str | None
    stop_claiming_at: str | None
    hard_cutoff_at: str | None
    next_window_at: str | None

    def document(self) -> dict[str, object]:
        return {
            "claims_allowed": self.claims_allowed,
            "reason": self.reason,
            "window_started_at": self.window_started_at,
            "stop_claiming_at": self.stop_claiming_at,
            "hard_cutoff_at": self.hard_cutoff_at,
            "next_window_at": self.next_window_at,
        }


@dataclass(frozen=True)
class DateScheduleOverride:
    date: date
    enabled: bool
    start: time
    stop_claiming: time
    hard_cutoff: time | None

    def document(self) -> dict[str, object]:
        return {
            "date": self.date.isoformat(),
            "enabled": self.enabled,
            "start": self.start.strftime("%H:%M"),
            "stop_claiming": self.stop_claiming.strftime("%H:%M"),
            "hard_cutoff": (
                self.hard_cutoff.strftime("%H:%M") if self.hard_cutoff else None
            ),
        }


@dataclass(frozen=True)
class TailFillPolicy:
    enabled: bool = False
    max_active_blocks: int = 1
    minimum_idle_slots: int = 4
    conservative_block_minutes: int = 60
    require_estimated_fit_before_cutoff: bool = True

    def document(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "max_active_blocks": self.max_active_blocks,
            "minimum_idle_slots": self.minimum_idle_slots,
            "conservative_block_minutes": self.conservative_block_minutes,
            "require_estimated_fit_before_cutoff": (
                self.require_estimated_fit_before_cutoff
            ),
        }


@dataclass(frozen=True)
class SchedulePolicy:
    enabled: bool = False
    timezone_name: str = "UTC"
    days: tuple[str, ...] = DAY_NAMES
    start: time = time(0, 0)
    stop_claiming: time = time(23, 58)
    hard_cutoff: time | None = time(23, 59)
    finish_started_batch: bool = False
    chain_batches: bool = False
    tail_fill: TailFillPolicy = TailFillPolicy()
    date_overrides: tuple[DateScheduleOverride, ...] = ()

    @property
    def zone(self) -> ZoneInfo:
        return ZoneInfo(self.timezone_name)

    def document(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "timezone": self.timezone_name,
            "days": list(self.days),
            "start": self.start.strftime("%H:%M"),
            "stop_claiming": self.stop_claiming.strftime("%H:%M"),
            "hard_cutoff": (
                self.hard_cutoff.strftime("%H:%M") if self.hard_cutoff else None
            ),
            "finish_started_batch": self.finish_started_batch,
            "chain_batches": self.chain_batches,
            "tail_fill": self.tail_fill.document(),
            "date_overrides": [override.document() for override in self.date_overrides],
        }

    def _boundary(self, start_date: date, start: time, clock: time) -> datetime:
        day = start_date
        if clock <= start:
            day += timedelta(days=1)
        return datetime.combine(day, clock, self.zone)

    def _override_for(self, start_date: date) -> DateScheduleOverride | None:
        return next(
            (
                override
                for override in self.date_overrides
                if override.date == start_date
            ),
            None,
        )

    def _window(
        self, start_date: date
    ) -> tuple[bool, datetime, datetime, datetime | None]:
        override = self._override_for(start_date)
        start = override.start if override else self.start
        stop_claiming = override.stop_claiming if override else self.stop_claiming
        hard_cutoff = override.hard_cutoff if override else self.hard_cutoff
        enabled = (
            override.enabled
            if override is not None
            else DAY_NAMES[start_date.weekday()] in self.days
        )
        started = datetime.combine(start_date, start, self.zone)
        stop = self._boundary(start_date, start, stop_claiming)
        cutoff = (
            self._boundary(start_date, start, hard_cutoff)
            if hard_cutoff is not None
            else None
        )
        if cutoff is not None and stop > cutoff:
            raise ValueError("schedule stop_claiming must not be after hard_cutoff")
        return enabled, started, stop, cutoff

    def evaluate(self, now: datetime | None = None) -> ScheduleState:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("schedule evaluation requires a timezone-aware datetime")
        local = current.astimezone(self.zone)
        if not self.enabled:
            return ScheduleState(True, "schedule-disabled", None, None, None, None)

        active_window = None
        for candidate_date in (local.date() - timedelta(days=1), local.date()):
            enabled, started, stop, cutoff = self._window(candidate_date)
            if enabled and started <= local < (cutoff or stop):
                active_window = (started, stop, cutoff)
        if active_window is None:
            started = stop = cutoff = None
            inside = False
            claims_allowed = False
        else:
            started, stop, cutoff = active_window
            inside = True
            claims_allowed = local < stop

        next_window = None
        for offset in range(0, 9):
            next_date = local.date() + timedelta(days=offset)
            enabled, next_start, _next_stop, _next_cutoff = self._window(next_date)
            if not enabled:
                continue
            if next_start > local:
                next_window = next_start
                break

        if claims_allowed:
            reason = "inside-claim-window"
        elif inside:
            reason = "claim-window-closed"
        else:
            reason = "outside-schedule-window"
        return ScheduleState(
            claims_allowed,
            reason,
            started.isoformat() if started is not None else None,
            stop.isoformat() if stop is not None else None,
            cutoff.isoformat() if cutoff is not None else None,
            next_window.isoformat() if next_window else None,
        )


@dataclass(frozen=True)
class ResourcePolicy:
    min_available_memory_gib: float = 0
    min_free_disk_gib: float = 0
    max_load_per_cpu: float = 0
    max_temperature_c: float = 0

    def document(self) -> dict[str, float]:
        return {
            "min_available_memory_gib": self.min_available_memory_gib,
            "min_free_disk_gib": self.min_free_disk_gib,
            "max_load_per_cpu": self.max_load_per_cpu,
            "max_temperature_c": self.max_temperature_c,
        }


@dataclass(frozen=True)
class ResourceState:
    passed: bool
    reasons: tuple[str, ...]
    metrics: Mapping[str, float | int | None]

    def document(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "reasons": list(self.reasons),
            "metrics": dict(self.metrics),
        }


def _available_memory_bytes() -> int:
    linux_memory = Path("/proc/meminfo")
    if linux_memory.is_file():
        for line in linux_memory.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
        raise OSError("/proc/meminfo does not report MemAvailable")
    if (
        Path("/usr/bin/memory_pressure").is_file()
        and Path("/usr/sbin/sysctl").is_file()
    ):
        pressure = subprocess.run(
            ["/usr/bin/memory_pressure", "-Q"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        total = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "hw.memsize"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        match = re.search(
            r"System-wide memory free percentage:\s*(\d+)%", pressure.stdout
        )
        if pressure.returncode == 0 and total.returncode == 0 and match:
            return int(total.stdout.strip()) * int(match.group(1)) // 100
    raise OSError("available-memory probe is unsupported on this host")


def _temperature_c() -> float | None:
    readings: list[float] = []
    thermal_root = Path("/sys/class/thermal")
    if thermal_root.is_dir():
        for path in thermal_root.glob("thermal_zone*/temp"):
            try:
                value = float(path.read_text(encoding="ascii").strip())
            except (OSError, UnicodeError, ValueError):
                continue
            readings.append(value / 1000 if value > 1000 else value)
    return max(readings) if readings else None


def evaluate_resources(
    policy: ResourcePolicy,
    project_root: Path,
    *,
    memory_bytes: int | None = None,
    free_disk_bytes: int | None = None,
    load_1m: float | None = None,
    logical_cpus: int | None = None,
    temperature_c: float | None = None,
) -> ResourceState:
    gib = 1024**3
    memory = _available_memory_bytes() if memory_bytes is None else memory_bytes
    disk = (
        shutil.disk_usage(project_root).free
        if free_disk_bytes is None
        else free_disk_bytes
    )
    load = os.getloadavg()[0] if load_1m is None else load_1m
    cpus = os.cpu_count() or 1 if logical_cpus is None else logical_cpus
    temperature = _temperature_c() if temperature_c is None else temperature_c
    metrics: dict[str, float | int | None] = {
        "available_memory_gib": round(memory / gib, 3),
        "free_disk_gib": round(disk / gib, 3),
        "load_1m": round(load, 3),
        "logical_cpus": cpus,
        "load_per_cpu": round(load / max(1, cpus), 4),
        "temperature_c": round(temperature, 2) if temperature is not None else None,
    }
    reasons: list[str] = []
    if memory / gib < policy.min_available_memory_gib:
        reasons.append("available-memory-below-minimum")
    if disk / gib < policy.min_free_disk_gib:
        reasons.append("free-disk-below-minimum")
    if policy.max_load_per_cpu and load / max(1, cpus) > policy.max_load_per_cpu:
        reasons.append("load-per-cpu-above-maximum")
    if policy.max_temperature_c:
        if temperature is None:
            reasons.append("temperature-unavailable")
        elif temperature > policy.max_temperature_c:
            reasons.append("temperature-above-maximum")
    return ResourceState(not reasons, tuple(reasons), metrics)


@dataclass(frozen=True)
class NotificationPolicy:
    events: tuple[str, ...] = NOTIFICATION_EVENTS
    outbox: Path | None = None
    webhook_url_env: str | None = None
    webhook_bearer_env: str | None = None
    timeout_seconds: int = 10

    def document(self) -> dict[str, object]:
        return {
            "events": list(self.events),
            "outbox": str(self.outbox) if self.outbox else None,
            "webhook_url_env": self.webhook_url_env,
            "webhook_bearer_env": self.webhook_bearer_env,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(frozen=True)
class StageCeiling:
    stage: str
    ceiling_seconds: int
    progress_stall_seconds: int | None = None

    def document(self) -> dict[str, object]:
        document: dict[str, object] = {
            "stage": self.stage,
            "ceiling_seconds": self.ceiling_seconds,
        }
        if self.progress_stall_seconds is not None:
            document["progress_stall_seconds"] = self.progress_stall_seconds
        return document


@dataclass(frozen=True)
class StageWatchdogPolicy:
    """Reviewed wall-time bounds enforced inside each worker process."""

    enabled: bool = False
    cancel_grace_seconds: int = 30
    stages: tuple[StageCeiling, ...] = ()

    def ceiling_for(self, stage: str | CellStage) -> int | None:
        ceiling = self.stage_policy_for(stage)
        return ceiling.ceiling_seconds if ceiling is not None else None

    def stage_policy_for(self, stage: str | CellStage) -> StageCeiling | None:
        name = stage.value if isinstance(stage, CellStage) else stage
        return next(
            (ceiling for ceiling in self.stages if ceiling.stage == name),
            None,
        )

    def document(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "cancel_grace_seconds": self.cancel_grace_seconds,
            "stages": [ceiling.document() for ceiling in self.stages],
        }


@dataclass(frozen=True)
class OperationsPolicy:
    schedule: SchedulePolicy
    resources: ResourcePolicy
    notifications: NotificationPolicy
    watchdog: StageWatchdogPolicy = StageWatchdogPolicy()

    def document(self) -> dict[str, object]:
        return {
            "schedule": self.schedule.document(),
            "resources": self.resources.document(),
            "notifications": self.notifications.document(),
            "watchdog": self.watchdog.document(),
        }


def evaluate_operations(
    policy: OperationsPolicy,
    project_root: Path,
    *,
    now: datetime | None = None,
) -> dict[str, object]:
    schedule = policy.schedule.evaluate(now)
    resources = evaluate_resources(policy.resources, project_root)
    return {
        "schema_version": "fidb-operations-preflight/v1",
        "checked_at": (now or datetime.now(timezone.utc))
        .astimezone(timezone.utc)
        .isoformat(),
        "ready": schedule.claims_allowed and resources.passed,
        "schedule": schedule.document(),
        "resources": resources.document(),
        "policy": policy.document(),
    }


def load_operations_policy(
    document: Mapping[str, object], project_root: Path
) -> OperationsPolicy:
    schedule_row = _table(document, "schedule")
    _only_keys(
        schedule_row,
        {
            "enabled",
            "timezone",
            "days",
            "start",
            "stop_claiming",
            "hard_cutoff",
            "finish_started_batch",
            "chain_batches",
            "date_overrides",
            "tail_fill",
        },
        "schedule table",
    )
    enabled = schedule_row.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("schedule enabled must be a boolean")
    timezone_name = schedule_row.get("timezone", "UTC")
    if not isinstance(timezone_name, str) or not timezone_name:
        raise ValueError("schedule timezone must be a non-empty IANA timezone")
    try:
        ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError as error:
        raise ValueError(f"unknown schedule timezone: {timezone_name}") from error
    raw_days = schedule_row.get("days", list(DAY_NAMES))
    if (
        not isinstance(raw_days, list)
        or not raw_days
        or any(day not in DAY_NAMES for day in raw_days)
        or len(set(raw_days)) != len(raw_days)
    ):
        raise ValueError(f"schedule days must be unique values from {list(DAY_NAMES)}")
    finish_started_batch = schedule_row.get("finish_started_batch", False)
    if not isinstance(finish_started_batch, bool):
        raise ValueError("schedule finish_started_batch must be a boolean")
    chain_batches = schedule_row.get("chain_batches", False)
    if not isinstance(chain_batches, bool):
        raise ValueError("schedule chain_batches must be a boolean")
    if chain_batches and not finish_started_batch:
        raise ValueError("schedule chain_batches requires finish_started_batch")
    tail_fill_row = schedule_row.get("tail_fill", {})
    if not isinstance(tail_fill_row, dict):
        raise ValueError("schedule tail_fill must be a table")
    _only_keys(
        tail_fill_row,
        {
            "enabled",
            "max_active_blocks",
            "minimum_idle_slots",
            "conservative_block_minutes",
            "require_estimated_fit_before_cutoff",
        },
        "schedule tail_fill table",
    )
    tail_fill_enabled = tail_fill_row.get("enabled", False)
    require_fit = tail_fill_row.get("require_estimated_fit_before_cutoff", True)
    if not isinstance(tail_fill_enabled, bool) or not isinstance(require_fit, bool):
        raise ValueError("schedule tail_fill booleans must be boolean")
    max_active_blocks = tail_fill_row.get(
        "max_active_blocks", 2 if tail_fill_enabled else 1
    )
    minimum_idle_slots = tail_fill_row.get("minimum_idle_slots", 4)
    conservative_block_minutes = tail_fill_row.get("conservative_block_minutes", 60)
    for value, label in (
        (max_active_blocks, "max_active_blocks"),
        (minimum_idle_slots, "minimum_idle_slots"),
        (conservative_block_minutes, "conservative_block_minutes"),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"schedule tail_fill {label} must be a positive integer")
    if max_active_blocks not in {1, 2}:
        raise ValueError("schedule tail_fill max_active_blocks must be 1 or 2")
    if tail_fill_enabled and (
        max_active_blocks != 2 or not chain_batches or not finish_started_batch
    ):
        raise ValueError(
            "enabled tail_fill requires two active blocks and chained finished batches"
        )
    tail_fill = TailFillPolicy(
        enabled=tail_fill_enabled,
        max_active_blocks=max_active_blocks,
        minimum_idle_slots=minimum_idle_slots,
        conservative_block_minutes=conservative_block_minutes,
        require_estimated_fit_before_cutoff=require_fit,
    )
    start = _clock(schedule_row.get("start", "00:00"), "schedule start")
    stop_claiming = _clock(
        schedule_row.get("stop_claiming", "23:58"),
        "schedule stop_claiming",
    )
    hard_cutoff_value = schedule_row.get(
        "hard_cutoff", None if finish_started_batch else "23:59"
    )
    hard_cutoff = (
        _clock(hard_cutoff_value, "schedule hard_cutoff")
        if hard_cutoff_value is not None
        else None
    )
    raw_overrides = schedule_row.get("date_overrides", [])
    if not isinstance(raw_overrides, list):
        raise ValueError("schedule date_overrides must be an array of tables")
    overrides: list[DateScheduleOverride] = []
    override_dates: set[date] = set()
    for index, row in enumerate(raw_overrides):
        context = f"schedule date_overrides[{index}]"
        if not isinstance(row, dict):
            raise ValueError(f"{context} must be a table")
        _only_keys(
            row,
            {"date", "enabled", "start", "stop_claiming", "hard_cutoff"},
            context,
        )
        raw_date = row.get("date")
        if not isinstance(raw_date, str):
            raise ValueError(f"{context} date must use YYYY-MM-DD")
        try:
            override_date = date.fromisoformat(raw_date)
        except ValueError as error:
            raise ValueError(f"{context} date must use YYYY-MM-DD") from error
        if override_date in override_dates:
            raise ValueError(f"duplicate schedule date override: {raw_date}")
        override_dates.add(override_date)
        override_enabled = row.get("enabled", True)
        if not isinstance(override_enabled, bool):
            raise ValueError(f"{context} enabled must be a boolean")
        override_hard_cutoff_value = row.get("hard_cutoff", hard_cutoff_value)
        override = DateScheduleOverride(
            date=override_date,
            enabled=override_enabled,
            start=_clock(row.get("start", start.strftime("%H:%M")), f"{context} start"),
            stop_claiming=_clock(
                row.get("stop_claiming", stop_claiming.strftime("%H:%M")),
                f"{context} stop_claiming",
            ),
            hard_cutoff=(
                _clock(override_hard_cutoff_value, f"{context} hard_cutoff")
                if override_hard_cutoff_value is not None
                else None
            ),
        )
        overrides.append(override)
    schedule = SchedulePolicy(
        enabled=enabled,
        timezone_name=timezone_name,
        days=tuple(raw_days),
        start=start,
        stop_claiming=stop_claiming,
        hard_cutoff=hard_cutoff,
        finish_started_batch=finish_started_batch,
        chain_batches=chain_batches,
        tail_fill=tail_fill,
        date_overrides=tuple(overrides),
    )
    schedule._window(date(2026, 1, 1))
    for override in overrides:
        schedule._window(override.date)

    resources_row = _table(document, "resources")
    resource_fields = {
        "min_available_memory_gib",
        "min_free_disk_gib",
        "max_load_per_cpu",
        "max_temperature_c",
    }
    _only_keys(resources_row, resource_fields, "resources table")
    resources = ResourcePolicy(
        **{
            field: _nonnegative_number(
                resources_row.get(field, 0), f"resources {field}"
            )
            for field in resource_fields
        }
    )

    notifications_row = _table(document, "notifications")
    _only_keys(
        notifications_row,
        {
            "events",
            "outbox",
            "webhook_url_env",
            "webhook_bearer_env",
            "timeout_seconds",
        },
        "notifications table",
    )
    raw_events = notifications_row.get("events", list(NOTIFICATION_EVENTS))
    if (
        not isinstance(raw_events, list)
        or any(event not in NOTIFICATION_EVENTS for event in raw_events)
        or len(set(raw_events)) != len(raw_events)
    ):
        raise ValueError(
            "notification events must be unique values from "
            f"{list(NOTIFICATION_EVENTS)}"
        )
    outbox_value = notifications_row.get("outbox")
    outbox = None
    if outbox_value is not None:
        if not isinstance(outbox_value, str) or not outbox_value:
            raise ValueError("notifications outbox must be a relative project path")
        candidate = Path(outbox_value)
        if candidate.is_absolute():
            raise ValueError("notifications outbox must be a relative project path")
        outbox = (project_root / candidate).resolve()
        try:
            outbox.relative_to(project_root.resolve())
        except ValueError as error:
            raise ValueError("notifications outbox escaped the project root") from error
    env_values: dict[str, str | None] = {}
    for field in ("webhook_url_env", "webhook_bearer_env"):
        value = notifications_row.get(field)
        if value is not None and (
            not isinstance(value, str)
            or not value
            or not value.replace("_", "A").isalnum()
            or value.upper() != value
        ):
            raise ValueError(
                f"notifications {field} must name an uppercase environment variable"
            )
        env_values[field] = value
    timeout_seconds = notifications_row.get("timeout_seconds", 10)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 1 <= timeout_seconds <= 60
    ):
        raise ValueError("notifications timeout_seconds must be 1-60")
    notifications = NotificationPolicy(
        events=tuple(raw_events),
        outbox=outbox,
        webhook_url_env=env_values["webhook_url_env"],
        webhook_bearer_env=env_values["webhook_bearer_env"],
        timeout_seconds=timeout_seconds,
    )

    watchdog_row = _table(document, "watchdog")
    _only_keys(
        watchdog_row,
        {"enabled", "cancel_grace_seconds", "stages"},
        "watchdog table",
    )
    watchdog_enabled = watchdog_row.get("enabled", False)
    if not isinstance(watchdog_enabled, bool):
        raise ValueError("watchdog enabled must be a boolean")
    cancel_grace_seconds = watchdog_row.get("cancel_grace_seconds", 30)
    if (
        isinstance(cancel_grace_seconds, bool)
        or not isinstance(cancel_grace_seconds, int)
        or not 1 <= cancel_grace_seconds <= 300
    ):
        raise ValueError("watchdog cancel_grace_seconds must be 1-300")
    raw_ceilings = watchdog_row.get("stages", [])
    if not isinstance(raw_ceilings, list):
        raise ValueError("watchdog stages must be an array of tables")
    known_stages = {stage.value for stage in CellStage}
    seen_stages: set[str] = set()
    stage_ceilings: list[StageCeiling] = []
    for index, row in enumerate(raw_ceilings):
        context = f"watchdog stages[{index}]"
        if not isinstance(row, dict):
            raise ValueError(f"{context} must be a table")
        _only_keys(
            row,
            {"stage", "ceiling_seconds", "progress_stall_seconds"},
            context,
        )
        stage = row.get("stage")
        if not isinstance(stage, str) or stage not in known_stages:
            raise ValueError(f"{context} stage must be one of {sorted(known_stages)}")
        if stage in seen_stages:
            raise ValueError(f"duplicate watchdog stage: {stage}")
        seen_stages.add(stage)
        ceiling_seconds = row.get("ceiling_seconds")
        if (
            isinstance(ceiling_seconds, bool)
            or not isinstance(ceiling_seconds, int)
            or not 1 <= ceiling_seconds <= 86_400
        ):
            raise ValueError(f"{context} ceiling_seconds must be 1-86400")
        progress_stall_seconds = row.get("progress_stall_seconds")
        if progress_stall_seconds is not None and (
            isinstance(progress_stall_seconds, bool)
            or not isinstance(progress_stall_seconds, int)
            or not 1 <= progress_stall_seconds <= ceiling_seconds
        ):
            raise ValueError(
                f"{context} progress_stall_seconds must be 1-ceiling_seconds"
            )
        if (
            progress_stall_seconds is not None
            and stage != CellStage.GHIDRA_IMPORT_ANALYSIS.value
        ):
            raise ValueError(
                f"{context} progress_stall_seconds is supported only for "
                f"{CellStage.GHIDRA_IMPORT_ANALYSIS.value}"
            )
        stage_ceilings.append(
            StageCeiling(stage, ceiling_seconds, progress_stall_seconds)
        )
    if watchdog_enabled and not stage_ceilings:
        raise ValueError("enabled watchdog requires at least one stage ceiling")
    watchdog = StageWatchdogPolicy(
        enabled=watchdog_enabled,
        cancel_grace_seconds=cancel_grace_seconds,
        stages=tuple(stage_ceilings),
    )
    return OperationsPolicy(schedule, resources, notifications, watchdog)


def emit_notification(
    policy: NotificationPolicy,
    event: str,
    payload: Mapping[str, object],
    *,
    now: datetime | None = None,
) -> dict[str, object] | None:
    if event not in policy.events:
        return None
    occurred = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    document = {
        "schema_version": "fidb-notification/v1",
        "event": event,
        "occurred_at": occurred.isoformat(),
        "payload": dict(payload),
    }
    encoded = (
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    if policy.outbox is not None:
        policy.outbox.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(
            policy.outbox,
            os.O_APPEND
            | os.O_CREAT
            | os.O_WRONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise OSError(
                    f"notification outbox is not a regular file: {policy.outbox}"
                )
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            offset = 0
            while offset < len(encoded):
                offset += os.write(descriptor, encoded[offset:])
            os.fsync(descriptor)
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        parent_descriptor = os.open(
            policy.outbox.parent,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            os.fsync(parent_descriptor)
        finally:
            os.close(parent_descriptor)

    delivery: dict[str, object] = {
        "outbox": str(policy.outbox) if policy.outbox else None
    }
    if policy.webhook_url_env:
        url = os.environ.get(policy.webhook_url_env)
        if url:
            try:
                if not url.startswith("https://"):
                    raise ValueError("notification webhook must use HTTPS")
                headers = {"Content-Type": "application/json"}
                if policy.webhook_bearer_env:
                    token = os.environ.get(policy.webhook_bearer_env)
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                request = Request(
                    url, data=encoded.rstrip(), headers=headers, method="POST"
                )
                with urlopen(request, timeout=policy.timeout_seconds) as response:
                    delivery["webhook_status"] = response.status
            except Exception as error:  # notification failure cannot corrupt a lease
                delivery["webhook_error"] = f"{type(error).__name__}: {error}"
    return delivery
