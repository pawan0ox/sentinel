"""Bounded temporal event history for TPAD.

This module deliberately does not mutate Sentinel's ContextGraph and does not
perform model inference. It is intended to be owned by one TPAD worker thread.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from ..schema import EventType, SecurityEvent

# Events that establish a new causal segment for the affected process(es).
_CAUSAL_BARRIERS = {
    EventType.PROCESS_CREATED,
    EventType.PROCESS_EXITED,
    EventType.NETWORK_CONNECTION,
    EventType.NETWORK_LISTEN,
    EventType.PRIVILEGE_CHANGE,
}


@dataclass(slots=True)
class EventAggregate:
    """One representative event plus compact temporal sequence markers."""

    event: SecurityEvent
    first_ts: datetime
    last_ts: datetime
    first_seq: int
    last_seq: int
    count: int = 1
    delta_t_ema: float | None = None
    _previous_ts: datetime | None = field(repr=False, default=None)
    _created_monotonic: float = field(repr=False, default_factory=time.monotonic)
    _stride_bucket: int = field(repr=False, default=0)

    def absorb(self, event: SecurityEvent, seq: int, alpha: float) -> None:
        """Fold an equivalent event into this aggregate."""
        delta = ((event.timestamp - self._previous_ts).total_seconds()
                 if self._previous_ts is not None else None)
        if delta is not None and delta >= 0:
            self.delta_t_ema = delta if self.delta_t_ema is None else (
                alpha * delta + (1.0 - alpha) * self.delta_t_ema
            )
        self._previous_ts = event.timestamp
        self.last_ts = event.timestamp
        self.last_seq = seq
        self.count += 1

    def to_dict(self) -> dict:
        return {
            "event": self.event.to_record(),
            "first_ts": self.first_ts.isoformat(),
            "last_ts": self.last_ts.isoformat(),
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "count": self.count,
            "delta_t_ema": self.delta_t_ema,
        }


@dataclass(slots=True)
class TemporalBufferStats:
    events_received: int = 0
    events_coalesced: int = 0
    events_shed: int = 0
    capacity_dropped: int = 0
    records_evicted: int = 0
    out_of_order_intervals: int = 0
    expired_records: int = 0

    def snapshot(self, depth: int) -> dict[str, int]:
        return {
            "events_received": self.events_received,
            "events_coalesced": self.events_coalesced,
            "events_shed": self.events_shed,
            "capacity_dropped": self.capacity_dropped,
            "records_evicted": self.records_evicted,
            "out_of_order_intervals": self.out_of_order_intervals,
            "expired_records": self.expired_records,
            "buffer_depth": depth,
        }


class TemporalEventBuffer:
    """Single-owner, bounded event history with causal-aware coalescing.

    Only FILE_ACCESSED events are coalesced initially. They are coalesced only
    for the same process identity, target, and stride bucket. A causal barrier
    closes the active group for the affected process. Low-signal shedding is
    opt-in via event metadata (``tpad_low_signal=True``); sensitive file access
    is never assumed to be low-signal by default.
    """

    def __init__(
        self,
        *,
        max_records: int = 50_000,
        retention_seconds: float = 120.0,
        stride_seconds: float = 10.0,
        ema_alpha: float = 0.2,
        low_signal: Callable[[SecurityEvent], bool] | None = None,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records must be >= 1")
        if retention_seconds <= 0 or stride_seconds <= 0:
            raise ValueError("retention_seconds and stride_seconds must be > 0")
        if not 0 < ema_alpha <= 1:
            raise ValueError("ema_alpha must be in (0, 1]")
        self.max_records = max_records
        self.retention_seconds = retention_seconds
        self.stride_seconds = stride_seconds
        self.ema_alpha = ema_alpha
        self._low_signal = low_signal or (lambda event: event.metadata.get("tpad_low_signal") is True)
        self._records: deque[EventAggregate] = deque()
        # The active aggregate is scoped by PID. Process starttime is checked
        # before merging, preventing accidental coalescing across PID reuse.
        self._active_by_pid: dict[int, EventAggregate] = {}
        self.stats = TemporalBufferStats()
        self._last_seq = -1

    def add(self, event: SecurityEvent, seq: int) -> bool:
        """Add an event; return False only when capacity policy rejects it."""
        if seq < 0:
            raise ValueError("seq must be >= 0")
        if seq <= self._last_seq:
            raise ValueError("seq must increase strictly for each ingested event")
        self._last_seq = seq
        self.stats.events_received += 1
        now = time.monotonic()
        self.prune(now)

        if event.event_type is EventType.FILE_ACCESSED and event.pid is not None and event.target:
            bucket = int(event.timestamp.timestamp() // self.stride_seconds)
            current = self._active_by_pid.get(event.pid)
            if current is not None and self._can_coalesce(current, event, bucket):
                if event.timestamp < current._previous_ts:
                    self.stats.out_of_order_intervals += 1
                current.absorb(event, seq, self.ema_alpha)
                self.stats.events_coalesced += 1
                return True

            if not self._make_room(event):
                return False
            aggregate = EventAggregate(
                event=event,
                first_ts=event.timestamp,
                last_ts=event.timestamp,
                first_seq=seq,
                last_seq=seq,
                _previous_ts=event.timestamp,
                _created_monotonic=now,
                _stride_bucket=bucket,
            )
            self._records.append(aggregate)
            self._active_by_pid[event.pid] = aggregate
            return True

        # Non-access events terminate the relevant process' active access run.
        self._close_causal_groups(event)
        if not self._make_room(event):
            return False
        self._records.append(EventAggregate(
            event=event,
            first_ts=event.timestamp,
            last_ts=event.timestamp,
            first_seq=seq,
            last_seq=seq,
            _previous_ts=event.timestamp,
            _created_monotonic=now,
        ))
        return True

    def _can_coalesce(self, current: EventAggregate, event: SecurityEvent, bucket: int) -> bool:
        previous = current.event
        return (
            current._stride_bucket == bucket
            and previous.pid == event.pid
            and previous.target == event.target
            and self._process_starttime(previous) == self._process_starttime(event)
        )

    @staticmethod
    def _process_starttime(event: SecurityEvent) -> int | None:
        value = event.metadata.get("starttime")
        return value if type(value) is int and value >= 0 else None

    def _close_causal_groups(self, event: SecurityEvent) -> None:
        affected: set[int] = set()
        if event.pid is not None:
            affected.add(event.pid)
        if event.event_type is EventType.PROCESS_CREATED and event.ppid is not None:
            affected.add(event.ppid)
        if event.event_type in _CAUSAL_BARRIERS or event.event_type is not EventType.FILE_ACCESSED:
            for pid in affected:
                self._active_by_pid.pop(pid, None)

    def _make_room(self, incoming: SecurityEvent) -> bool:
        if len(self._records) < self.max_records:
            return True
        # Shed only records explicitly marked low-signal. Never infer that a
        # sensitive FILE_ACCESSED event is safe to discard.
        victim = next((record for record in self._records if self._low_signal(record.event)), None)
        if victim is not None:
            self._records.remove(victim)
            self.stats.events_shed += victim.count
            self.stats.records_evicted += 1
            self._remove_active_reference(victim)
            return True
        if self._low_signal(incoming):
            self.stats.events_shed += 1
        else:
            self.stats.capacity_dropped += 1
        return False

    def _remove_active_reference(self, record: EventAggregate) -> None:
        pid = record.event.pid
        if pid is not None and self._active_by_pid.get(pid) is record:
            self._active_by_pid.pop(pid, None)

    def prune(self, now_monotonic: float | None = None) -> int:
        """Expire records by arrival age; return the number removed."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        removed = 0
        while self._records and now - self._records[0]._created_monotonic > self.retention_seconds:
            record = self._records.popleft()
            self._remove_active_reference(record)
            removed += 1
        self.stats.expired_records += removed
        return removed

    def snapshot(self) -> list[EventAggregate]:
        """Return a shallow, sequence-ordered snapshot for the owning worker."""
        return list(sorted(self._records, key=lambda record: record.first_seq))

    def diagnostics(self) -> dict[str, int]:
        return self.stats.snapshot(len(self._records))

    def __len__(self) -> int:
        return len(self._records)
