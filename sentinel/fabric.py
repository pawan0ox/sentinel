"""Unified Security Event Fabric (USEF).

"Collect once, consume many times" (Component Explanation §4). The fabric is an
in-process publish/subscribe bus with:

* multiple consumers, each with its own filter (event types, categories,
  predicate, minimum priority) -> routing/filtering;
* a bounded priority buffer: higher-priority events are dispatched first and,
  when the buffer is full, the lowest-priority buffered event is evicted;
* ordered processing stages, so the Context Engine sees an event before the
  Detection Engine evaluates it (stage numbers are explicit, not implicit);
* error isolation: an exception in one consumer is logged and counted and does
  not affect delivery to the others. A consumer that fails repeatedly is
  quarantined (disabled) rather than taking down the runtime.

Dispatch is synchronous via ``dispatch()`` so behaviour is deterministic and
testable; the runtime calls it from its loop thread. Publishing is thread-safe.

Batch/stage semantics: each dispatch round takes the *oldest* buffered events
(publish order) as a batch and delivers it stage by stage - every stage-10
consumer sees the whole batch before any stage-20 consumer sees any of it.

What priority means (audit 2026-11-03):
  * load shedding - when the buffer is full the newest event of the lowest
    priority is evicted (O(1)); higher-priority events survive overload;
  * intra-batch order - non-causal consumers receive a batch highest-priority first;
  * causal consumers (``causal=True``, the Context Engine) receive strict publish order.
Batches are selected in publish order, *not* by priority: selecting by priority
let a later HIGH event overtake its earlier NORMAL causes across batch
boundaries (effects before causes in the Context Graph).

Accounting invariant: published == dispatched + dropped + pending.
"""
from __future__ import annotations

import itertools
import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .schema import EventCategory, EventType, Priority, SecurityEvent

log = logging.getLogger("sentinel.fabric")

Handler = Callable[[SecurityEvent], None]

# Conventional stages. Lower runs first for each event.
STAGE_CONTEXT = 10
STAGE_TPAD = 15
STAGE_DETECTION = 20
STAGE_STORAGE = 30
STAGE_DEFAULT = 50


@dataclass
class EventFilter:
    event_types: frozenset[EventType] | None = None
    categories: frozenset[EventCategory] | None = None
    min_priority: Priority = Priority.LOW
    predicate: Callable[[SecurityEvent], bool] | None = None

    def matches(self, event: SecurityEvent) -> bool:
        if self.event_types is not None and event.event_type not in self.event_types:
            return False
        if self.categories is not None and event.category not in self.categories:
            return False
        if event.priority is not None and event.priority < self.min_priority:
            return False
        if self.predicate is not None and not self.predicate(event):
            return False
        return True


@dataclass
class Subscription:
    sub_id: int
    name: str
    handler: Handler
    filter: EventFilter
    stage: int = STAGE_DEFAULT
    causal: bool = False
    delivered: int = 0
    errors: int = 0
    consecutive_errors: int = 0
    enabled: bool = True
    last_error: str | None = None
    requires: int | None = None
    dependency_skips: int = 0


@dataclass(slots=True)
class _Buffered:
    seq: int
    event: SecurityEvent
    on_drop: Callable[[], None] | None = None
    succeeded: int = 0
    failed: int = 0
    successful_dependencies: set[int] | None = None


@dataclass
class FabricStats:
    published: int = 0
    dispatched: int = 0
    dropped: int = 0
    rejected: int = 0
    dropped_incoming: int = 0
    evicted: int = 0
    fanout: dict[str, int] = field(default_factory=lambda: dict(complete=0, partial=0, failed=0, unrouted=0))
    per_type: dict[str, int] = field(default_factory=dict)


class EventFabric:
    def __init__(self, max_buffer: int = 10_000, quarantine_after: int = 25) -> None:
        if max_buffer < 1:
            raise ValueError("max_buffer must be >= 1")
        self.max_buffer = max_buffer
        self.quarantine_after = quarantine_after
        # one FIFO per priority level
        self._buckets: dict[int, deque[_Buffered]] = {int(p): deque() for p in Priority}
        self._size = 0
        self._last_drop_log = 0.0
        self._seq = itertools.count()
        self._sub_ids = itertools.count(1)
        self._subs: list[Subscription] = []
        self._lock = threading.RLock()
        self._dispatching = threading.Lock()
        self.stats = FabricStats()

    # -- subscription management -------------------------------------------------
    def subscribe(
        self,
        name: str,
        handler: Handler,
        *,
        event_types: Iterable[EventType] | None = None,
        categories: Iterable[EventCategory] | None = None,
        min_priority: Priority = Priority.LOW,
        predicate: Callable[[SecurityEvent], bool] | None = None,
        stage: int = STAGE_DEFAULT,
        causal: bool = False,
        requires: int | None = None,
    ) -> int:
        flt = EventFilter(
            event_types=frozenset(event_types) if event_types is not None else None,
            categories=frozenset(categories) if categories is not None else None,
            min_priority=min_priority,
            predicate=predicate,
        )
        with self._lock:
            if requires is not None and not any(s.sub_id == requires and s.stage < stage for s in self._subs):
                raise ValueError("a delivery dependency must subscribe at an earlier stage")
            sub = Subscription(next(self._sub_ids), name, handler, flt, stage, causal, requires=requires)
            self._subs.append(sub)
            # stable sort: same stage keeps subscription order
            self._subs.sort(key=lambda s: s.stage)
            return sub.sub_id

    def unsubscribe(self, sub_id: int) -> bool:
        with self._lock:
            before = len(self._subs)
            self._subs = [s for s in self._subs if s.sub_id != sub_id]
            return len(self._subs) != before

    def subscriptions(self) -> list[Subscription]:
        with self._lock:
            return list(self._subs)

    # -- publishing ----------------------------------------------------------------
    def publish(self, event: SecurityEvent, *, on_drop: Callable[[], None] | None = None) -> bool:
        """Admit an event to the buffer. A drop callback runs only if no fan-out started."""
        if not isinstance(event, SecurityEvent):
            self.stats.rejected += 1
            raise TypeError("only SecurityEvent instances may be published")
        prio = int(event.priority if event.priority is not None else Priority.NORMAL)
        callback = None
        admitted = True
        with self._lock:
            self.stats.published += 1
            self.stats.per_type[event.event_type.value] = self.stats.per_type.get(event.event_type.value, 0) + 1
            if self._size >= self.max_buffer:
                worst_prio = min(p for p, q in self._buckets.items() if q)
                self.stats.dropped += 1
                self._log_drop()
                if prio <= worst_prio:
                    self.stats.dropped_incoming += 1
                    callback = on_drop
                    admitted = False
                else:
                    self.stats.evicted += 1
                    callback = self._buckets[worst_prio].pop().on_drop
                    self._size -= 1
            if admitted:
                self._buckets[prio].append(_Buffered(next(self._seq), event, on_drop))
                self._size += 1
        if callback is not None:
            callback()
        return admitted

    def _log_drop(self) -> None:
        now = time.monotonic()
        if now - self._last_drop_log >= 5.0:  # rate-limited: never flood logs under load
            self._last_drop_log = now
            log.warning("fabric buffer full (%d); %d events dropped so far", self.max_buffer, self.stats.dropped)

    def _take_oldest(self, n: int) -> list[tuple[int, _Buffered]]:
        out = []
        while len(out) < n:
            heads = [(q[0].seq, p) for p, q in self._buckets.items() if q]
            if not heads:
                break
            _, p = min(heads)
            out.append((p, self._buckets[p].popleft()))
        self._size -= len(out)
        return out

    def publish_many(self, events: Iterable[SecurityEvent]) -> int:
        return sum(1 for e in events if self.publish(e))

    @property
    def pending(self) -> int:
        with self._lock:
            return self._size

    # -- dispatching ---------------------------------------------------------------
    def dispatch(self, max_events: int | None = None, batch_size: int = 1000) -> int:
        """Deliver buffered events in stage-ordered batches. Re-entrant calls are no-ops."""
        if not self._dispatching.acquire(blocking=False):
            return 0
        count = 0
        try:
            while max_events is None or count < max_events:
                limit = batch_size if max_events is None else min(batch_size, max_events - count)
                with self._lock:
                    batch = self._take_oldest(limit)
                    if not batch:
                        break
                    subs = [s for s in self._subs if s.enabled]
                    self.stats.dispatched += len(batch)  # counted when taken: popped events are always delivered below
                by_publish = [entry for _, entry in batch]
                by_priority = [entry for _, entry in sorted(batch, key=lambda x: (-x[0], x[1].seq))]
                dependencies = {s.requires for s in subs if s.requires is not None}
                for stage in sorted({s.stage for s in subs}):
                    stage_subs = [s for s in subs if s.stage == stage]
                    for causal in (True, False):
                        group = [s for s in stage_subs if s.causal is causal]
                        if group:
                            for entry in (by_publish if causal else by_priority):
                                self._deliver(entry, group, dependencies)
                with self._lock:
                    for entry in by_publish:
                        if entry.failed:
                            status = "partial" if entry.succeeded else "failed"
                        else:
                            status = "complete" if entry.succeeded else "unrouted"
                        self.stats.fanout[status] += 1
                count += len(batch)
            return count
        finally:
            self._dispatching.release()

    def _deliver(self, entry: _Buffered, subs: list[Subscription], dependencies: set[int]) -> None:
        for sub in subs:
            event = entry.event
            if not sub.enabled:
                sub.dependency_skips += 1
                entry.failed += 1
                continue
            try:
                if not sub.filter.matches(event):
                    continue
                if sub.requires is not None and (entry.successful_dependencies is None
                        or sub.requires not in entry.successful_dependencies):
                    sub.dependency_skips += 1
                    entry.failed += 1
                    continue
                sub.handler(event)
                if sub.sub_id in dependencies:
                    if entry.successful_dependencies is None:
                        entry.successful_dependencies = set()
                    entry.successful_dependencies.add(sub.sub_id)
                entry.succeeded += 1
                sub.delivered += 1
                sub.consecutive_errors = 0
            except Exception as exc:
                entry.failed += 1
                sub.errors += 1
                sub.consecutive_errors += 1
                sub.last_error = f"{type(exc).__name__}: {exc}"
                log.exception("subscriber %s failed on %s", sub.name, event.event_id)
                if self.quarantine_after and sub.consecutive_errors >= self.quarantine_after:
                    sub.enabled = False
                    log.error("subscriber %s quarantined after %d consecutive errors", sub.name, sub.consecutive_errors)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "pending": self._size,
                "max_buffer": self.max_buffer,
                "published": self.stats.published,
                "dispatched": self.stats.dispatched,
                "dropped": self.stats.dropped, "dropped_incoming": self.stats.dropped_incoming,
                "evicted": self.stats.evicted,
                "per_type": dict(self.stats.per_type),
                "fanout": dict(self.stats.fanout),
                "subscribers": [
                    {"name": s.name, "stage": s.stage, "delivered": s.delivered, "errors": s.errors,
                     "enabled": s.enabled, "last_error": s.last_error, "dependency_skips": s.dependency_skips}
                    for s in self._subs
                ],
            }
