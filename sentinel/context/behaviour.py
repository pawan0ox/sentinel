"""Bounded receipt-time index of the evidence used by contextual rules."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..config import BehaviourConfig
from ..schema import EventType as Kind, SecurityEvent

Identity = tuple[int, int]
FILE_WRITES = frozenset({Kind.FILE_CREATED, Kind.FILE_MODIFIED, Kind.FILE_RENAMED})
PROCESS = frozenset({Kind.PROCESS_CREATED, Kind.PROCESS_OBSERVED, Kind.PROCESS_EXITED, Kind.PRIVILEGE_CHANGE})
RELEVANT = PROCESS | FILE_WRITES | {Kind.NETWORK_CONNECTION, Kind.USB_CONNECTED, Kind.USB_DISCONNECTED}


def integer(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def short(value: Any) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 4096 else None


def exact_identity(event: SecurityEvent) -> Identity | None:
    m = event.metadata
    start = integer(m.get("starttime"))
    if (event.pid is None or event.pid <= 0 or start is None
            or m.get("identity") not in (None, "pid+starttime", "exact")
            or m.get("identity_attribution") not in (None, "exact", "pid+starttime")):
        return None
    if event.event_type not in PROCESS and m.get("attribution") != "identity_verified":
        return None
    return event.pid, start


def continuity_uncertain(event: SecurityEvent) -> bool:
    m = event.metadata
    return bool(m.get("transport_gap_during_lifetime") or m.get("loss_during_lifetime")
                or m.get("collector_degraded") or m.get("continuity_uncertain"))


@dataclass(frozen=True, slots=True)
class Fact:
    event_id: str
    kind: Kind
    timestamp: datetime
    generation: int
    identity: Identity | None
    parent: Identity | None
    actor: str | None
    exe: str | None
    target: str | None
    file_id: str | None
    device_id: str | None
    outbound: bool
    from_uid: int | None
    to_uid: int | None
    uid: int | None
    kernel_time: int | None

    def keys(self) -> tuple:
        keys = []
        if self.identity:
            keys.extend((("process", self.identity), ("pid", self.identity[0])))
        if self.parent:
            keys.append(("process", self.parent))
        if self.file_id and self.kind in FILE_WRITES | {Kind.PROCESS_CREATED}:
            keys.append(("file", self.file_id))
        if self.device_id and self.kind in (Kind.USB_CONNECTED, Kind.USB_DISCONNECTED, Kind.PROCESS_CREATED):
            keys.append(("device", self.device_id))
        return tuple(keys)

    def before(self, other: Fact) -> bool:
        return (self.timestamp < other.timestamp
                and (self.kernel_time is None or other.kernel_time is None or self.kernel_time < other.kernel_time))

    def fingerprint(self) -> tuple:
        return (self.kind, self.timestamp, self.identity, self.parent, self.actor, self.exe, self.target,
                self.file_id, self.device_id, self.outbound, self.from_uid, self.to_uid, self.kernel_time)


class BehaviourHistory:
    """A global FIFO cap, receipt watermark and bounded per-key reads."""

    def __init__(self, config: BehaviourConfig):
        self.capacity = config.max_facts
        self.window = timedelta(seconds=config.window_seconds)
        self.latest: datetime | None = None
        self.expired_at: datetime | None = None
        self.generation: int | None = None
        self.capacity_floor: datetime | None = None
        self.degraded = False
        self.facts: OrderedDict[str, Fact] = OrderedDict()
        self.index: dict[tuple, dict[str, Fact]] = {}
        self.fingerprints: set[tuple] = set()
        self.evictions = self.unqualified = self.duplicates = 0
        self.candidate_limit = 32

    def _remove(self, fact: Fact) -> None:
        del self.facts[fact.event_id]
        self.fingerprints.remove(fact.fingerprint())
        for key in fact.keys():
            bucket = self.index[key]
            del bucket[fact.event_id]
            if not bucket:
                del self.index[key]

    def add(self, event: SecurityEvent) -> Fact | None:
        stamp = event.timestamp
        if event.event_id in self.facts:
            self.duplicates += 1
            return None
        m = event.metadata
        generation = integer(m.get("continuity_generation"))
        if generation is not None and self.generation is not None and generation < self.generation:
            self.unqualified += 1
            return None
        if self.latest is None or stamp > self.latest:
            self.latest = stamp
        floor = self.latest - self.window
        if self.expired_at is None or self.latest - self.expired_at >= timedelta(seconds=1):
            self.expired_at = self.latest
            for fact in list(self.facts.values()):
                if fact.timestamp < floor:
                    self._remove(fact)

        if generation is not None and (self.generation is None or generation > self.generation):
            self.facts.clear()
            self.index.clear()
            self.fingerprints.clear()
            self.generation = generation
            self.capacity_floor = None
            self.degraded = False
        if m.get("collector_degraded") is True or m.get("continuity_uncertain") is True:
            self.facts.clear()
            self.index.clear()
            self.fingerprints.clear()
            self.degraded = True
        if (event.event_type not in RELEVANT or generation is None or generation != self.generation
                or stamp < floor or (self.capacity_floor is not None and stamp < self.capacity_floor)
                or self.degraded or not short(event.event_id)):
            self.unqualified += 1
            return None
        identity = exact_identity(event)
        if continuity_uncertain(event) and not (event.event_type is Kind.PROCESS_EXITED and identity):
            self.unqualified += 1
            return None
        parent_start = integer(m.get("parent_starttime"))
        parent = ((event.ppid, parent_start) if identity and event.ppid and event.ppid != event.pid
                  and parent_start is not None and parent_start <= identity[1] else None)
        file_id = short(m.get("file_identity")) if m.get("file_identity_verified") is True else None
        device_id = short(m.get("device_identity")) if m.get("device_identity_verified") is True else None
        if event.event_type is Kind.NETWORK_CONNECTION and (
                m.get("baseline") is not False or m.get("direction") != "outbound"
                or m.get("remote_scope") not in ("public", "loopback")):
            self.unqualified += 1
            return None
        fact = Fact(event.event_id, event.event_type, stamp, generation, identity, parent, short(event.process_name),
                    short(m.get("exe")), event.target, file_id, device_id, m.get("remote_scope") == "public",
                    integer(m.get("from_uid")), integer(m.get("to_uid")), event.uid,
                    integer(m.get("kernel_timestamp_ns")) if event.source == "process_events" else None)
        if not fact.keys():
            self.unqualified += 1
            return None
        fingerprint = fact.fingerprint()
        if fingerprint in self.fingerprints:
            self.duplicates += 1
            return None
        if len(self.facts) == self.capacity:
            self.evictions += len(self.facts)
            self.facts.clear()
            self.index.clear()
            self.fingerprints.clear()
            # Losing an exit or image change can invalidate a relationship.
            # Start a fresh segment and reject older evidence after saturation.
            self.capacity_floor = self.latest
            if stamp < self.capacity_floor:
                return None
        self.facts[fact.event_id] = fact
        self.fingerprints.add(fingerprint)
        for key in fact.keys():
            self.index.setdefault(key, {})[fact.event_id] = fact
        return fact

    def related(self, key: tuple) -> tuple[Fact, ...]:
        bucket = self.index.get(key, {})
        # An overfull comparison group has unknown coverage.
        if len(bucket) > self.candidate_limit:
            return ()
        return tuple(f for f in bucket.values() if self.latest - f.timestamp <= self.window)

    def valid_at(self, fact: Fact, end: datetime) -> bool:
        if fact.identity is None:
            return False
        bucket = self.related(("pid", fact.identity[0]))
        return bool(bucket) and not any(
            item.timestamp <= end and (
                (item.kind is Kind.PROCESS_EXITED and item.identity == fact.identity)
                or (item.kind in (Kind.PROCESS_CREATED, Kind.PROCESS_OBSERVED) and item.identity[1] > fact.identity[1])
                or (item.kind is Kind.PROCESS_CREATED and item.identity == fact.identity
                    and fact.timestamp < item.timestamp and item.exe != fact.exe))
            for item in bucket)
