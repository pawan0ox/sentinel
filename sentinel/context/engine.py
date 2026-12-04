"""Shared Security Context Engine (SSCE).

Subscribes to the USEF at STAGE_CONTEXT and maintains the Context Graph:

    User  -owns->        Process        (observed: procfs real UID)
    Process -spawned->   Process        (observed: procfs ppid)
    Process -escalated_to-> User        (observed: credential change)
    Process -connected_to-> Network     (observed: socket inode in /proc/<pid>/fd)
    Process -listens_on->  Network      (observed)
    Process -<file op>-> File           (only when the event carries a PID)

It also keeps a bounded, time-ordered window of recent events so the
Detection Engine can evaluate sequences. Every query that relates two things
returns a ``Correlation`` with an explicit basis and confidence; nothing is
correlated merely because it happened close in time unless it is labelled
``temporal``.
"""
from __future__ import annotations

import threading
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Iterable

from ..schema import EventCategory, EventType, SecurityEvent
from .behaviour import continuity_uncertain, exact_identity
from .graph import Confidence, ContextGraph, Edge, Node, NodeKind

FILE_REL = {
    EventType.FILE_CREATED: "created", EventType.FILE_MODIFIED: "modified", EventType.FILE_DELETED: "deleted",
    EventType.FILE_RENAMED: "renamed", EventType.FILE_ATTRIB: "changed_attrs", EventType.FILE_ACCESSED: "accessed",
}


@dataclass
class Correlation:
    related: bool
    confidence: Confidence | None
    basis: str
    path: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        return self.confidence.weight if (self.related and self.confidence) else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"related": self.related, "confidence": self.confidence.value if self.confidence else None,
                "basis": self.basis, "path": self.path}


def user_key(uid: int) -> str:
    return f"user:{uid}"


@dataclass(frozen=True, slots=True)
class ContextNodeSnapshot:
    key: str
    kind: str
    label: str
    first_seen: datetime
    last_seen: datetime
    attrs: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ContextGraphSnapshot:
    """Detached, read-only graph view captured under the ContextEngine lock."""

    captured_at: datetime | None
    nodes: tuple[ContextNodeSnapshot, ...]
    edges: tuple[Edge, ...]


def _freeze_snapshot_value(value: Any) -> Any:
    """Recursively freeze container values so snapshots share no mutable state."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_snapshot_value(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_snapshot_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_snapshot_value(item) for item in value)
    return value


class ContextEngine:
    def __init__(self, window_seconds: float = 900, max_events: int = 50_000,
                 exited_retention_seconds: float = 3600, max_process_nodes: int = 20_000,
                 *, max_graph_nodes: int | None = None) -> None:
        self.graph = ContextGraph(max_edges_per_node=64 if max_graph_nodes is not None else 500)
        self.max_graph_nodes = max_graph_nodes
        self.window = timedelta(seconds=window_seconds)
        self.exited_retention = timedelta(seconds=exited_retention_seconds)
        self.max_process_nodes = max_process_nodes
        self._events: deque[SecurityEvent] = deque(maxlen=max_events)
        self._by_id: dict[str, SecurityEvent] = {}
        self._pid_key: dict[int, str] = {}
        self._event_process: dict[str, str] = {}
        self._lock = threading.RLock()
        self.latest: datetime | None = None
        self.processed = 0
        self.uncertain_lifecycles = 0

    # ------------------------------------------------------------------ ingest
    def handle(self, event: SecurityEvent) -> None:
        with self._lock:
            if event.event_id in self._by_id:
                return
            self.processed += 1
            self.latest = event.timestamp if self.latest is None else max(self.latest, event.timestamp)
            if len(self._events) == self._events.maxlen:
                self._event_process.pop(self._events[0].event_id, None)
                self._by_id.pop(self._events[0].event_id, None)
            self._events.append(event)
            self._by_id[event.event_id] = event
            cat = event.category
            if cat is EventCategory.PROCESS:
                self._on_process(event)
            elif cat is EventCategory.PRIVILEGE:
                self._on_privilege(event)
            elif cat is EventCategory.NETWORK:
                self._on_network(event)
            elif cat is EventCategory.FILE:
                self._on_file(event)
            elif cat is EventCategory.DEVICE:
                self._on_device(event)
            if cat is not EventCategory.PROCESS and event.pid is not None:
                key = self.process_key_for_event(event, live_fallback=True)
                if key:
                    self._event_process[event.event_id] = key
            if self.processed % 1000 == 0:
                self.prune()
            if self.max_graph_nodes is not None and len(self.graph.nodes) > self.max_graph_nodes:
                count = len(self.graph.nodes) - self.max_graph_nodes + self.max_graph_nodes // 10
                for node in sorted(self.graph.nodes.values(), key=lambda n: n.last_seen)[:count]:
                    self._drop_process(node)

    def _process_key(self, pid: int, starttime: Any = None) -> str:
        return f"process:{pid}:{starttime}" if starttime is not None else f"process:{pid}"

    @staticmethod
    def _starttime(e: SecurityEvent) -> int | None:
        start = e.metadata.get("starttime")
        attribution = e.metadata.get("identity_attribution", "")
        if type(start) is int and start >= 0 and (
                e.metadata.get("identity") != "pid_only"
                and not (isinstance(attribution, str) and attribution.startswith("pid_only"))):
            return start
        return None

    def _ensure_process(self, pid: int, ts: datetime) -> str:
        key = self._pid_key.get(pid) or self._process_key(pid)
        known = self.graph.nodes.get(key)
        if known and known.attrs.get("exited_at"):
            key = f"process:{pid}:unseen@{ts.timestamp():.6f}"
        self._pid_key[pid] = key
        if key not in self.graph.nodes:
            self.graph.upsert(key, NodeKind.PROCESS, f"pid {pid}", ts, pid=pid, placeholder=True)
        return key

    def _on_process(self, e: SecurityEvent) -> None:
        if e.pid is None:
            return
        start = self._starttime(e)
        if start is None or (self.max_graph_nodes is not None and exact_identity(e) is None):
            # Keep the observation in the event window and storage. No process node has been identified.
            self.uncertain_lifecycles += 1
            return
        key = self._process_key(e.pid, start)
        if e.event_type is EventType.PROCESS_EXITED:
            n = self.graph.upsert(key, NodeKind.PROCESS, f"pid {e.pid}", e.timestamp,
                                  pid=e.pid, identity_starttime=start)
            n.attrs.setdefault("exited_at", e.timestamp.isoformat())
            n.attrs.setdefault("exit_event", e.event_id)
            n.attrs["lifecycle_status"] = "exit_observed"
            return

        previous = self.graph.nodes.get(self._pid_key.get(e.pid, ""))
        existing = self.graph.nodes.get(key)
        if previous and previous.key != key and previous.attrs.get("placeholder"):
            upper = previous.attrs.get("parent_starttime_ceiling")
            if existing is None and upper is not None and start <= upper:
                self.graph.rekey(previous.key, key)
                existing = self.graph.nodes.get(key)
        if previous and previous.key != key:
            previous_start = previous.attrs.get("identity_starttime")
            if previous_start is not None and previous_start < start and not (existing and existing.attrs.get("exited_at")):
                previous.attrs.setdefault("identity_invalidated_at", e.timestamp.isoformat())
                if not previous.attrs.get("exited_at"):
                    previous.attrs["lifecycle_status"] = "identity_superseded"
        if (not existing or not existing.attrs.get("exited_at")) and (
                not previous or previous.attrs.get("identity_starttime", -1) <= start):
            self._pid_key[e.pid] = key

        m = e.metadata
        kernel_time = m.get("kernel_timestamp_ns")
        if existing:
            image_kernel_time = existing.attrs.get("image_kernel_timestamp_ns")
            if e.timestamp < existing.last_seen and not existing.attrs.get("placeholder"):
                return
            if type(kernel_time) is int and type(image_kernel_time) is int and kernel_time < image_kernel_time:
                return
        n = self.graph.upsert(key, NodeKind.PROCESS, e.process_name or f"pid {e.pid}", e.timestamp,
                              pid=e.pid, ppid=e.ppid, uid=e.uid, euid=m.get("euid"), exe=m.get("exe"),
                              cmdline=m.get("cmdline"), start_time=m.get("start_time"), placeholder=False,
                              identity_starttime=start, image_kernel_timestamp_ns=kernel_time)
        n.attrs.setdefault("lifecycle_status", "observed")
        if e.process_name:
            n.label = e.process_name
        n.attrs.setdefault("created_event", e.event_id)
        if m.get("exec_transition"):
            history = n.attrs.setdefault("exec_history", [])
            history.append({"from": m.get("previous_name"), "to": e.process_name, "at": e.timestamp.isoformat()})
            del history[:-32]
        if e.uid is not None:
            self.graph.upsert(user_key(e.uid), NodeKind.USER, f"uid {e.uid}", e.timestamp, uid=e.uid)
            self.graph.add_edge(Edge(user_key(e.uid), key, "owns", e.timestamp, Confidence.OBSERVED, e.event_id,
                                     "procfs real UID"))
        if e.ppid and e.ppid != e.pid:
            parent_start = m.get("parent_starttime")
            if self.max_graph_nodes is not None and (
                    type(parent_start) is not int or not 0 <= parent_start <= start or continuity_uncertain(e)):
                return
            if type(parent_start) is int and 0 <= parent_start <= start:
                pkey = self._process_key(e.ppid, parent_start)
                if pkey not in self.graph.nodes:
                    self.graph.upsert(pkey, NodeKind.PROCESS, f"pid {e.ppid}", e.timestamp, pid=e.ppid,
                                      identity_starttime=parent_start, placeholder=True)
            else:
                pkey = self._ensure_process(e.ppid, e.timestamp)
                parent = self.graph.nodes[pkey]
                if parent.attrs.get("identity_starttime", -1) > start:
                    return
                if parent.attrs.get("placeholder"):
                    parent.attrs["parent_starttime_ceiling"] = min(
                        parent.attrs.get("parent_starttime_ceiling", start), start)
            self.graph.add_edge(Edge(pkey, key, "spawned", e.timestamp, Confidence.OBSERVED, e.event_id, "procfs ppid"))

    def process_key_for_event(self, e: SecurityEvent, *, live_fallback: bool = False) -> str | None:
        if e.pid is None:
            return None
        if self.max_graph_nodes is not None:
            identity = exact_identity(e)
            if identity is None or continuity_uncertain(e):
                return None
            key = self._process_key(*identity)
            return key if key in self.graph.nodes else None
        start = self._starttime(e)
        if start is not None:
            key = self._process_key(e.pid, start)
            return key if key in self.graph.nodes else None
        if e.category is EventCategory.PROCESS:
            return None
        return self._pid_key.get(e.pid) if live_fallback else self._event_process.get(e.event_id)

    def _on_privilege(self, e: SecurityEvent) -> None:
        if e.pid is None:
            return
        start = self._starttime(e)
        if self.max_graph_nodes is not None and (exact_identity(e) is None or continuity_uncertain(e)):
            return
        if start is None:
            key = self._ensure_process(e.pid, e.timestamp)
        else:
            key = self._process_key(e.pid, start)
            self.graph.upsert(key, NodeKind.PROCESS, e.process_name or f"pid {e.pid}", e.timestamp,
                              pid=e.pid, identity_starttime=start)
        to_uid = e.metadata.get("to_uid")
        node = self.graph.nodes[key]
        node.attrs["privilege_changes"] = node.attrs.get("privilege_changes", 0) + 1
        node.attrs["euid"] = to_uid
        if to_uid is not None:
            self.graph.upsert(user_key(to_uid), NodeKind.USER, f"uid {to_uid}", e.timestamp, uid=to_uid)
            d = e.metadata.get("direction") or ("elevation" if to_uid == 0 and e.metadata.get("from_uid") != 0 else "other")
            rel = "escalated_to" if d == "elevation" else "changed_uid_to"
            self.graph.add_edge(Edge(key, user_key(to_uid), rel, e.timestamp, Confidence.OBSERVED, e.event_id,
                                     e.metadata.get("mechanism", "credential change")))

    def _on_network(self, e: SecurityEvent) -> None:
        if not e.target:
            return
        nkey = f"net:{e.metadata.get('proto', '?')}:{e.target}"
        self.graph.upsert(nkey, NodeKind.NETWORK, e.target, e.timestamp, scope=e.metadata.get("remote_scope"),
                          direction=e.metadata.get("direction"))
        if e.pid is not None:
            pkey = (self._ensure_process(e.pid, e.timestamp) if self.max_graph_nodes is None
                    else self.process_key_for_event(e))
            if not pkey:
                return
            rel = "listens_on" if e.event_type is EventType.NETWORK_LISTEN else "connected_to"
            self.graph.add_edge(Edge(pkey, nkey, rel, e.timestamp, Confidence.OBSERVED, e.event_id, "socket inode in /proc/<pid>/fd"))

    def _on_file(self, e: SecurityEvent) -> None:
        if not e.target:
            return
        fkey = f"file:{e.target}"
        f = self.graph.upsert(fkey, NodeKind.FILE, e.target, e.timestamp)
        f.attrs["last_op"] = e.event_type.value
        f.attrs["ops"] = f.attrs.get("ops", 0) + 1
        if e.pid is not None:
            pkey = (self._ensure_process(e.pid, e.timestamp) if self.max_graph_nodes is None
                    else self.process_key_for_event(e))
            if not pkey:
                return
            self.graph.add_edge(Edge(pkey, fkey, FILE_REL[e.event_type], e.timestamp, Confidence.OBSERVED, e.event_id,
                                     e.metadata.get("attribution", "event pid")))

    def _on_device(self, e: SecurityEvent) -> None:
        if not e.target:
            return
        d = self.graph.upsert(e.target, NodeKind.USB_DEVICE, e.metadata.get("product") or e.target, e.timestamp,
                              vendor=e.metadata.get("idVendor"), product_id=e.metadata.get("idProduct"))
        d.attrs["connected"] = e.event_type is not EventType.USB_DISCONNECTED
        d.attrs[f"last_{e.event_type.value.rsplit('.', 1)[-1]}"] = e.timestamp.isoformat()

    # ------------------------------------------------------------------ queries
    def get_event(self, event_id: str) -> SecurityEvent | None:
        return self._by_id.get(event_id)

    def process_node(self, pid: int) -> Node | None:
        key = self._pid_key.get(pid)
        return self.graph.nodes.get(key) if key else None

    def process_key(self, pid: int) -> str | None:
        return self._pid_key.get(pid)

    def ancestry(self, pid: int, max_depth: int = 64, *, key: str | None = None) -> list[Node]:
        """Process chain from ``pid`` (first) up to the oldest known ancestor (last)."""
        with self._lock:
            out: list[Node] = []
            key = key or self._pid_key.get(pid)
            seen: set[str] = set()
            while key and key not in seen and len(out) < max_depth:
                seen.add(key)
                node = self.graph.nodes.get(key)
                if node is None:
                    break
                out.append(node)
                parents = self.graph.in_edges(key, "spawned")
                key = parents[-1].src if parents else None
            return out

    def ancestor_pids(self, pid: int) -> list[int]:
        return [n.attrs["pid"] for n in self.ancestry(pid)[1:]]

    def descendants(self, pid: int, max_nodes: int = 1000, *, key: str | None = None) -> list[Node]:
        with self._lock:
            key = key or self._pid_key.get(pid)
            if not key:
                return []
            out, stack, seen = [], [key], {key}
            while stack and len(out) < max_nodes:
                for e in self.graph.out_edges(stack.pop(), "spawned"):
                    if e.dst not in seen:
                        seen.add(e.dst)
                        out.append(self.graph.nodes[e.dst])
                        stack.append(e.dst)
            return out

    def is_ancestor(self, ancestor_pid: int, pid: int) -> bool:
        key = self._pid_key.get(ancestor_pid)
        return key is not None and any(node.key == key for node in self.ancestry(pid)[1:])

    def correlate_processes(self, pid_a: int, pid_b: int) -> Correlation:
        """Explain ancestry between the currently indexed identities."""
        with self._lock:
            key_a, key_b = self._pid_key.get(pid_a), self._pid_key.get(pid_b)
            if key_a is None or key_b is None:
                return Correlation(False, None, "process identity unavailable")
            if key_a == key_b:
                return Correlation(True, Confidence.OBSERVED, "same graph identity", [f"pid {pid_a}"])
            for ancestor, subject, ancestor_key in ((pid_a, pid_b, key_a), (pid_b, pid_a, key_b)):
                chain = self.ancestry(subject)
                for index, node in enumerate(chain[1:], 1):
                    if node.key == ancestor_key:
                        path = [f"{n.label}({n.attrs.get('pid')})" for n in reversed(chain[: index + 1])]
                        confidence = Confidence.OBSERVED if index == 1 else Confidence.INFERRED
                        return Correlation(True, confidence, f"pid {ancestor} is an ancestor of pid {subject}", path)
            return Correlation(False, None, "no observed ancestry relationship")

    def recent(self, since: datetime | None = None, event_types: Iterable[EventType] | None = None,
               until: datetime | None = None) -> list[SecurityEvent]:
        types = set(event_types) if event_types is not None else None
        with self._lock:
            lo = since or ((self.latest - self.window) if self.latest else None)
            return [e for e in self._events
                    if (lo is None or e.timestamp >= lo) and (until is None or e.timestamp <= until)
                    and (types is None or e.event_type in types)]

    def events_for_lineage(self, root_pid: int, event_types: Iterable[EventType] | None = None,
                           since: datetime | None = None) -> list[SecurityEvent]:
        """Events emitted by ``root_pid`` or any of its observed descendants."""
        key = self._pid_key.get(root_pid)
        if key is None:
            return []
        keys = {key} | {n.key for n in self.descendants(root_pid, key=key)}
        return [e for e in self.recent(since, event_types) if self.process_key_for_event(e) in keys]

    # ------------------------------------------------------------------ maintenance
    def prune(self, now: datetime | None = None) -> int:
        """Drop exited process nodes past retention, then oldest processes beyond the node cap."""
        with self._lock:
            now = now or self.latest
            if now is None:
                return 0
            removed = 0
            procs = [n for n in self.graph.nodes.values() if n.kind is NodeKind.PROCESS]
            for n in procs:
                ex = n.attrs.get("exited_at") or n.attrs.get("identity_invalidated_at")
                if ex and now - datetime.fromisoformat(ex) > self.exited_retention:
                    self._drop_process(n)
                    removed += 1
            procs = [n for n in self.graph.nodes.values() if n.kind is NodeKind.PROCESS]
            if len(procs) > self.max_process_nodes:
                for n in sorted(procs, key=lambda n: n.last_seen)[: len(procs) - self.max_process_nodes]:
                    self._drop_process(n)
                    removed += 1
            return removed

    def _drop_process(self, n: Node) -> None:
        pid = n.attrs.get("pid") if n.kind is NodeKind.PROCESS else None
        if pid is not None and self._pid_key.get(pid) == n.key:
            del self._pid_key[pid]
        self.graph.remove(n.key)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {**self.graph.stats(), "events_in_window": len(self._events), "processed": self.processed,
                    "tracked_pids": len(self._pid_key), "uncertain_lifecycles": self.uncertain_lifecycles}

    def graph_snapshot(self) -> ContextGraphSnapshot:
        """Return a consistent, detached, read-only snapshot for external consumers.

        The ContextEngine lock protects the complete copy. Nested attribute
        mappings and sequences are recursively frozen, so TPAD cannot mutate
        the live ContextGraph or accidentally modify a snapshot after capture.
        """
        with self._lock:
            nodes = tuple(
                ContextNodeSnapshot(
                    key=node.key,
                    kind=node.kind.value,
                    label=node.label,
                    first_seen=node.first_seen,
                    last_seen=node.last_seen,
                    attrs=_freeze_snapshot_value(node.attrs),
                )
                for node in sorted(self.graph.nodes.values(), key=lambda item: item.key)
            )
            edges = tuple(
                edge
                for key in sorted(self.graph._out)
                for edge in self.graph._out[key]
            )
            return ContextGraphSnapshot(self.latest, nodes, edges)

    def process_context(self, pid: int, depth: int = 2, key: str | None = None) -> dict[str, Any] | None:
        """Context around a process. Pass ``key`` (pid:starttime identity) to avoid resolving a reused pid."""
        with self._lock:
            key = key or self._pid_key.get(pid)
            if not key or key not in self.graph.nodes:
                return None
            if self._pid_key.get(pid) != key:  # identity no longer current: no ancestry walk by pid
                return {"process": self.graph.nodes[key].to_dict(), "ancestry": [], "descendants": [],
                        "graph": self.graph.subgraph([key], depth)}
            return {"process": self.graph.nodes[key].to_dict(),
                    "ancestry": [n.to_dict() for n in self.ancestry(pid)],
                    "descendants": [n.to_dict() for n in self.descendants(pid, 200)],
                    "graph": self.graph.subgraph([key], depth)}

    def investigation_graph(self, key: str) -> dict[str, Any] | None:
        """Bound the operator projection without altering correlation or its graph."""
        with self._lock:
            return self.graph.investigation_view(key)
