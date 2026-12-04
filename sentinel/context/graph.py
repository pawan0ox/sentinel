"""Context Graph: entities and evidence-bearing relationships.

Every edge records *why* it exists: the event that produced it, the time, and
a confidence basis:

* ``observed``  - the relationship is stated directly by kernel data
                  (e.g. ppid from procfs, socket inode found in /proc/<pid>/fd).
* ``inferred``  - derived deterministically from observed facts
                  (e.g. ancestry through several observed parent edges).
* ``temporal``  - only time proximity links the entities. This is weak
                  evidence and is always labelled as such.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Confidence(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    TEMPORAL = "temporal"

    @property
    def weight(self) -> float:
        return {"observed": 1.0, "inferred": 0.8, "temporal": 0.3}[self.value]


class NodeKind(str, Enum):
    PROCESS = "process"
    USER = "user"
    FILE = "file"
    NETWORK = "network"
    USB_DEVICE = "usb_device"


@dataclass
class Node:
    key: str
    kind: NodeKind
    label: str
    first_seen: datetime
    last_seen: datetime
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "kind": self.kind.value, "label": self.label,
                "first_seen": self.first_seen.isoformat(), "last_seen": self.last_seen.isoformat(),
                "attrs": self.attrs}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    relation: str
    timestamp: datetime
    confidence: Confidence
    event_id: str | None = None
    basis: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"src": self.src, "dst": self.dst, "relation": self.relation, "timestamp": self.timestamp.isoformat(),
                "confidence": self.confidence.value, "event_id": self.event_id, "basis": self.basis}


class ContextGraph:
    def __init__(self, max_edges_per_node: int = 500) -> None:
        self.nodes: dict[str, Node] = {}
        self._out: dict[str, list[Edge]] = defaultdict(list)
        self._in: dict[str, list[Edge]] = defaultdict(list)
        self.max_edges_per_node = max_edges_per_node

    def upsert(self, key: str, kind: NodeKind, label: str, ts: datetime, **attrs: Any) -> Node:
        n = self.nodes.get(key)
        if n is None:
            n = Node(key, kind, label, ts, ts, dict(attrs))
            self.nodes[key] = n
        else:
            n.last_seen = max(n.last_seen, ts)
            if label and (n.label.startswith("pid ") or not n.label):
                n.label = label
            n.attrs.update({k: v for k, v in attrs.items() if v is not None})
        return n

    def add_edge(self, edge: Edge) -> bool:
        """Add an edge; identical (src, dst, relation) edges are deduplicated."""
        if edge.src not in self.nodes or edge.dst not in self.nodes:
            raise KeyError("both endpoints must exist before linking")
        outs = self._out[edge.src]
        for e in outs:
            if e.dst == edge.dst and e.relation == edge.relation:
                return False
        if len(outs) >= self.max_edges_per_node:
            old = outs.pop(0)
            self._in[old.dst] = [e for e in self._in[old.dst] if e is not old]
        outs.append(edge)
        self._in[edge.dst].append(edge)
        return True

    def out_edges(self, key: str, relation: str | None = None) -> list[Edge]:
        return [e for e in self._out.get(key, ()) if relation is None or e.relation == relation]

    def in_edges(self, key: str, relation: str | None = None) -> list[Edge]:
        return [e for e in self._in.get(key, ()) if relation is None or e.relation == relation]

    def remove(self, key: str) -> None:
        self.nodes.pop(key, None)
        for e in self._out.pop(key, []):
            remaining = [x for x in self._in.get(e.dst, []) if x.src != key]
            if remaining:
                self._in[e.dst] = remaining
            else:
                self._in.pop(e.dst, None)
        for e in self._in.pop(key, []):
            remaining = [x for x in self._out.get(e.src, []) if x.dst != key]
            if remaining:
                self._out[e.src] = remaining
            else:
                self._out.pop(e.src, None)

    def rekey(self, old: str, new: str) -> None:
        """Rename a node, rewriting all edges that reference it."""
        if old not in self.nodes or new in self.nodes:
            return
        node = self.nodes.pop(old)
        node.key = new
        self.nodes[new] = node

        rewritten: dict[int, Edge] = {}

        def fix(e: Edge) -> Edge:
            if id(e) not in rewritten:
                rewritten[id(e)] = Edge(new if e.src == old else e.src, new if e.dst == old else e.dst,
                                        e.relation, e.timestamp, e.confidence, e.event_id, e.basis)
            return rewritten[id(e)]

        touched = {old} | {e.dst for e in self._out.get(old, [])} | {e.src for e in self._in.get(old, [])}
        for k in touched:
            if k in self._out:
                self._out[k] = [fix(e) for e in self._out[k]]
            if k in self._in:
                self._in[k] = [fix(e) for e in self._in[k]]
        if old in self._out:
            self._out[new] = self._out.pop(old)
        if old in self._in:
            self._in[new] = self._in.pop(old)

    def subgraph(self, roots: list[str], depth: int = 2) -> dict[str, Any]:
        seen: set[str] = set()
        frontier = [r for r in roots if r in self.nodes]
        edges: list[Edge] = []
        for _ in range(depth + 1):
            nxt: list[str] = []
            for k in frontier:
                if k in seen:
                    continue
                seen.add(k)
                if k not in roots and self.nodes[k].kind is NodeKind.USER:
                    continue  # users are hubs: include them, but don't expand into every process they own
                for e in self._out.get(k, []) + self._in.get(k, []):
                    edges.append(e)
                    nxt.append(e.dst if e.src == k else e.src)
            frontier = nxt
        keys = seen | {k for k in frontier if k in self.nodes}
        uniq = {(e.src, e.dst, e.relation): e for e in edges if e.src in keys and e.dst in keys}
        return {"nodes": [self.nodes[k].to_dict() for k in keys if k in self.nodes],
                "edges": [e.to_dict() for e in uniq.values()]}

    def investigation_view(self, key: str) -> dict[str, Any] | None:
        if key not in self.nodes:
            return None
        nodes = {key: self.nodes[key]}
        edges = {}
        truncated = False
        # A bounded, one-hop view around the exact requested identity.
        for edge in (*self._out.get(key, ()), *self._in.get(key, ())):
            other = edge.dst if edge.src == key else edge.src
            if other not in self.nodes:
                continue
            if (other not in nodes and len(nodes) >= 40) or len(edges) >= 80:
                truncated = True
                continue
            nodes[other] = self.nodes[other]
            edges[(edge.src, edge.dst, edge.relation)] = edge
        return {"nodes": [node.to_dict() for node in nodes.values()], "edges": [edge.to_dict() for edge in edges.values()],
                "truncated": truncated}

    def stats(self) -> dict[str, Any]:
        kinds: dict[str, int] = defaultdict(int)
        for n in self.nodes.values():
            kinds[n.kind.value] += 1
        return {"nodes": len(self.nodes), "edges": sum(len(v) for v in self._out.values()), "by_kind": dict(kinds)}
