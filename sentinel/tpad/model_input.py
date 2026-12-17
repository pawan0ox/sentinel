"""Convert TPAD temporal graph windows into framework-neutral model inputs.

Only numeric node/edge features are intended for learning. Node keys and
process-index mappings are evidence alignment metadata, not model features.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from math import isfinite
from types import MappingProxyType
from typing import Mapping
from .graph import TemporalGraphWindow
from ..context.graph import NodeKind
from ..schema import EventCategory, EventType

NODE_KINDS = tuple(kind.value for kind in NodeKind)
EVENT_CATEGORIES = tuple(category.value for category in EventCategory)
EVENT_TYPES = tuple(item.value.replace(".", "_") for item in EventType)


def node_binary_feature_mask(feature_names: tuple[str, ...]) -> tuple[bool, ...]:
    """Identify one-hot node-kind columns for binary reconstruction loss.

    All other current node features are numeric counts, measurements, or
    temporal values. In particular, in/out edge-confidence columns count
    incident edges and may exceed one; they must not use binary cross entropy.
    """
    names = tuple(feature_names)
    if any(not isinstance(name, str) or not name for name in names):
        raise ValueError("node feature names must be non-empty strings")
    if len(set(names)) != len(names):
        raise ValueError("node feature names must be unique")
    return tuple(name.startswith("node_kind__") for name in names)
CONFIDENCES = ("observed", "inferred", "temporal")
EDGE_RELATIONS = (
    "accessed", "changed_attrs", "changed_uid_to", "connected_to", "created",
    "deleted", "escalated_to", "listens_on", "modified", "owns", "renamed", "spawned",
)


@dataclass(frozen=True, slots=True)
class GraphModelInput:
    """Immutable tensor-ready data; node keys and edge target masks are evidence metadata."""

    start: datetime
    end: datetime
    node_keys: tuple[str, ...]
    node_feature_names: tuple[str, ...]
    node_features: tuple[tuple[float, ...], ...]
    edge_index: tuple[tuple[int, int], ...]
    edge_feature_names: tuple[str, ...]
    edge_features: tuple[tuple[float, ...], ...]
    process_node_indices: Mapping[str, int]
    edge_target_mask: tuple[bool, ...] | None = None
    node_target_mask: tuple[tuple[bool, ...], ...] | None = None

    def __post_init__(self):
        if len(self.node_keys) != len(self.node_features):
            raise ValueError("node keys and node feature rows must align")
        if len(self.edge_index) != len(self.edge_features):
            raise ValueError("edge index and edge feature rows must align")
        if self.edge_target_mask is not None and len(self.edge_target_mask) != len(self.edge_features):
            raise ValueError("edge target mask and edge feature rows must align")
        if self.edge_target_mask is not None and any(type(value) is not bool for value in self.edge_target_mask):
            raise ValueError("edge target mask values must be bool")
        if self.node_target_mask is not None:
            if len(self.node_target_mask) != len(self.node_features):
                raise ValueError("node target mask and node rows must align")
            if any(len(row) != len(self.node_feature_names) for row in self.node_target_mask):
                raise ValueError("node target mask rows must match node feature width")
            if any(type(value) is not bool for row in self.node_target_mask for value in row):
                raise ValueError("node target mask values must be bool")
        if any(len(row) != len(self.node_feature_names) for row in self.node_features):
            raise ValueError("node feature row has an invalid width")
        if any(len(row) != len(self.edge_feature_names) for row in self.edge_features):
            raise ValueError("edge feature row has an invalid width")
        if any(not isfinite(value) for row in (*self.node_features, *self.edge_features) for value in row):
            raise ValueError("model input features must be finite")
        size = len(self.node_keys)
        if any(a < 0 or b < 0 or a >= size or b >= size for a, b in self.edge_index):
            raise ValueError("edge index references an unknown node")
        if any(i < 0 or i >= size for i in self.process_node_indices.values()):
            raise ValueError("process mapping references an unknown node")


class GraphInputBuilder:
    """Create deterministic node/edge matrices for a GraphSAGE encoder."""

    def build(self, window: TemporalGraphWindow) -> GraphModelInput:
        if window.end <= window.start:
            raise ValueError("window end must follow start")
        nodes = tuple(sorted(window.nodes, key=lambda item: item.key))
        keys = tuple(node.key for node in nodes)
        indices = {key: index for index, key in enumerate(keys)}
        edges = tuple(sorted(window.edges,
                             key=lambda e: (e.src, e.dst, e.relation, e.timestamp)))
        unknown = sorted({edge.relation for edge in edges} - set(EDGE_RELATIONS))
        if unknown:
            raise ValueError(f"unknown graph edge relation(s): {', '.join(unknown)}")

        incoming = {key: [] for key in keys}
        outgoing = {key: [] for key in keys}
        for edge in edges:
            if edge.src not in indices or edge.dst not in indices:
                raise ValueError("graph edge endpoint is absent from window nodes")
            outgoing[edge.src].append(edge)
            incoming[edge.dst].append(edge)

        events_by_node = {}
        for record in window.events:
            event = record.event
            candidate_keys = []
            if record.process_key is not None:
                candidate_keys.append(record.process_key)
            if event.category is EventCategory.FILE and event.target:
                candidate_keys.append(f"file:{event.target}")
            elif event.category is EventCategory.NETWORK and event.target:
                candidate_keys.append(
                    f"net:{event.metadata.get('proto', '?')}:{event.target}"
                )
            elif event.category is EventCategory.DEVICE and event.target:
                candidate_keys.append(event.target)
            for key in candidate_keys:
                if key in indices:
                    events_by_node.setdefault(key, []).append(record)

        node_names = self._node_names()
        node_rows = tuple(self._node_row(
            node, window, incoming[node.key], outgoing[node.key],
            events_by_node.get(node.key, ()),
        ) for node in nodes)

        approved_edges = tuple(
            edge for edge in edges
            if edge.event_id in window.target_event_ids
            and window.start <= edge.timestamp < window.end
        )
        eligible_node_keys = set(events_by_node)
        for edge in approved_edges:
            eligible_node_keys.update((edge.src, edge.dst))
        node_target_rows = []
        for node in nodes:
            mask = [False] * len(node_names)
            if node.key in eligible_node_keys:
                # Node kind is safe only for entities tied to explicitly
                # approved event evidence.
                for index in range(len(NODE_KINDS)):
                    mask[index] = True

            node_events = events_by_node.get(node.key, ())
            if node_events:
                # Only positive event-derived observations are targets.
                # A zero could mean the event was context-only/unreviewed,
                # not that the activity was absent or benign.
                node_row = node_rows[indices[node.key]]
                for index, name in enumerate(node_names):
                    if (
                        node_row[index] > 0
                        and (
                            name in {
                                "window_privilege_change_count",
                                "window_file_operation_count",
                            }
                            or name.startswith("event_category_count__")
                            or name.startswith("event_type_count__")
                        )
                    ):
                        mask[index] = True

            incident = (*incoming[node.key], *outgoing[node.key])
            if incident and all(
                edge.event_id in window.target_event_ids
                and window.start <= edge.timestamp < window.end
                for edge in incident
            ):
                # Topology/count features are safe only when every incident
                # edge is itself an approved in-window observation.
                for index, name in enumerate(node_names):
                    if name in {"in_degree", "out_degree"} or name.startswith(
                        ("in_edge_confidence__", "out_edge_confidence__")
                    ):
                        mask[index] = True
            node_target_rows.append(tuple(mask))
        edge_names = self._edge_names()
        edge_index = tuple((indices[e.src], indices[e.dst]) for e in edges)
        edge_rows = tuple(self._edge_row(edge, window) for edge in edges)
        process_indices = {
            key: indices[key] for key in sorted(window.process_subgraphs)
            if key in indices
        }
        return GraphModelInput(
            window.start, window.end, keys, node_names, node_rows,
            edge_index, edge_names, edge_rows, MappingProxyType(process_indices),
            tuple(edge.event_id in window.target_event_ids for edge in edges),
            tuple(node_target_rows),
        )

    @staticmethod
    def _node_names():
        names = [f"node_kind__{kind}" for kind in NODE_KINDS]
        names.extend(("in_degree", "out_degree", "last_seen_age_seconds",
                      "window_privilege_change_count", "window_file_operation_count"))
        for direction in ("in", "out"):
            names.extend(f"{direction}_edge_confidence__{value}" for value in CONFIDENCES)
        names.extend(f"event_category_count__{value}" for value in EVENT_CATEGORIES)
        names.extend(f"event_type_count__{value}" for value in EVENT_TYPES)
        return tuple(names)

    @staticmethod
    def _edge_names():
        return (
            *(f"relation__{value}" for value in EDGE_RELATIONS),
            *(f"confidence__{value}" for value in CONFIDENCES),
            "edge_time_offset_seconds",
        )

    @staticmethod
    def _node_row(node, window, incoming, outgoing, events):
        values = [float(node.kind == kind) for kind in NODE_KINDS]
        observed_times = [node.first_seen]
        observed_times.extend(edge.timestamp for edge in (*incoming, *outgoing))
        observed_times.extend(record.last_ts for record in events)
        latest_observed = max(observed_times)
        values.extend((
            float(len(incoming)), float(len(outgoing)),
            max(0.0, (window.end - latest_observed).total_seconds()),
            float(sum(record.count for record in events
                      if record.event.category is EventCategory.PRIVILEGE)),
            float(sum(record.count for record in events
                      if record.event.category is EventCategory.FILE)),
        ))
        for related in (incoming, outgoing):
            values.extend(float(sum(edge.confidence.value == conf for edge in related))
                          for conf in CONFIDENCES)
        values.extend(float(sum(record.count for record in events
                                if record.event.category.value == category))
                      for category in EVENT_CATEGORIES)
        values.extend(float(sum(record.count for record in events
                                if record.event.event_type.value.replace(".", "_") == event_type))
                      for event_type in EVENT_TYPES)
        return tuple(values)

    @staticmethod
    def _edge_row(edge, window):
        values = [float(edge.relation == relation) for relation in EDGE_RELATIONS]
        values.extend(float(edge.confidence.value == confidence) for confidence in CONFIDENCES)
        values.append((edge.timestamp - window.start).total_seconds())
        return tuple(values)
