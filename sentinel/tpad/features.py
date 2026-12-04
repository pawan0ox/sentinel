"""Deterministic numerical feature extraction for TPAD temporal graph windows.

Features are numeric and schema-stable. High-cardinality identifiers such as
paths, addresses, command lines, and process names remain in graph evidence,
not in the model feature vector.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import log1p
from types import MappingProxyType
from typing import Mapping, Sequence

from ..context.graph import Confidence, NodeKind
from ..schema import EventCategory, EventType
from .graph import ProcessTemporalSubgraph, TemporalEventRecord, TemporalGraphWindow


@dataclass(frozen=True, slots=True)
class FeatureVector:
    """A named, ordered numerical vector with a stable feature schema."""

    names: tuple[str, ...]
    values: tuple[float, ...]

    def __post_init__(self) -> None:
        if len(self.names) != len(self.values):
            raise ValueError("feature names and values must have equal lengths")
        if len(set(self.names)) != len(self.names):
            raise ValueError("feature names must be unique")

    def as_dict(self) -> dict[str, float]:
        return dict(zip(self.names, self.values))

    def as_tuple(self) -> tuple[float, ...]:
        return self.values


@dataclass(frozen=True, slots=True)
class TemporalWindowFeatures:
    """System-level features and per-process feature vectors for one window."""

    start: object
    end: object
    system: FeatureVector
    processes: Mapping[str, FeatureVector]


class TemporalFeatureExtractor:
    """Extract fixed-schema system and process features from a graph window."""

    def extract(self, window: TemporalGraphWindow) -> TemporalWindowFeatures:
        self._validate_window(window)
        system = self._feature_vector(
            window.events, len(window.process_subgraphs), len(window.nodes), window.edges
        )
        processes = {
            key: self._feature_vector(
                subgraph.events, 1, len(subgraph.nodes), subgraph.edges
            )
            for key, subgraph in sorted(window.process_subgraphs.items())
        }
        return TemporalWindowFeatures(
            start=window.start,
            end=window.end,
            system=system,
            processes=MappingProxyType(processes),
        )

    @staticmethod
    def _validate_window(window: TemporalGraphWindow) -> None:
        if window.end <= window.start:
            raise ValueError("window end must follow start")
        for record in window.events:
            if record.count < 1:
                raise ValueError("event aggregate count must be >= 1")
            if record.first_ts < window.start or record.last_ts >= window.end:
                raise ValueError("event aggregate falls outside its temporal window")
            if record.last_ts < record.first_ts:
                raise ValueError("event aggregate last_ts precedes first_ts")

    @staticmethod
    def _feature_vector(
        events: Sequence[TemporalEventRecord],
        process_count: int,
        node_count: int,
        edges,
    ) -> FeatureVector:
        duration = max(
            0.0,
            (events[-1].last_ts - events[0].first_ts).total_seconds()
        ) if events else 0.0
        total_events = sum(record.count for record in events)
        aggregate_count = len(events)
        coalesced = sum(record.count - 1 for record in events)
        file_targets = {
            record.event.target for record in events
            if record.event.category is EventCategory.FILE and record.event.target
        }
        network_targets = {
            record.event.target for record in events
            if record.event.category is EventCategory.NETWORK and record.event.target
        }
        sources = {record.event.source for record in events}
        timestamps = sorted(record.first_ts for record in events)
        intervals = [
            (right - left).total_seconds()
            for left, right in zip(timestamps, timestamps[1:])
        ]
        mean_interval = sum(intervals) / len(intervals) if intervals else 0.0
        min_interval = min(intervals) if intervals else 0.0
        max_interval = max(intervals) if intervals else 0.0
        ema_values = [record.delta_t_ema for record in events if record.delta_t_ema is not None]
        mean_repeat_interval = sum(ema_values) / len(ema_values) if ema_values else 0.0

        values: dict[str, float] = {
            "event_count": float(total_events),
            "event_count_log1p": log1p(total_events),
            "aggregate_count": float(aggregate_count),
            "coalesced_event_count": float(coalesced),
            "coalesced_ratio": coalesced / total_events if total_events else 0.0,
            "process_count": float(process_count),
            "node_count": float(node_count),
            "edge_count": float(len(edges)),
            "unattributed_event_count": float(sum(record.count for record in events if record.process_key is None)),
            "unique_file_target_count": float(len(file_targets)),
            "unique_network_target_count": float(len(network_targets)),
            "unique_source_count": float(len(sources)),
            "event_rate_per_second": total_events / duration if duration > 0 else 0.0,
            "mean_inter_aggregate_seconds": mean_interval,
            "min_inter_aggregate_seconds": min_interval,
            "max_inter_aggregate_seconds": max_interval,
            "mean_repeat_interval_seconds": mean_repeat_interval,
        }

        for event_type in EventType:
            count = sum(
                record.count for record in events
                if record.event.event_type is event_type
            )
            values[f"event_type_count__{event_type.value.replace('.', '_')}"] = float(count)

        for category in EventCategory:
            count = sum(
                record.count for record in events
                if record.event.category is category
            )
            values[f"category_count__{category.value}"] = float(count)

        for kind in NodeKind:
            count = sum(1 for node in _nodes_for_edges_placeholder if False)  # replaced below
            values[f"node_kind_count__{kind.value}"] = 0.0

        for confidence in Confidence:
            values[f"edge_confidence_count__{confidence.value}"] = float(
                sum(1 for edge in edges if edge.confidence is confidence)
            )

        names = tuple(values)
        return FeatureVector(names, tuple(values[name] for name in names))
