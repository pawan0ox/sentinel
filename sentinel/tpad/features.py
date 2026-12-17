"""Deterministic numerical feature extraction for TPAD graph windows.

Identifiers such as paths, addresses, command lines, and process names remain
in investigation evidence; they are not copied into model feature vectors.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from math import log1p
from types import MappingProxyType
from typing import Mapping, Sequence

from ..context.graph import Confidence, NodeKind
from ..schema import EventCategory, EventType
from .graph import TemporalEventRecord, TemporalGraphWindow


@dataclass(frozen=True, slots=True)
class FeatureVector:
    """A named numerical vector with optional per-feature supervision eligibility."""

    names: tuple[str, ...]
    values: tuple[float, ...]
    target_mask: tuple[bool, ...] | None = None

    def __post_init__(self) -> None:
        if len(self.names) != len(self.values):
            raise ValueError("feature names and values must have equal lengths")
        if len(set(self.names)) != len(self.names):
            raise ValueError("feature names must be unique")
        if self.target_mask is not None:
            if len(self.target_mask) != len(self.names):
                raise ValueError("feature target mask must match feature width")
            if any(type(value) is not bool for value in self.target_mask):
                raise ValueError("feature target mask values must be bool")

    def as_dict(self) -> dict[str, float]:
        return dict(zip(self.names, self.values))

    def as_tuple(self) -> tuple[float, ...]:
        return self.values


@dataclass(frozen=True, slots=True)
class TemporalWindowFeatures:
    """System-level features and per-process vectors for one temporal window."""

    start: datetime
    end: datetime
    system: FeatureVector
    processes: Mapping[str, FeatureVector]


class TemporalFeatureExtractor:
    """Extract fixed-schema system and process features from a graph window."""

    def extract(
        self,
        window: TemporalGraphWindow,
        *,
        supervise_empty_event_counts: bool = False,
    ) -> TemporalWindowFeatures:
        self._validate_window(window)
        duration = (window.end - window.start).total_seconds()
        system = self._feature_vector(
            window.events,
            sum(1 for node in window.nodes if node.kind == NodeKind.PROCESS.value),
            window.nodes, window.edges, duration,
            supervise_empty_event_counts=supervise_empty_event_counts,
        )
        processes = {
            key: self._feature_vector(
                subgraph.events, 1, subgraph.nodes, subgraph.edges, duration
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
        nodes,
        edges,
        window_duration: float,
        *,
        supervise_empty_event_counts: bool = False,
    ) -> FeatureVector:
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
        repeat_intervals = [
            record.delta_t_ema for record in events
            if record.delta_t_ema is not None
        ]
        mean_repeat_interval = (
            sum(repeat_intervals) / len(repeat_intervals)
            if repeat_intervals else 0.0
        )

        values: dict[str, float] = {
            "event_count": float(total_events),
            "event_count_log1p": log1p(total_events),
            "aggregate_count": float(aggregate_count),
            "coalesced_event_count": float(coalesced),
            "coalesced_ratio": coalesced / total_events if total_events else 0.0,
            "process_count": float(process_count),
            "node_count": float(len(nodes)),
            "edge_count": float(len(edges)),
            "unattributed_event_count": float(sum(
                record.count for record in events if record.process_key is None
            )),
            "unique_file_target_count": float(len(file_targets)),
            "unique_network_target_count": float(len(network_targets)),
            "unique_source_count": float(len(sources)),
            "event_rate_per_second": (
                total_events / window_duration if window_duration > 0 else 0.0
            ),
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
            values[f"node_kind_count__{kind.value}"] = float(
                sum(1 for node in nodes if node.kind == kind.value)
            )

        for confidence in Confidence:
            values[f"edge_confidence_count__{confidence.value}"] = float(
                sum(1 for edge in edges if edge.confidence is confidence)
            )

        names = tuple(values)
        always_supervised_event_features = {
            "event_count", "event_count_log1p", "aggregate_count",
            "coalesced_event_count", "coalesced_ratio",
            "unattributed_event_count", "event_rate_per_second",
            "unique_source_count",
        }
        has_approved_events = total_events > 0
        has_event_count_supervision = has_approved_events or supervise_empty_event_counts
        target_mask = tuple(
            has_event_count_supervision and (
                name in always_supervised_event_features
                or (
                    name in {"mean_inter_aggregate_seconds",
                             "min_inter_aggregate_seconds",
                             "max_inter_aggregate_seconds"}
                    and bool(intervals)
                )
                or (
                    name == "mean_repeat_interval_seconds"
                    and bool(repeat_intervals)
                )
                or (
                    name in {"unique_file_target_count", "unique_network_target_count"}
                    and (values[name] > 0 or supervise_empty_event_counts)
                )
                or (
                    (name.startswith("event_type_count__")
                     or name.startswith("category_count__"))
                    and (values[name] > 0 or supervise_empty_event_counts)
                )
            )
            for name in names
        )
        return FeatureVector(
            names, tuple(values[name] for name in names), target_mask
        )
