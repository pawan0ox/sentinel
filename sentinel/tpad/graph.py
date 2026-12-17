"""Build overlapping temporal provenance graph windows for TPAD.

The builder is pure with respect to Sentinel's ContextGraph: it consumes a
detached ContextGraphSnapshot and immutable-by-convention event aggregates.
It does not perform collection, inference, or model training.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Mapping, Sequence

from ..context.engine import ContextGraphSnapshot, ContextNodeSnapshot
from ..context.graph import Edge, NodeKind
from ..schema import SecurityEvent
from .buffer import EventAggregate


@dataclass(frozen=True, slots=True)
class TemporalEventRecord:
    """An event aggregate assigned to one temporal window."""

    event: SecurityEvent
    first_ts: datetime
    last_ts: datetime
    first_seq: int
    last_seq: int
    count: int
    delta_t_ema: float | None
    process_key: str | None


@dataclass(frozen=True, slots=True)
class ProcessTemporalSubgraph:
    """One process-centred view, with only directly observed context edges."""

    process_key: str
    nodes: tuple[ContextNodeSnapshot, ...]
    edges: tuple[Edge, ...]
    events: tuple[TemporalEventRecord, ...]


@dataclass(frozen=True, slots=True)
class TemporalGraphWindow:
    """A whole-system temporal window and its process-centred projections."""

    start: datetime
    end: datetime
    nodes: tuple[ContextNodeSnapshot, ...]
    edges: tuple[Edge, ...]
    events: tuple[TemporalEventRecord, ...]
    process_subgraphs: Mapping[str, ProcessTemporalSubgraph]
    target_event_ids: frozenset[str] = frozenset()


class TemporalGraphBuilder:
    """Create full 60-second windows at a 10-second stride by default.

    Window intervals are half-open: [start, end). Event aggregates are safe to
    assign as a unit because the temporal buffer never coalesces across stride
    buckets and window boundaries are aligned to the same stride.
    """

    def __init__(self, *, window_seconds: float = 60.0,
                 stride_seconds: float = 10.0) -> None:
        if window_seconds <= 0 or stride_seconds <= 0:
            raise ValueError("window_seconds and stride_seconds must be > 0")
        if window_seconds < stride_seconds:
            raise ValueError("window_seconds must be >= stride_seconds")
        if not window_seconds / stride_seconds == int(window_seconds / stride_seconds):
            raise ValueError("window_seconds must be a multiple of stride_seconds")
        self.window = timedelta(seconds=window_seconds)
        self.stride_seconds = float(stride_seconds)
        self._last_emitted_end: datetime | None = None

    def build_ready_windows(
        self,
        aggregates: Sequence[EventAggregate],
        context: ContextGraphSnapshot,
    ) -> list[TemporalGraphWindow]:
        """Build each newly complete window represented by the supplied history.

        The latest aggregate timestamp is treated as the event-time watermark.
        Only windows whose end boundary is at or before that watermark are
        emitted. Events exactly at the end belong to the next window. This
        assumes the caller supplies an ordered stream without arbitrarily late
        events; production lateness handling is a separate concern.
        """
        if not aggregates:
            return []
        ordered = sorted(aggregates, key=lambda item: item.first_seq)
        earliest = min(item.first_ts for item in ordered)
        latest = max(item.last_ts for item in ordered)
        first_end = self._ceil_boundary(earliest + self.window)
        latest_end = self._floor_boundary(latest)

        if self._last_emitted_end is not None:
            next_end = self._last_emitted_end + timedelta(seconds=self.stride_seconds)
            first_end = max(first_end, next_end)
        if first_end > latest_end:
            return []

        windows: list[TemporalGraphWindow] = []
        end = first_end
        while end <= latest_end:
            start = end - self.window
            selected = [
                item for item in ordered
                if item.first_ts >= start and item.last_ts < end
            ]
            windows.append(self.build_window(selected, context, start=start, end=end))
            self._last_emitted_end = end
            end += timedelta(seconds=self.stride_seconds)
        return windows

    def build_window(
        self,
        aggregates: Sequence[EventAggregate],
        context: ContextGraphSnapshot,
        *,
        start: datetime,
        end: datetime,
        target_event_ids: frozenset[str] | set[str] | None = None,
    ) -> TemporalGraphWindow:
        """Build one explicit [start, end) window without changing scheduler state."""
        if start.tzinfo is None or end.tzinfo is None or end <= start:
            raise ValueError("start and end must be timezone-aware and end must follow start")
        if end - start != self.window:
            raise ValueError("explicit window duration must equal configured window_seconds")

        # A current snapshot may contain entities created after this historical
        # window. Keep only nodes that existed strictly before its end boundary.
        eligible_nodes = tuple(node for node in context.nodes if node.first_seen < end)
        node_by_key = {node.key: node for node in eligible_nodes}
        pid_index: dict[int, list[ContextNodeSnapshot]] = {}
        for node in eligible_nodes:
            if node.kind == NodeKind.PROCESS.value:
                pid = node.attrs.get("pid")
                if type(pid) is int:
                    pid_index.setdefault(pid, []).append(node)

        records = tuple(
            self._event_record(item, pid_index)
            for item in sorted(aggregates, key=lambda item: item.first_seq)
            if item.first_ts >= start and item.last_ts < end
        )
        actor_keys = {record.process_key for record in records if record.process_key in node_by_key}

        # Preserve the complete point-in-time context graph for system-level
        # learning, including process observations that are not reconstruction
        # targets. Only approved events enter window.events; context-only events contribute
        # graph structure. target_event_ids separately gates edge supervision.
        relevant_edges = tuple(
            edge for edge in context.edges
            if edge.timestamp < end
            and edge.src in node_by_key
            and edge.dst in node_by_key
        )
        nodes = tuple(node_by_key[key] for key in sorted(node_by_key))

        subgraphs: dict[str, ProcessTemporalSubgraph] = {}
        for process_key in sorted(actor_keys):
            process_edges = tuple(
                edge for edge in relevant_edges
                if edge.src == process_key or edge.dst == process_key
            )
            process_keys = {process_key}
            for edge in process_edges:
                process_keys.add(edge.src)
                process_keys.add(edge.dst)
            process_nodes = tuple(
                node_by_key[key] for key in sorted(process_keys) if key in node_by_key
            )
            process_events = tuple(record for record in records if record.process_key == process_key)
            subgraphs[process_key] = ProcessTemporalSubgraph(
                process_key, process_nodes, process_edges, process_events
            )

        return TemporalGraphWindow(
            start=start,
            end=end,
            nodes=nodes,
            edges=relevant_edges,
            events=records,
            process_subgraphs=MappingProxyType(subgraphs),
            target_event_ids=(
                frozenset(target_event_ids)
                if target_event_ids is not None
                else frozenset(record.event.event_id for record in records)
            ),
        )

    @staticmethod
    def _event_record(
        aggregate: EventAggregate,
        pid_index: Mapping[int, list[ContextNodeSnapshot]],
    ) -> TemporalEventRecord:
        event = aggregate.event
        process_key = None
        if event.pid is not None:
            starttime = event.metadata.get("starttime")
            identity = event.metadata.get("identity")
            attribution = event.metadata.get("identity_attribution", "")
            exact = (
                type(starttime) is int and starttime >= 0
                and identity != "pid_only"
                and not (isinstance(attribution, str) and attribution.startswith("pid_only"))
            )
            candidates = pid_index.get(event.pid, [])
            if exact:
                expected = f"process:{event.pid}:{starttime}"
                if expected in {node.key for node in candidates}:
                    process_key = expected
            elif len(candidates) == 1:
                # PID-only attribution is accepted only when the snapshot has
                # exactly one possible process identity for that PID.
                process_key = candidates[0].key
        return TemporalEventRecord(
            event=event,
            first_ts=aggregate.first_ts,
            last_ts=aggregate.last_ts,
            first_seq=aggregate.first_seq,
            last_seq=aggregate.last_seq,
            count=aggregate.count,
            delta_t_ema=aggregate.delta_t_ema,
            process_key=process_key,
        )

    def _floor_boundary(self, value: datetime) -> datetime:
        epoch = value.timestamp()
        boundary = int(epoch // self.stride_seconds) * self.stride_seconds
        return datetime.fromtimestamp(boundary, tz=timezone.utc)

    def _ceil_boundary(self, value: datetime) -> datetime:
        floor = self._floor_boundary(value)
        if floor == value.astimezone(timezone.utc):
            return floor
        return floor + timedelta(seconds=self.stride_seconds)
