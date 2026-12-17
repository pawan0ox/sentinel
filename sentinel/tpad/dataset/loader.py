"""Read-only offline loader for Sentinel TPAD temporal graph datasets.

The loader never modifies raw sessions or assigns labels. Each session is
replayed through an isolated ContextEngine and converted using the existing
TPAD graph, feature, and model-input builders.
"""
from __future__ import annotations

import json
from bisect import bisect_left
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from math import floor
from pathlib import Path
from typing import Any

from ...context import ContextEngine
from ...schema import SecurityEvent
from ..buffer import TemporalEventBuffer
from ..features import TemporalFeatureExtractor, TemporalWindowFeatures
from ..graph import TemporalGraphBuilder, TemporalGraphWindow
from ..model_input import GraphInputBuilder, GraphModelInput


class SessionLoadError(ValueError):
    """Raised when a recorded session cannot be loaded safely."""


@dataclass(frozen=True, slots=True)
class LoadedSession:
    """In-memory, read-only representation of one recorded session."""

    session_name: str
    started_at: datetime
    ended_at: datetime
    event_count: int
    windows: tuple[TemporalGraphWindow, ...]
    features: tuple[TemporalWindowFeatures, ...]
    model_inputs: tuple[GraphModelInput, ...]

    @property
    def window_count(self) -> int:
        # Compact training loads omit heavy graph snapshots but retain one
        # feature/model-input record per chronological window.
        return len(self.features)


def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise SessionLoadError(f"manifest {field} must be a timestamp string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SessionLoadError(f"manifest {field} is not a valid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise SessionLoadError(f"manifest {field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _read_manifest(session_dir: Path, require_complete: bool) -> dict[str, Any]:
    path = session_dir / "manifest.json"
    if not path.is_file():
        raise SessionLoadError(f"missing manifest: {path}")

    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionLoadError(
            f"cannot read manifest: {type(exc).__name__}: {exc}"
        ) from exc

    if not isinstance(manifest, dict):
        raise SessionLoadError("manifest must contain a JSON object")
    if manifest.get("format") != "sentinel-security-event-jsonl-v1":
        raise SessionLoadError("unsupported or missing session event format")
    if require_complete and manifest.get("quality") != "complete":
        raise SessionLoadError(
            "session recorder quality is not complete; inspect it before loading"
        )

    started = _parse_timestamp(manifest.get("started_at"), "started_at")
    ended = _parse_timestamp(manifest.get("ended_at"), "ended_at")
    if ended <= started:
        raise SessionLoadError("manifest ended_at must be after started_at")
    return manifest


def _read_events(path: Path, max_events: int) -> list[SecurityEvent]:
    if not path.is_file():
        raise SessionLoadError(f"missing event file: {path}")

    events: list[SecurityEvent] = []
    seen_ids: set[str] = set()
    try:
        stream = path.open("r", encoding="utf-8")
    except OSError as exc:
        raise SessionLoadError(f"cannot open events file: {exc}") from exc

    with stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                raise SessionLoadError(f"blank JSONL row at line {line_number}")
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("event row must be a JSON object")
                event = SecurityEvent.model_validate(record)
            except Exception as exc:
                raise SessionLoadError(
                    f"invalid event at line {line_number}: "
                    f"{type(exc).__name__}: {exc}"
                ) from exc

            if event.event_id in seen_ids:
                raise SessionLoadError(
                    f"duplicate event_id at line {line_number}: {event.event_id}"
                )
            seen_ids.add(event.event_id)
            if len(events) >= max_events:
                raise SessionLoadError(
                    f"session exceeds max_events={max_events}; "
                    "increase the limit explicitly if appropriate"
                )
            events.append(event)

    if not events:
        raise SessionLoadError("session contains no events")

    events.sort(key=lambda event: (event.timestamp, event.event_id))
    return events


def _window_ends(
    started_at: datetime,
    ended_at: datetime,
    *,
    window_seconds: int,
    stride_seconds: int,
) -> list[datetime]:
    """Return epoch-aligned end boundaries for fully captured windows."""
    first_epoch = started_at.timestamp() + window_seconds
    first_end_epoch = floor(first_epoch / stride_seconds) * stride_seconds
    if first_end_epoch < first_epoch:
        first_end_epoch += stride_seconds

    last_end_epoch = floor(ended_at.timestamp() / stride_seconds) * stride_seconds
    if first_end_epoch > last_end_epoch:
        return []

    count = int((last_end_epoch - first_end_epoch) // stride_seconds) + 1
    return [
        datetime.fromtimestamp(
            first_end_epoch + index * stride_seconds,
            tz=timezone.utc,
        )
        for index in range(count)
    ]


def load_session(
    session_dir: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
    require_complete_quality: bool = True,
    approved_event_ids: frozenset[str] | set[str] | None = None,
    context_event_ids: frozenset[str] | set[str] = frozenset(),
    quarantined_event_ids: frozenset[str] | set[str] = frozenset(),
    retain_graph_windows: bool = True,
) -> LoadedSession:
    """Load one session without changing any source files.

    Without approval IDs, this remains an exploratory all-event loader.
    Training orchestration supplies verified event-level allowlists: approved
    events enter the temporal buffer, process lifecycle and inode-attributed network context events are replayed
    for identity, and quarantined events are excluded from both.
    """
    directory = Path(session_dir).expanduser().resolve()
    if not directory.is_dir():
        raise SessionLoadError(f"session directory does not exist: {directory}")
    if window_seconds <= 0 or stride_seconds <= 0:
        raise ValueError("window_seconds and stride_seconds must be positive")
    if window_seconds < stride_seconds:
        raise ValueError("window_seconds must be >= stride_seconds")
    if window_seconds % stride_seconds:
        raise ValueError("window_seconds must be a multiple of stride_seconds")
    if max_events < 1 or max_windows < 1:
        raise ValueError("max_events and max_windows must be >= 1")

    manifest = _read_manifest(directory, require_complete_quality)
    started_at = _parse_timestamp(manifest["started_at"], "started_at")
    ended_at = _parse_timestamp(manifest["ended_at"], "ended_at")
    events = _read_events(directory / "events.jsonl", max_events)

    if any(
        event.timestamp < started_at or event.timestamp > ended_at
        for event in events
    ):
        raise SessionLoadError(
            "one or more event timestamps fall outside the manifest capture interval"
        )

    all_ids = {event.event_id for event in events}
    if approved_event_ids is not None:
        approved_event_ids = frozenset(approved_event_ids)
        context_event_ids = frozenset(context_event_ids)
        quarantined_event_ids = frozenset(quarantined_event_ids)
        if approved_event_ids & quarantined_event_ids or context_event_ids & quarantined_event_ids:
            raise SessionLoadError("quarantined IDs cannot enter approved or context selections")
        if approved_event_ids & context_event_ids:
            raise SessionLoadError("approved and context selections must be disjoint")
        if not (approved_event_ids | context_event_ids | quarantined_event_ids).issubset(all_ids):
            raise SessionLoadError("review selection contains event IDs absent from source")
        if not approved_event_ids:
            raise SessionLoadError("approval-aware load requires at least one approved event")
    else:
        if context_event_ids or quarantined_event_ids:
            raise SessionLoadError(
                "context/quarantine selections require an explicit approved_event_ids set"
            )
        approved_event_ids = frozenset(all_ids)
        context_event_ids = frozenset()
        quarantined_event_ids = frozenset()

    retention_seconds = (ended_at - started_at).total_seconds() + window_seconds + 1
    buffer = TemporalEventBuffer(
        max_records=max_events,
        retention_seconds=max(retention_seconds, 1.0),
        stride_seconds=float(stride_seconds),
    )
    context = ContextEngine(
        exited_retention_seconds=retention_seconds + 1,
        max_process_nodes=max_events,
    )

    for sequence, event in enumerate(events):
        if event.event_id in approved_event_ids:
            if not buffer.add(event, sequence):
                raise SessionLoadError(
                    "temporal event buffer rejected an approved event; refusing partial load"
                )

    aggregates = buffer.snapshot()
    builder = TemporalGraphBuilder(
        window_seconds=float(window_seconds),
        stride_seconds=float(stride_seconds),
    )
    extractor = TemporalFeatureExtractor()
    input_builder = GraphInputBuilder()

    ends = _window_ends(
        started_at,
        ended_at,
        window_seconds=window_seconds,
        stride_seconds=stride_seconds,
    )
    if len(ends) > max_windows:
        raise SessionLoadError(
            f"session requires {len(ends)} windows, exceeding max_windows={max_windows}"
        )

    aggregate_times = [item.first_ts for item in aggregates]
    windows: list[TemporalGraphWindow] = []
    features: list[TemporalWindowFeatures] = []
    model_inputs: list[GraphModelInput] = []
    event_index = 0
    # Sliding event bounds keep per-window target selection proportional to
    # event-window overlap, rather than rescanning the full session per window.
    window_left = 0
    window_right = 0

    for end in ends:
        # Advance the isolated context only through events strictly before
        # this window's end. A final-session snapshot would leak later node
        # attributes into earlier windows even when future edges are filtered.
        while event_index < len(events) and events[event_index].timestamp < end:
            event = events[event_index]
            if event.event_id in approved_event_ids or event.event_id in context_event_ids:
                context.handle(event)
            event_index += 1
        context_snapshot = context.graph_snapshot()
        # Context-only events may contribute point-in-time graph structure.
        # They are never added to the approved event buffer, so they cannot
        # become reconstruction targets or affect event-count labels.
        start = end - timedelta(seconds=window_seconds)
        left = bisect_left(aggregate_times, start)
        right = bisect_left(aggregate_times, end)
        while window_left < len(events) and events[window_left].timestamp < start:
            window_left += 1
        if window_right < window_left:
            window_right = window_left
        while window_right < len(events) and events[window_right].timestamp < end:
            window_right += 1
        window_target_event_ids = frozenset(
            event.event_id
            for event in events[window_left:window_right]
            if event.event_id in approved_event_ids
        )
        window = builder.build_window(
            aggregates[left:right],
            context_snapshot,
            start=start,
            end=end,
            target_event_ids=window_target_event_ids,
        )
        # Only a truly empty raw-event interval is a verified quiet
        # observation. A window with context-only/unapproved events is not
        # treated as benign absence merely because its approved event buffer
        # is empty.
        feature_set = extractor.extract(
            window,
            supervise_empty_event_counts=(window_left == window_right),
        )
        model_input = input_builder.build(window)
        if retain_graph_windows:
            windows.append(window)
        features.append(feature_set)
        model_inputs.append(model_input)

    return LoadedSession(
        session_name=directory.name,
        started_at=started_at,
        ended_at=ended_at,
        event_count=len(events),
        windows=tuple(windows),
        features=tuple(features),
        model_inputs=tuple(model_inputs),
    )
