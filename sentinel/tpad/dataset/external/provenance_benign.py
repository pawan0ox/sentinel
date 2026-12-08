"""Read-only importer for PIDSMaker PROVENANCE_BENIGN Parquet tables.

This adapter preserves upstream event direction and identifiers. It does not
assign benign labels or merge external data into reviewed local sessions.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ....context.engine import ContextGraphSnapshot, ContextNodeSnapshot
from ....context.graph import Confidence, Edge, NodeKind
from ....schema import EventType, SecurityEvent
from ...buffer import EventAggregate
from ...features import TemporalFeatureExtractor
from ...graph import TemporalGraphBuilder
from ...model_input import GraphInputBuilder
from ..loader import LoadedSession, _window_ends


class ProvenanceImportError(ValueError):
    """Raised when an external provenance corpus cannot be imported safely."""


@dataclass(frozen=True, slots=True)
class ExternalProvenanceImport:
    session: LoadedSession
    source_name: str
    source_url: str
    entity_count: int
    edge_count: int
    imported_edge_count: int
    skipped_edge_count: int
    skipped_relations: dict[str, int]
    timestamp_start: datetime
    timestamp_end: datetime
    labels_available: bool = False
    benign_ground_truth_available: bool = False


def _read_table(root: Path, table_name: str, max_rows: int) -> list[dict[str, Any]]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise ProvenanceImportError(
            "pyarrow is required; install sentinel/tpad/dataset/external/requirements.txt"
        ) from exc

    table_dir = root / table_name
    files = sorted(table_dir.glob("*.parquet")) if table_dir.is_dir() else []
    if not files:
        raise ProvenanceImportError(f"missing Parquet table directory or files: {table_dir}")
    try:
        table = pq.read_table([str(path) for path in files])
    except Exception as exc:
        raise ProvenanceImportError(f"cannot read {table_name}: {exc}") from exc
    if table.num_rows > max_rows:
        raise ProvenanceImportError(
            f"{table_name} has {table.num_rows} rows; limit is {max_rows}"
        )
    return table.to_pylist()


def _timestamp_ns(value: Any) -> datetime:
    if type(value) is not int or value <= 0:
        raise ProvenanceImportError(f"invalid timestamp_rec nanoseconds: {value!r}")
    try:
        # datetime has microsecond precision; preserve the source epoch and
        # truncate only the sub-microsecond remainder.
        return datetime.fromtimestamp(value // 1_000_000_000, timezone.utc) + timedelta(
            microseconds=(value % 1_000_000_000) // 1_000
        )
    except (OverflowError, OSError, ValueError) as exc:
        raise ProvenanceImportError(f"timestamp_rec is outside datetime range: {value}") from exc


def _pid(entity_id: str) -> int:
    prefix, separator, suffix = entity_id.rpartition("_")
    if not separator or prefix != "proc" or not suffix.isdigit():
        raise ProvenanceImportError(f"invalid PIDSMaker subject identifier: {entity_id!r}")
    return int(suffix)


def _node_key(entity_id: str, kind: str) -> str:
    if kind == "PROC":
        pid = _pid(entity_id)
        return f"process:{pid}:{pid}"
    return f"{'file' if kind == 'FILE' else 'sock'}:{entity_id}"


def _bounded_text(value: Any, fallback: str, *, limit: int = 4096) -> str:
    """Convert untrusted upstream text to a value accepted by SecurityEvent."""
    text = str(value) if value is not None else ""
    text = text.strip() or fallback
    return text[:limit]


def load_provenance_benign_parquet(
    source_dir: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
) -> ExternalProvenanceImport:
    """Load PIDSMaker's manifest plus four Parquet tables into TPAD windows.

    The corpus has no ground-truth labels and includes varied scripted
    workloads. Treat it as a separate external-pretraining source, not as
    reviewed benign data or local validation/test data.
    """
    root = Path(source_dir).expanduser().resolve()
    if not root.is_dir():
        raise ProvenanceImportError(f"dataset directory does not exist: {root}")
    if window_seconds <= 0 or stride_seconds <= 0 or window_seconds < stride_seconds:
        raise ValueError("require window_seconds >= stride_seconds > 0")
    if window_seconds % stride_seconds:
        raise ValueError("window_seconds must be a multiple of stride_seconds")

    manifest_path = root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceImportError(f"cannot read dataset manifest: {exc}") from exc
    if manifest.get("database") != "PROVENANCE_BENIGN":
        raise ProvenanceImportError("manifest database is not PROVENANCE_BENIGN")
    tables = manifest.get("tables")
    required = {"event_table", "subject_node_table", "file_node_table", "netflow_node_table"}
    if not isinstance(tables, dict) or not required.issubset(tables):
        raise ProvenanceImportError("manifest is missing one or more required provenance tables")

    subjects = _read_table(root, "subject_node_table", max_events)
    files = _read_table(root, "file_node_table", max_events)
    sockets = _read_table(root, "netflow_node_table", max_events)
    events = _read_table(root, "event_table", max_events)
    if not events:
        raise ProvenanceImportError("event_table contains no events")
    if len(events) > max_events:
        raise ProvenanceImportError(f"event count exceeds max_events={max_events}")

    entities: dict[str, tuple[str, str]] = {}
    for kind, rows in (("PROC", subjects), ("FILE", files), ("SOCK", sockets)):
        for row in rows:
            entity_id = row.get("node_uuid")
            if not isinstance(entity_id, str) or not entity_id:
                raise ProvenanceImportError(f"{kind} row has an invalid node_uuid")
            if entity_id in entities:
                raise ProvenanceImportError(f"duplicate entity identifier: {entity_id}")
            if kind == "PROC":
                # Prefer the executable path. Commands can contain enormous
                # concatenated argument strings in provenance exports.
                label = _bounded_text(row.get("path") or row.get("cmd"), entity_id)
                _pid(entity_id)
            elif kind == "FILE":
                label = _bounded_text(row.get("path"), entity_id)
            else:
                label = _bounded_text(" ".join(str(row.get(key) or "") for key in (
                    "src_addr", "src_port", "dst_addr", "dst_port"
                )), entity_id)
            entities[entity_id] = (kind, label)

    # Relations are accepted only for observed endpoint-kind combinations.
    # EVENT_EXECUTE with PROC -> PROC has no faithful Sentinel event mapping
    # and is counted as skipped rather than relabelled as process creation.
    supported = {
        ("EVENT_READ", "FILE", "PROC"): (EventType.FILE_ACCESSED, "accessed", "dst"),
        ("EVENT_WRITE", "PROC", "FILE"): (EventType.FILE_MODIFIED, "modified", "src"),
        ("EVENT_CLONE", "PROC", "PROC"): (EventType.PROCESS_CREATED, "spawned", "dst"),
        ("EVENT_EXECUTE", "FILE", "PROC"): (EventType.FILE_ACCESSED, "accessed", "dst"),
        ("EVENT_CONNECT", "PROC", "SOCK"): (EventType.NETWORK_CONNECTION, "connected_to", "src"),
        ("EVENT_CONNECT", "PROC", "FILE"): (EventType.NETWORK_CONNECTION, "connected_to", "src"),
        ("EVENT_SENDMSG", "PROC", "SOCK"): (EventType.NETWORK_CONNECTION, "connected_to", "src"),
        ("EVENT_SENDTO", "PROC", "SOCK"): (EventType.NETWORK_CONNECTION, "connected_to", "src"),
        ("EVENT_RECVMSG", "SOCK", "PROC"): (EventType.NETWORK_CONNECTION, "connected_to", "dst"),
        ("EVENT_RECVFROM", "SOCK", "PROC"): (EventType.NETWORK_CONNECTION, "connected_to", "dst"),
    }

    parsed: list[tuple[datetime, int, dict[str, Any], EventType, str, str]] = []
    skipped: Counter[str] = Counter()
    seen_event_ids: set[str] = set()
    for row_number, row in enumerate(events, start=1):
        src, dst = row.get("src_node"), row.get("dst_node")
        if src not in entities or dst not in entities:
            raise ProvenanceImportError(
                f"event row {row_number} references an unknown source or destination entity"
            )
        event_uuid = row.get("event_uuid")
        if event_uuid is None:
            raise ProvenanceImportError(f"event row {row_number} has no event_uuid")
        event_id = str(event_uuid)
        if event_id in seen_event_ids:
            raise ProvenanceImportError(f"duplicate event_uuid: {event_id}")
        seen_event_ids.add(event_id)
        timestamp = _timestamp_ns(row.get("timestamp_rec"))
        operation = str(row.get("operation") or "UNKNOWN")
        src_kind, dst_kind = entities[src][0], entities[dst][0]
        mapping = supported.get((operation, src_kind, dst_kind))
        if mapping is None:
            skipped[operation] += 1
            continue
        event_type, relation, actor_side = mapping
        parsed.append((timestamp, row_number, row, event_type, relation, actor_side))

    if not parsed:
        raise ProvenanceImportError("no supported provenance events were found")
    parsed.sort(key=lambda item: (item[0], item[1]))
    start, last = parsed[0][0], parsed[-1][0]
    source_start = min(_timestamp_ns(row["timestamp_rec"]) for row in events)
    source_end = max(_timestamp_ns(row["timestamp_rec"]) for row in events)

    entity_times: dict[str, list[datetime]] = {key: [] for key in entities}
    graph_edges: list[Edge] = []
    aggregates: list[EventAggregate] = []
    for sequence, (timestamp, _, row, event_type, relation, actor_side) in enumerate(parsed):
        src, dst = row["src_node"], row["dst_node"]
        src_kind, dst_kind = entities[src][0], entities[dst][0]
        entity_times[src].append(timestamp)
        entity_times[dst].append(timestamp)
        # Preserve the upstream source -> destination direction exactly.
        event_id = str(row["event_uuid"])
        graph_edges.append(Edge(
            _node_key(src, src_kind), _node_key(dst, dst_kind), relation,
            timestamp, Confidence.OBSERVED, event_id,
            f"PIDSMaker PROVENANCE_BENIGN; original_relation={row['operation']}",
        ))

        actor_id = src if actor_side == "src" else dst
        actor_kind = entities[actor_id][0]
        if actor_kind != "PROC":
            raise ProvenanceImportError(
                f"internal mapping error: {row['operation']} actor is not a process"
            )
        pid = _pid(actor_id)
        ppid = _pid(src) if row["operation"] == "EVENT_CLONE" else None
        target_id = dst if actor_id == src else src
        event = SecurityEvent(
            event_id=f"pidsmaker-{event_id}",
            timestamp=timestamp,
            event_type=event_type,
            pid=pid,
            ppid=ppid,
            process_name=_bounded_text(entities[actor_id][1], actor_id),
            source="external_provenance_pidsmaker",
            target=_bounded_text(entities[target_id][1], target_id),
            metadata={
                "external_dataset": "PROVENANCE_BENIGN",
                "external_entity_id": actor_id,
                "original_event_uuid": event_id,
                "original_event_row_id": row.get("_id"),
                "original_relation": row["operation"],
                "original_src_entity_id": src,
                "original_dst_entity_id": dst,
                "identity": "external_entity_id",
                "starttime": pid,
            },
        )
        aggregates.append(EventAggregate(
            event=event, first_ts=timestamp, last_ts=timestamp,
            first_seq=sequence, last_seq=sequence, _previous_ts=timestamp,
        ))

    nodes: list[ContextNodeSnapshot] = []
    for entity_id, (kind, label) in entities.items():
        times = entity_times[entity_id]
        if not times:
            continue
        first_seen, last_seen = min(times), max(times)
        if kind == "PROC":
            pid = _pid(entity_id)
            node_kind = NodeKind.PROCESS
            attrs: dict[str, Any] = {
                "pid": pid, "identity_starttime": pid, "external_entity_id": entity_id
            }
        elif kind == "FILE":
            node_kind = NodeKind.FILE
            attrs = {"external_entity_id": entity_id}
        else:
            node_kind = NodeKind.NETWORK
            attrs = {"external_entity_id": entity_id}
        nodes.append(ContextNodeSnapshot(
            _node_key(entity_id, kind), node_kind.value, label or entity_id,
            first_seen, last_seen, attrs,
        ))

    capture_end = datetime.fromtimestamp(
        int(source_end.timestamp() // stride_seconds + 1) * stride_seconds,
        timezone.utc,
    )
    snapshot = ContextGraphSnapshot(capture_end, tuple(nodes), tuple(graph_edges))
    builder = TemporalGraphBuilder(
        window_seconds=float(window_seconds), stride_seconds=float(stride_seconds)
    )
    extractor = TemporalFeatureExtractor()
    input_builder = GraphInputBuilder()
    windows, features, model_inputs = [], [], []
    ends = _window_ends(
        source_start, source_end, window_seconds=window_seconds,
        stride_seconds=stride_seconds,
    )
    for end in ends:
        begin = end - timedelta(seconds=window_seconds)
        selected = [
            item for item in aggregates
            if item.first_ts >= begin and item.last_ts < end
        ]
        window = builder.build_window(selected, snapshot, start=begin, end=end)
        windows.append(window)
        features.append(extractor.extract(window))
        model_inputs.append(input_builder.build(window))

    loaded = LoadedSession(
        session_name="external-PROVENANCE_BENIGN",
        started_at=source_start,
        ended_at=source_end,
        event_count=len(parsed),
        windows=tuple(windows),
        features=tuple(features),
        model_inputs=tuple(model_inputs),
    )
    return ExternalProvenanceImport(
        session=loaded,
        source_name="PIDSMaker PROVENANCE_BENIGN",
        source_url="https://huggingface.co/datasets/pidsmaker/datasets",
        entity_count=len(entities),
        edge_count=len(events),
        imported_edge_count=len(parsed),
        skipped_edge_count=sum(skipped.values()),
        skipped_relations=dict(sorted(skipped.items())),
        timestamp_start=start,
        timestamp_end=last,
    )
