"""Import PIDSMaker PROVENANCE_BENIGN TSV provenance into TPAD model inputs.

The adapter is separate from reviewed local sessions, preserves source
identifiers and timestamps, and never assigns benign labels.
"""
from __future__ import annotations

import csv
import hashlib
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
from ..loader import LoadedSession


class ProvenanceImportError(ValueError):
    """Raised when an external provenance corpus cannot be imported safely."""


@dataclass(frozen=True, slots=True)
class ExternalProvenanceImport:
    """TPAD-ready session plus explicit import accounting and source metadata."""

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


# The upstream audit parser emits DARPA-TC event names. EVENT_EXECUTE is
# represented as process -> executable-file "accessed"; the original relation
# remains in SecurityEvent.metadata. EVENT_OPEN (ptrace) is intentionally
# skipped because Sentinel has no equivalent relation.
_RELATIONS = {
    "EVENT_READ": ("accessed", EventType.FILE_ACCESSED, "PROC", "FILE"),
    "EVENT_WRITE": ("modified", EventType.FILE_MODIFIED, "PROC", "FILE"),
    "EVENT_CLONE": ("spawned", EventType.PROCESS_CREATED, "PROC", "PROC"),
    "EVENT_EXECUTE": ("accessed", EventType.FILE_ACCESSED, "FILE", "PROC"),
    "EVENT_SENDTO": ("connected_to", EventType.NETWORK_CONNECTION, "PROC", "SOCK"),
    "EVENT_SENDMSG": ("connected_to", EventType.NETWORK_CONNECTION, "PROC", "SOCK"),
    "EVENT_RECVFROM": ("connected_to", EventType.NETWORK_CONNECTION, "SOCK", "PROC"),
    "EVENT_RECVMSG": ("connected_to", EventType.NETWORK_CONNECTION, "SOCK", "PROC"),
}


def _read_tsv(path: Path, columns: int) -> list[list[str]]:
    if not path.is_file():
        raise ProvenanceImportError(f"missing required source file: {path}")
    rows: list[list[str]] = []
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.reader(stream, delimiter="\\t")
            header = next(reader, None)
            if header is None:
                raise ProvenanceImportError(f"empty TSV file: {path}")
            for line, row in enumerate(reader, start=2):
                if len(row) < columns:
                    raise ProvenanceImportError(
                        f"{path.name}:{line}: expected at least {columns} columns"
                    )
                rows.append(row)
    except OSError as exc:
        raise ProvenanceImportError(f"cannot read {path}: {exc}") from exc
    return rows


def _kind(value: str) -> NodeKind:
    mapping = {"PROC": NodeKind.PROCESS, "FILE": NodeKind.FILE, "SOCK": NodeKind.NETWORK}
    try:
        return mapping[value]
    except KeyError as exc:
        raise ProvenanceImportError(f"unsupported entity type: {value}") from exc


def _process_identity(entity_id: str) -> tuple[int, str]:
    try:
        pid = int(entity_id.rsplit("_", 1)[1])
    except (IndexError, ValueError) as exc:
        raise ProvenanceImportError(f"invalid process entity id: {entity_id}") from exc
    if pid < 0:
        raise ProvenanceImportError(f"negative process entity id: {entity_id}")
    return pid, f"process:{pid}:{pid}"


def _stable_event_id(line_number: int, row: list[str]) -> str:
    raw = "\\0".join(("PROVENANCE_BENIGN", str(line_number), *row)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def load_provenance_benign_tsv(
    source_dir: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_edges: int = 2_000_000,
) -> ExternalProvenanceImport:
    """Build native TPAD graph windows from upstream entities.tsv and edges.tsv.

    The output can be passed to build_sequence_samples and the existing TPAD
    training engine. It is not eligible for reviewed local benign splits:
    upstream data has no ground-truth labels and its workload suite includes
    attack-like commands.
    """
    root = Path(source_dir).expanduser().resolve()
    if window_seconds <= 0 or stride_seconds <= 0 or window_seconds < stride_seconds:
        raise ValueError("require window_seconds >= stride_seconds > 0")
    if window_seconds % stride_seconds:
        raise ValueError("window_seconds must be a multiple of stride_seconds")

    entity_rows = _read_tsv(root / "entities.tsv", 3)
    edge_rows = _read_tsv(root / "edges.tsv", 4)
    if len(edge_rows) > max_edges:
        raise ProvenanceImportError(f"edge count exceeds max_edges={max_edges}")

    entities: dict[str, tuple[str, str]] = {}
    for row in entity_rows:
        entity_id, entity_type, label = row[0], row[1], row[2]
        if entity_id in entities:
            raise ProvenanceImportError(f"duplicate entity id: {entity_id}")
        _kind(entity_type)
        if entity_type == "PROC":
            _process_identity(entity_id)
        entities[entity_id] = (entity_type, label)

    parsed: list[tuple[int, str, str, str, datetime, str]] = []
    skipped: dict[str, int] = {}
    for line_number, row in enumerate(edge_rows, start=2):
        src, relation, dst, raw_ts = row[0], row[1], row[2], row[3]
        if src not in entities or dst not in entities:
            raise ProvenanceImportError(
                f"edges.tsv:{line_number}: edge references an unknown entity"
            )
        try:
            timestamp = datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
        except (ValueError, OverflowError, OSError) as exc:
            raise ProvenanceImportError(
                f"edges.tsv:{line_number}: invalid Unix timestamp {raw_ts!r}"
            ) from exc

        if relation == "EVENT_CONNECT":
            if {entities[src][0], entities[dst][0]} != {"PROC", "SOCK"}:
                skipped[relation] = skipped.get(relation, 0) + 1
                continue
        elif relation not in _RELATIONS:
            skipped[relation] = skipped.get(relation, 0) + 1
            continue
        else:
            _, _, expected_src, expected_dst = _RELATIONS[relation]
            if (entities[src][0], entities[dst][0]) != (expected_src, expected_dst):
                skipped[relation] = skipped.get(relation, 0) + 1
                continue
        parsed.append((line_number, src, relation, dst, timestamp,
                       _stable_event_id(line_number, row)))

    if not parsed:
        raise ProvenanceImportError("no supported provenance edges were found")
    parsed.sort(key=lambda item: (item[4], item[0]))
    start, last = parsed[0][4], parsed[-1][4]
    end_epoch = (int(last.timestamp() // stride_seconds) + 1) * stride_seconds
    end = datetime.fromtimestamp(end_epoch, tz=timezone.utc)
    import math
    first_end_epoch = math.ceil((start.timestamp() + window_seconds) / stride_seconds) * stride_seconds
    if first_end_epoch + stride_seconds > end.timestamp():
        raise ProvenanceImportError(
            "corpus is shorter than two adjacent TPAD windows; cannot build a sequence sample"
        )

    entity_times: dict[str, list[datetime]] = {key: [] for key in entities}
    graph_edges: list[Edge] = []
    aggregates: list[EventAggregate] = []

    for sequence, (line, src, relation, dst, timestamp, event_id) in enumerate(parsed):
        entity_times[src].append(timestamp)
        entity_times[dst].append(timestamp)
        src_type, dst_type = entities[src][0], entities[dst][0]

        if relation == "EVENT_CONNECT":
            process_entity = src if src_type == "PROC" else dst
            socket_entity = dst if src_type == "PROC" else src
            graph_src, graph_dst, graph_relation = process_entity, socket_entity, "connected_to"
            event_type = EventType.NETWORK_CONNECTION
        elif relation == "EVENT_EXECUTE":
            # Upstream edge direction is executable FILE -> process PROC.
            graph_src, graph_dst, graph_relation = dst, src, "accessed"
            event_type = EventType.FILE_ACCESSED
            process_entity = dst
        else:
            graph_src, graph_dst = src, dst
            graph_relation, event_type, _, _ = _RELATIONS[relation]
            process_entity = (dst if relation == "EVENT_CLONE" else src) if src_type == "PROC" else dst if dst_type == "PROC" else None

        def node_key(entity_id: str) -> str:
            entity_type = entities[entity_id][0]
            if entity_type == "PROC":
                return _process_identity(entity_id)[1]
            return f"{entity_type.lower()}:{entity_id}"

        graph_edges.append(Edge(
            node_key(graph_src), node_key(graph_dst), graph_relation, timestamp,
            Confidence.OBSERVED, event_id,
            f"external audit provenance; original_relation={relation}",
        ))

        pid = _process_identity(process_entity)[0] if process_entity else None
        ppid = None
        if relation == "EVENT_CLONE":
            ppid = _process_identity(src)[0]
            pid = _process_identity(dst)[0]
        target_entity = dst if dst_type != "PROC" else src
        if relation == "EVENT_EXECUTE":
            target_entity = src
        event = SecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            event_type=event_type,
            pid=pid,
            ppid=ppid,
            process_name=entities[process_entity][1] if process_entity else None,
            source="external_provenance_benign",
            target=entities[target_entity][1],
            metadata={
                "external_dataset": "PROVENANCE_BENIGN",
                "external_entity_id": process_entity,
                "original_relation": relation,
                "original_src_entity_id": src,
                "original_dst_entity_id": dst,
                "identity": "external_entity_id",
                "starttime": pid if pid is not None else None,
            },
        )
        aggregates.append(EventAggregate(
            event=event, first_ts=timestamp, last_ts=timestamp,
            first_seq=sequence, last_seq=sequence, _previous_ts=timestamp,
        ))

    nodes: list[ContextNodeSnapshot] = []
    for entity_id, (entity_type, label) in entities.items():
        times = entity_times[entity_id]
        if not times:
            continue
        first_seen, last_seen = min(times), max(times)
        kind = _kind(entity_type)
        if kind is NodeKind.PROCESS:
            pid, key = _process_identity(entity_id)
            attrs: dict[str, Any] = {
                "pid": pid, "identity_starttime": pid, "external_entity_id": entity_id
            }
        else:
            key = f"{entity_type.lower()}:{entity_id}"
            attrs = {"external_entity_id": entity_id}
        nodes.append(ContextNodeSnapshot(
            key, kind.value, label or entity_id, first_seen, last_seen, attrs
        ))

    snapshot = ContextGraphSnapshot(end, tuple(nodes), tuple(graph_edges))
    builder = TemporalGraphBuilder(
        window_seconds=float(window_seconds), stride_seconds=float(stride_seconds)
    )
    extractor = TemporalFeatureExtractor()
    input_builder = GraphInputBuilder()
    windows, features, model_inputs = [], [], []
    window_end = datetime.fromtimestamp(first_end_epoch, tz=timezone.utc)
    while window_end + timedelta(seconds=stride_seconds) <= end:
        window_start = window_end - timedelta(seconds=window_seconds)
        selected = [
            item for item in aggregates
            if item.first_ts >= window_start and item.last_ts < window_end
        ]
        window = builder.build_window(selected, snapshot, start=window_start, end=window_end)
        windows.append(window)
        features.append(extractor.extract(window))
        model_inputs.append(input_builder.build(window))
        window_end += timedelta(seconds=stride_seconds)

    loaded = LoadedSession(
        session_name="external-PROVENANCE_BENIGN",
        started_at=start,
        ended_at=end,
        event_count=len(aggregates),
        windows=tuple(windows),
        features=tuple(features),
        model_inputs=tuple(model_inputs),
    )
    return ExternalProvenanceImport(
        session=loaded,
        source_name="PIDSMaker PROVENANCE_BENIGN",
        source_url="https://github.com/ubc-provenance/PIDSMaker",
        entity_count=len(entities),
        edge_count=len(edge_rows),
        imported_edge_count=len(parsed),
        skipped_edge_count=sum(skipped.values()),
        skipped_relations=skipped,
        timestamp_start=start,
        timestamp_end=last,
    )
