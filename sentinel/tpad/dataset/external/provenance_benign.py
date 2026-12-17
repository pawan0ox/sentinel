"""Read-only importer for PIDSMaker PROVENANCE_BENIGN Parquet tables.

This adapter preserves upstream event direction and identifiers. It does not
assign benign labels or merge external data into reviewed local sessions.
"""
from __future__ import annotations

import hashlib
import hmac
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
    approval_applied: bool = False
    approved_event_count: int = 0
    approval_reviewer: str | None = None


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


def _source_sha256(root: Path) -> str:
    """Match scripts/pidsmaker/create_external_approval.py source hashing."""
    source_files = [root / "manifest.json"]
    for table_name in (
        "event_table", "subject_node_table", "file_node_table", "netflow_node_table"
    ):
        parts = sorted((root / table_name).glob("*.parquet"))
        if not parts:
            raise ProvenanceImportError(f"missing Parquet files for {table_name}")
        source_files.extend(parts)
    if not source_files[0].is_file():
        raise ProvenanceImportError(f"missing source manifest: {source_files[0]}")
    digest = hashlib.sha256()
    for path in sorted(source_files):
        digest.update(path.name.encode("utf-8"))
        try:
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError as exc:
            raise ProvenanceImportError(f"cannot hash source file {path}: {exc}") from exc
    return digest.hexdigest()


def _load_approved_event_ids(
    root: Path, approval_file: str | Path, source_event_ids: set[str]
) -> tuple[set[str], str]:
    """Validate a PIDSMaker human-approval sidecar against the exact source corpus."""
    path = Path(approval_file).expanduser().resolve()
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceImportError(f"cannot read approval sidecar {path}: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ProvenanceImportError("unsupported approval sidecar schema_version")
    if document.get("artifact_type") != "PIDSMaker external human approval sidecar":
        raise ProvenanceImportError("approval sidecar has an unexpected artifact_type")
    if document.get("source_dataset") != "PROVENANCE_BENIGN":
        raise ProvenanceImportError("approval sidecar is not for PROVENANCE_BENIGN")
    if document.get("source_event_count") != len(source_event_ids):
        raise ProvenanceImportError("approval sidecar source_event_count differs from Parquet")
    review = document.get("review")
    provenance = document.get("provenance")
    if not isinstance(review, dict) or review.get("decision") != "approved_benign":
        raise ProvenanceImportError("approval sidecar does not record approved_benign")
    reviewer = review.get("reviewer")
    reviewed_at = review.get("reviewed_at")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ProvenanceImportError("approval sidecar reviewer is missing")
    if not isinstance(reviewed_at, str):
        raise ProvenanceImportError("approval sidecar reviewed_at is missing")
    try:
        parsed_reviewed_at = datetime.fromisoformat(reviewed_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProvenanceImportError("approval sidecar reviewed_at is invalid") from exc
    if parsed_reviewed_at.tzinfo is None or parsed_reviewed_at.utcoffset() is None:
        raise ProvenanceImportError("approval sidecar reviewed_at must include a timezone")
    if not isinstance(provenance, dict):
        raise ProvenanceImportError("approval sidecar provenance is missing")
    expected_hash = provenance.get("source_sha256")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        raise ProvenanceImportError("approval sidecar source_sha256 is invalid")
    actual_hash = _source_sha256(root)
    if not hmac.compare_digest(expected_hash.lower(), actual_hash):
        raise ProvenanceImportError(
            "approval sidecar source_sha256 does not match the current Parquet corpus"
        )
    approved_raw = document.get("approved_benign_event_ids")
    if not isinstance(approved_raw, list) or not approved_raw:
        raise ProvenanceImportError("approval sidecar contains no approved event UUIDs")
    if any(not isinstance(item, str) or not item for item in approved_raw):
        raise ProvenanceImportError("approved_benign_event_ids must contain non-empty strings")
    if len(set(approved_raw)) != len(approved_raw):
        raise ProvenanceImportError("approval sidecar contains duplicate approved event UUIDs")
    approved = set(approved_raw)
    unknown = approved - source_event_ids
    if unknown:
        examples = sorted(unknown)[:5]
        raise ProvenanceImportError(
            f"approval sidecar contains {len(unknown)} UUIDs absent from source: {examples}"
        )

    # The companion review record is the partition audit: it proves that the
    # approval list is exactly the candidate partition, not a hand-edited
    # superset containing held, unsupported, or outside-scenario events.
    record_path = path.with_name("review-record.json")
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceImportError(
            f"cannot read companion review record {record_path}: {exc}"
        ) from exc
    if not isinstance(record, dict) or record.get("schema_version") != 1:
        raise ProvenanceImportError("unsupported companion review record schema_version")
    if record.get("artifact_type") != "PIDSMaker external human review record":
        raise ProvenanceImportError("companion review record has an unexpected artifact_type")
    if record.get("source_dataset") != "PROVENANCE_BENIGN":
        raise ProvenanceImportError("companion review record is not for PROVENANCE_BENIGN")
    if record.get("reviewer") != reviewer or record.get("reviewed_at") != reviewed_at:
        raise ProvenanceImportError("approval and review record reviewer/timestamp differ")

    counts = record.get("counts")
    if not isinstance(counts, dict) or counts.get("source_events") != len(source_event_ids):
        raise ProvenanceImportError("review record source event count differs from Parquet")
    if counts.get("approved_benign") != len(approved):
        raise ProvenanceImportError("review record approved count differs from approval sidecar")

    partition_fields = (
        ("held_event_ids", "hold_attribution_review"),
        ("unsupported_event_ids", "excluded_unsupported_by_current_importer"),
        ("outside_scenario_event_ids", "outside_scenario_unreviewed"),
    )
    partitions: list[set[str]] = []
    for field, count_field in partition_fields:
        values = record.get(field)
        if not isinstance(values, list) or any(
            not isinstance(item, str) or not item for item in values
        ):
            raise ProvenanceImportError(f"review record {field} must be a list of event UUIDs")
        if len(set(values)) != len(values):
            raise ProvenanceImportError(f"review record {field} contains duplicate UUIDs")
        partition = set(values)
        if partition - source_event_ids:
            raise ProvenanceImportError(f"review record {field} contains unknown source UUIDs")
        if counts.get(count_field) != len(partition):
            raise ProvenanceImportError(f"review record {count_field} count is inconsistent")
        partitions.append(partition)

    for index, left in enumerate(partitions):
        for right in partitions[index + 1:]:
            if left & right:
                raise ProvenanceImportError("companion review record partitions overlap")
    reviewed_elsewhere = set().union(*partitions)
    if reviewed_elsewhere & approved:
        raise ProvenanceImportError("approved UUIDs overlap held/unsupported/unreviewed partitions")
    expected_approved = source_event_ids - reviewed_elsewhere
    if approved != expected_approved:
        raise ProvenanceImportError(
            "approval UUIDs do not exactly match the candidate partition in review-record.json"
        )
    return approved, reviewer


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


def _load_provenance_benign_parquet(
    source_dir: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
    approved_event_ids: set[str] | None = None,
    approval_reviewer: str | None = None,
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
            if approved_event_ids is not None and event_id in approved_event_ids:
                raise ProvenanceImportError(
                    f"approved event {event_id} has an unsupported relation: "
                    f"{operation} {src_kind}->{dst_kind}"
                )
            if approved_event_ids is None:
                skipped[operation] += 1
            continue
        if approved_event_ids is not None and event_id not in approved_event_ids:
            continue
        event_type, relation, actor_side = mapping
        parsed.append((timestamp, row_number, row, event_type, relation, actor_side))

    if approved_event_ids is not None and len(parsed) != len(approved_event_ids):
        raise ProvenanceImportError(
            "one or more approved event UUIDs use relations unsupported by the importer"
        )
    if not parsed:
        raise ProvenanceImportError("no supported provenance events were found")
    parsed.sort(key=lambda item: (item[0], item[1]))
    start, last = parsed[0][0], parsed[-1][0]
    if approved_event_ids is None:
        # Preserve legacy exploratory-import boundaries, including skipped
        # source relations. The approved path is bounded only by approved data.
        source_start = min(_timestamp_ns(row["timestamp_rec"]) for row in events)
        source_end = max(_timestamp_ns(row["timestamp_rec"]) for row in events)
    else:
        source_start, source_end = start, last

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
        # Use the same namespaced identifier as the corresponding
        # SecurityEvent so GraphInputBuilder can match approved events to
        # their graph edges. Keep the upstream UUID separately in metadata.
        graph_edges.append(Edge(
            _node_key(src, src_kind), _node_key(dst, dst_kind), relation,
            timestamp, Confidence.OBSERVED, f"pidsmaker-{event_id}",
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
    if len(ends) > max_windows:
        raise ProvenanceImportError(
            f"import requires {len(ends)} windows, exceeding max_windows={max_windows}"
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
        approval_applied=approved_event_ids is not None,
        approved_event_count=len(parsed) if approved_event_ids is not None else 0,
        approval_reviewer=approval_reviewer,
    )


def load_provenance_benign_parquet(
    source_dir: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
) -> ExternalProvenanceImport:
    """Load the unfiltered external corpus for exploratory analysis only.

    This legacy path does not establish benign status. Use
    load_approved_provenance_benign_parquet() for approved pretraining data.
    """
    return _load_provenance_benign_parquet(
        source_dir,
        window_seconds=window_seconds,
        stride_seconds=stride_seconds,
        max_events=max_events,
        max_windows=max_windows,
    )


def load_approved_provenance_benign_parquet(
    source_dir: str | Path,
    approval_file: str | Path,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
) -> ExternalProvenanceImport:
    """Load only events explicitly approved by a verified PIDSMaker sidecar.

    The sidecar must match the current manifest and all four Parquet tables.
    Only approved UUIDs are used to construct graph edges, event aggregates,
    temporal windows, features, and model inputs. Unapproved source events do
    not affect the imported capture interval or TPAD window contents.
    """
    root = Path(source_dir).expanduser().resolve()
    if not root.is_dir():
        raise ProvenanceImportError(f"dataset directory does not exist: {root}")
    # Read and validate the event UUID set before trusting the sidecar.
    events = _read_table(root, "event_table", max_events)
    source_ids: set[str] = set()
    for index, row in enumerate(events, start=1):
        value = row.get("event_uuid")
        if value is None:
            raise ProvenanceImportError(f"event row {index} has no event_uuid")
        event_id = str(value)
        if event_id in source_ids:
            raise ProvenanceImportError(f"duplicate event_uuid: {event_id}")
        source_ids.add(event_id)
    approved_ids, reviewer = _load_approved_event_ids(root, approval_file, source_ids)
    return _load_provenance_benign_parquet(
        root,
        window_seconds=window_seconds,
        stride_seconds=stride_seconds,
        max_events=max_events,
        max_windows=max_windows,
        approved_event_ids=approved_ids,
        approval_reviewer=reviewer,
    )
