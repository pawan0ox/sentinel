import json
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.loader import SessionLoadError, load_session

START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def sample_events():
    return [
        SecurityEvent(
            event_type=EventType.PROCESS_CREATED,
            timestamp=START + timedelta(seconds=1), source="test",
            pid=100, ppid=1, uid=1000, process_name="worker",
            target="/usr/bin/worker",
            metadata={"starttime": 1000, "euid": 1000, "ruid": 1000,
                      "exe": "/usr/bin/worker", "cmdline": "worker"},
        ),
        SecurityEvent(
            event_type=EventType.FILE_MODIFIED,
            timestamp=START + timedelta(seconds=5), source="test",
            pid=100, process_name="worker", target="/tmp/report",
            metadata={"starttime": 1000},
        ),
        SecurityEvent(
            event_type=EventType.NETWORK_CONNECTION,
            timestamp=START + timedelta(seconds=65), source="test",
            pid=100, process_name="worker", target="127.0.0.1:8080",
            metadata={"starttime": 1000},
        ),
    ]


def write_session(tmp_path, events, *, duration=130):
    session = tmp_path / "session-test"
    session.mkdir()
    (session / "manifest.json").write_text(json.dumps({
        "schema_version": 1,
        "format": "sentinel-security-event-jsonl-v1",
        "review_status": "unreviewed",
        "started_at": START.isoformat(),
        "ended_at": (START + timedelta(seconds=duration)).isoformat(),
        "quality": "complete",
    }), encoding="utf-8")
    with (session / "events.jsonl").open("w", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event.model_dump(mode="json")) + "\n")
    return session


def test_approval_aware_loader_uses_only_approved_events_as_targets(tmp_path):
    events = sample_events()
    process_event, approved_file_event, unapproved_network_event = events
    session = write_session(tmp_path, events, duration=130)
    loaded = load_session(
        session,
        approved_event_ids={approved_file_event.event_id},
        context_event_ids={process_event.event_id},
        quarantined_event_ids={unapproved_network_event.event_id},
    )
    observed = [record.event.event_id for window in loaded.windows for record in window.events]
    assert observed
    assert set(observed) == {approved_file_event.event_id}
    graph_edges = [edge for window in loaded.windows for edge in window.edges]
    # Context-only process observations may contribute graph structure, but
    # only approved events appear in window.events and become TPAD targets.
    allowed_graph_event_ids = {approved_file_event.event_id, process_event.event_id}
    assert graph_edges
    assert {edge.event_id for edge in graph_edges}.issubset(allowed_graph_event_ids)
    assert any(edge.event_id == process_event.event_id for edge in graph_edges)
    assert not any(edge.relation == "connected_to" for edge in graph_edges)
    first = loaded.windows[0]
    assert any(node.key == "process:100:1000" for node in first.nodes)
    assert all(record.event.event_id != process_event.event_id for record in first.events)
    assert all(record.event.event_id != unapproved_network_event.event_id for record in first.events)


def test_approval_aware_loader_rejects_overlapping_approval_and_quarantine(tmp_path):
    events = sample_events()
    session = write_session(tmp_path, events, duration=130)
    with pytest.raises(SessionLoadError, match="quarantined IDs"):
        load_session(
            session,
            approved_event_ids={events[1].event_id},
            context_event_ids=set(),
            quarantined_event_ids={events[1].event_id},
        )


def test_approval_aware_loader_rejects_unknown_approval_ids(tmp_path):
    events = sample_events()
    session = write_session(tmp_path, events, duration=130)
    with pytest.raises(SessionLoadError, match="absent from source"):
        load_session(
            session,
            approved_event_ids={"not-in-source"},
            context_event_ids=set(),
            quarantined_event_ids=set(),
        )


def test_default_loader_behavior_remains_unchanged(tmp_path):
    events = sample_events()
    session = write_session(tmp_path, events, duration=130)
    loaded = load_session(session)
    observed = {record.event.event_id for window in loaded.windows for record in window.events}
    assert observed == {event.event_id for event in events}
