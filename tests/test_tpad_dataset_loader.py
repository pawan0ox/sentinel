import json
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.loader import SessionLoadError, load_session


START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def make_event(event_type, seconds, **kwargs):
    return SecurityEvent(
        event_type=event_type,
        timestamp=START + timedelta(seconds=seconds),
        source="loader-test",
        **kwargs,
    )


def write_session(tmp_path, events, *, duration=130, quality="complete"):
    session = tmp_path / "session-test"
    session.mkdir()
    manifest = {
        "schema_version": 1,
        "format": "sentinel-security-event-jsonl-v1",
        "review_status": "unreviewed",
        "started_at": START.isoformat(),
        "ended_at": (START + timedelta(seconds=duration)).isoformat(),
        "quality": quality,
    }
    (session / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with (session / "events.jsonl").open("w", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event.model_dump(mode="json")) + "\n")
    return session


def sample_events():
    return [
        make_event(
            EventType.PROCESS_CREATED, 1, pid=100, ppid=1, uid=1000,
            process_name="worker", target="/usr/bin/worker",
            metadata={
                "starttime": 1000, "euid": 1000, "ruid": 1000,
                "exe": "/usr/bin/worker", "cmdline": "worker",
            },
        ),
        make_event(
            EventType.FILE_MODIFIED, 5, pid=100, process_name="worker",
            target="/tmp/report", metadata={"starttime": 1000},
        ),
        make_event(
            EventType.NETWORK_CONNECTION, 65, pid=100, process_name="worker",
            target="127.0.0.1:8080", metadata={"starttime": 1000},
        ),
    ]


def test_loader_builds_full_capture_windows_and_preserves_quiet_tail(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    loaded = load_session(session)

    assert loaded.session_name == "session-test"
    assert loaded.event_count == 3
    assert loaded.window_count == 8
    assert loaded.windows[0].start == START
    assert loaded.windows[0].end == START + timedelta(seconds=60)
    assert loaded.windows[-1].end == START + timedelta(seconds=130)
    assert loaded.windows[-1].events == ()
    assert loaded.features[-1].system.as_dict()["event_count"] == 0
    quiet_mask = dict(zip(
        loaded.features[-1].system.names,
        loaded.features[-1].system.target_mask,
    ))
    assert quiet_mask["event_count"] is True
    assert quiet_mask["category_count__network"] is True
    # Quiet windows retain the point-in-time context graph; no new event
    # targets does not mean the system graph has become empty.
    quiet_input = loaded.model_inputs[-1]
    previous_input = loaded.model_inputs[-2]
    assert quiet_input.node_features
    # The same context entities and topology persist, while age/time-offset
    # features legitimately advance with the later window boundary.
    assert quiet_input.node_keys == previous_input.node_keys
    assert quiet_input.edge_index == previous_input.edge_index
    assert len(quiet_input.node_features) == len(previous_input.node_features)
    assert len(quiet_input.edge_features) == len(previous_input.edge_features)
    assert quiet_input.node_features != previous_input.node_features


def test_loader_does_not_leak_future_process_attributes_into_earlier_windows(tmp_path):
    events = sample_events() + [
        make_event(
            EventType.PROCESS_CREATED, 75, pid=100, ppid=1, uid=1000,
            process_name="worker-updated", target="/opt/worker",
            metadata={
                "starttime": 1000, "euid": 1000, "ruid": 1000,
                "exe": "/opt/worker", "cmdline": "worker --updated",
            },
        ),
    ]
    session = write_session(tmp_path, events, duration=130)
    loaded = load_session(session)

    first_process = next(
        node for node in loaded.windows[0].nodes
        if node.key == "process:100:1000"
    )
    later_process = next(
        node for node in loaded.windows[2].nodes
        if node.key == "process:100:1000"
    )

    assert first_process.label == "worker"
    assert first_process.attrs["exe"] == "/usr/bin/worker"
    assert later_process.label == "worker-updated"
    assert later_process.attrs["exe"] == "/opt/worker"


def test_loader_sorts_events_by_timestamp_before_replay(tmp_path):
    session = write_session(tmp_path, list(reversed(sample_events())), duration=130)
    loaded = load_session(session)
    assert [item.event.event_type for item in loaded.windows[0].events] == [
        EventType.PROCESS_CREATED, EventType.FILE_MODIFIED
    ]


def test_loader_rejects_incomplete_recorder_quality_by_default(tmp_path):
    session = write_session(tmp_path, sample_events(), quality="degraded")
    with pytest.raises(SessionLoadError, match="quality"):
        load_session(session)


def test_loader_can_parse_degraded_session_only_when_explicitly_allowed(tmp_path):
    session = write_session(tmp_path, sample_events(), quality="degraded")
    loaded = load_session(session, require_complete_quality=False)
    assert loaded.event_count == 3


def test_loader_rejects_duplicate_event_ids(tmp_path):
    events = sample_events()
    duplicate = events[1].model_copy(update={"event_id": events[0].event_id})
    session = write_session(tmp_path, [events[0], duplicate], duration=130)
    with pytest.raises(SessionLoadError, match="duplicate event_id"):
        load_session(session)


def test_loader_rejects_malformed_jsonl_row(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    with (session / "events.jsonl").open("a", encoding="utf-8") as stream:
        stream.write("{not-json}\n")
    with pytest.raises(SessionLoadError, match="invalid event"):
        load_session(session)


def test_loader_rejects_event_outside_capture_interval(tmp_path):
    outside = make_event(EventType.FILE_MODIFIED, 131, target="/tmp/outside")
    session = write_session(tmp_path, [outside], duration=130)
    with pytest.raises(SessionLoadError, match="outside"):
        load_session(session)


def test_loader_rejects_event_limit_instead_of_truncating(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    with pytest.raises(SessionLoadError, match="max_events"):
        load_session(session, max_events=2)


def test_loader_rejects_window_limit(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    with pytest.raises(SessionLoadError, match="max_windows"):
        load_session(session, max_windows=2)


def test_loader_does_not_modify_raw_session_files(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    before = {path.name: path.read_bytes() for path in session.iterdir()}
    load_session(session)
    after = {path.name: path.read_bytes() for path in session.iterdir()}
    assert after == before


def test_loader_can_discard_heavy_graph_windows_while_retaining_training_inputs(tmp_path):
    session = write_session(tmp_path, sample_events(), duration=130)
    full = load_session(session)
    compact = load_session(session, retain_graph_windows=False)

    assert len(full.windows) == len(compact.features) == len(compact.model_inputs) == 8
    assert compact.windows == ()
    assert compact.features == full.features
    assert compact.model_inputs == full.model_inputs
