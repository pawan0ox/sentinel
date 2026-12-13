from datetime import timedelta

import pytest

from sentinel.tpad.dataset.loader import SessionLoadError, load_session
from .test_tpad_dataset_loader import sample_events, write_session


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

    observed = [
        record.event.event_id
        for window in loaded.windows
        for record in window.events
    ]
    assert observed
    assert set(observed) == {approved_file_event.event_id}

    graph_edges = [
        edge
        for window in loaded.windows
        for edge in window.edges
    ]
    assert all(edge.event_id == approved_file_event.event_id for edge in graph_edges)
    assert not any(edge.relation == "connected_to" for edge in graph_edges)

    # The process observation is context only: it can resolve the actor of the
    # approved file event without becoming an event or graph-edge target.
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
    observed = {
        record.event.event_id
        for window in loaded.windows
        for record in window.events
    }
    assert observed == {event.event_id for event in events}
