from sentinel.tpad.dataset.review import (
    ATTRIBUTION_REVIEW,
    BENIGN_CANDIDATE,
    QUARANTINED,
    affected_epoch_aligned_windows,
    classify_event_for_review,
)


def _context():
    return {
        "collection": {
            "risk_category": "acceptable",
            "training_partition": "benign_candidate_pending_review",
            "training_eligible": False,
            "review_status": "unreviewed",
            "run_id": "run123",
            "started_at": "2026-12-08T06:25:12+00:00",
            "ended_at": "2026-12-08T12:25:12+00:00",
            "synthetic_ingress": {"enabled": False},
            "scenario_runs": [{"status": "completed", "error": None}],
        }
    }


def test_generator_file_is_candidate_not_approved():
    event = {
        "event_id": "1",
        "event_type": "file.created",
        "timestamp": "2026-12-08T06:25:13+00:00",
        "target": (
            "/home/alchemist/sentinel-tpad-lab/benign-generator/"
            "tpad-lab-run123-a.txt"
        ),
    }
    decision = classify_event_for_review(event, session_context=_context())
    assert decision.status == BENIGN_CANDIDATE
    assert decision.approved_benign is False


def test_sd_close_is_quarantined():
    event = {
        "event_id": "2",
        "event_type": "process.created",
        "process_name": "(sd-close)",
    }
    decision = classify_event_for_review(event, session_context={})
    assert decision.status == QUARANTINED
    assert decision.approved_benign is False


def test_unattributed_network_is_held():
    event = {
        "event_id": "3",
        "event_type": "network.connection",
        "pid": None,
        "metadata": {"attribution": "unresolved"},
    }
    decision = classify_event_for_review(event, session_context={})
    assert decision.status == ATTRIBUTION_REVIEW


def test_nonmatching_file_is_not_candidate():
    event = {
        "event_id": "4",
        "event_type": "file.modified",
        "timestamp": "2026-12-08T06:25:13+00:00",
        "target": "/etc/hosts",
    }
    decision = classify_event_for_review(event, session_context=_context())
    assert decision.status != BENIGN_CANDIDATE


def test_quarantine_windows_match_loader_epoch_alignment():
    windows = affected_epoch_aligned_windows(
        "2026-12-07T05:43:57.444860+00:00",
        "2026-12-07T12:44:00.322373+00:00",
        "2026-12-07T05:44:23.111695+00:00",
        "2026-12-07T05:44:23.649839+00:00",
    )
    assert [row["end"] for row in windows] == [
        "2026-12-07T05:45:00+00:00",
        "2026-12-07T05:45:10+00:00",
        "2026-12-07T05:45:20+00:00",
    ]


def test_fully_captured_quiet_windows_are_eligible_but_unreviewed_activity_is_not(tmp_path):
    import hashlib
    import json
    from pathlib import Path

    from sentinel.tpad.dataset.review import load_review_window_selection

    session_name = "empty-window-session"
    session = tmp_path / session_name
    sidecar = tmp_path / "review-sidecar"
    session.mkdir()
    sidecar.mkdir()

    started = "2026-12-01T00:00:00+00:00"
    ended = "2026-12-01T00:02:10+00:00"
    (session / "manifest.json").write_text(
        json.dumps({
            "format": "sentinel-security-event-jsonl-v1",
            "quality": "complete",
            "started_at": started,
            "ended_at": ended,
        }),
        encoding="utf-8",
    )

    # This unreviewed event appears in some overlapping windows. Truly quiet
    # windows remain valid negative observations; windows containing this
    # event must remain excluded.
    event = {
        "event_id": "event-1",
        "event_type": "process.created",
        "timestamp": "2026-12-01T00:01:05+00:00",
    }
    raw_events = (json.dumps(event) + "\n").encode()
    events_path = session / "events.jsonl"
    events_path.write_bytes(raw_events)

    decision = {
        "session_name": session_name,
        "line_number": 1,
        "event_id": "event-1",
        "status": "manual_review_required",
        "reasons": ["test_event_requires_review"],
        "approved_benign": False,
    }
    decision_bytes = (json.dumps(decision) + "\n").encode()
    (sidecar / f"{session_name}-decisions.jsonl").write_bytes(decision_bytes)
    (sidecar / "review-summary.json").write_text(
        json.dumps({
            "sessions": [{
                "session_name": session_name,
                "events": 1,
                "source_events_sha256": hashlib.sha256(raw_events).hexdigest(),
                "decision_sidecar_sha256": hashlib.sha256(decision_bytes).hexdigest(),
            }]
        }),
        encoding="utf-8",
    )

    selection = load_review_window_selection(
        str(session),
        str(sidecar),
        window_seconds=60,
        stride_seconds=10,
    )

    assert selection.approved_event_count == 0
    assert selection.unapproved_event_count == 1
    assert selection.approved_window_indices == (0, 7)
    assert selection.excluded_window_indices == (1, 2, 3, 4, 5, 6)



def test_approvals_reject_events_outside_benign_candidate_status(tmp_path):
    import hashlib
    import json
    import pytest

    from sentinel.tpad.dataset.review import (
        ATTRIBUTION_REVIEW,
        MANUAL_REVIEW,
        QUARANTINED,
        load_review_window_selection,
    )

    statuses = (MANUAL_REVIEW, ATTRIBUTION_REVIEW, QUARANTINED)
    for status in statuses:
        session_name = f"rejected-{status}"
        session = tmp_path / session_name
        sidecar = tmp_path / f"sidecar-{status}"
        session.mkdir()
        sidecar.mkdir()

        started = "2026-12-01T00:00:00+00:00"
        ended = "2026-12-01T00:02:10+00:00"
        (session / "manifest.json").write_text(
            json.dumps({
                "format": "sentinel-security-event-jsonl-v1",
                "quality": "complete",
                "started_at": started,
                "ended_at": ended,
            }),
            encoding="utf-8",
        )
        event = {
            "event_id": "event-1",
            "event_type": "process.created",
            "timestamp": "2026-12-01T00:01:05+00:00",
        }
        raw_events = (json.dumps(event) + "\n").encode()
        (session / "events.jsonl").write_bytes(raw_events)

        decision = {
            "session_name": session_name,
            "line_number": 1,
            "event_id": "event-1",
            "status": status,
            "reasons": ["test_ineligible_status"],
            "approved_benign": False,
        }
        decision_bytes = (json.dumps(decision) + "\n").encode()
        (sidecar / f"{session_name}-decisions.jsonl").write_bytes(decision_bytes)
        (sidecar / "review-summary.json").write_text(
            json.dumps({
                "sessions": [{
                    "session_name": session_name,
                    "events": 1,
                    "source_events_sha256": hashlib.sha256(raw_events).hexdigest(),
                    "decision_sidecar_sha256": hashlib.sha256(decision_bytes).hexdigest(),
                }]
            }),
            encoding="utf-8",
        )
        (sidecar / "approvals.json").write_text(
            json.dumps({
                "schema_version": 1,
                "sessions": {
                    session_name: {
                        "reviewer": "test-reviewer",
                        "reviewed_at": "2026-12-09T00:00:00+00:00",
                        "approved_benign_event_ids": ["event-1"],
                    }
                },
            }),
            encoding="utf-8",
        )

        with pytest.raises(ValueError, match="not classified as"):
            load_review_window_selection(
                str(session),
                str(sidecar),
                window_seconds=60,
                stride_seconds=10,
            )


def test_inode_attributed_network_events_are_context_only():
    from sentinel.schema import EventType, SecurityEvent
    from sentinel.tpad.dataset.review import _is_context_event

    attributed = SecurityEvent(event_type=EventType.NETWORK_CONNECTION, pid=4321,
                               source="network", target="203.0.113.10:443", metadata={"attribution": "fd_inode"})
    unresolved = SecurityEvent(event_type=EventType.NETWORK_CONNECTION, pid=None,
                               source="network", target="203.0.113.10:443", metadata={"attribution": "unresolved"})
    weak = SecurityEvent(event_type=EventType.NETWORK_CONNECTION, pid=4321,
                         source="network", target="203.0.113.10:443", metadata={"attribution": "none"})
    process = SecurityEvent(event_type=EventType.PROCESS_CREATED, pid=4321, source="process", target="/usr/bin/curl")

    assert _is_context_event(attributed)
    assert not _is_context_event(unresolved)
    assert not _is_context_event(weak)
    assert _is_context_event(process)
