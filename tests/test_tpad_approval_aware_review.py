import hashlib
import json
from datetime import datetime, timedelta, timezone

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.review import (
    BENIGN_CANDIDATE,
    MANUAL_REVIEW,
    load_event_review_selection,
)


def test_event_review_selection_separates_approved_context_and_unreviewed(tmp_path):
    session_name = "review-selection-session"
    session = tmp_path / session_name
    sidecar = tmp_path / "review"
    session.mkdir()
    sidecar.mkdir()
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)

    approved = SecurityEvent(
        event_type=EventType.FILE_MODIFIED,
        timestamp=start + timedelta(seconds=65),
        source="test",
        pid=100,
        process_name="worker",
        target="/home/alchemist/sentinel-tpad-lab/benign-generator/run123-output.txt",
        metadata={"starttime": 1000},
    )
    process = SecurityEvent(
        event_type=EventType.PROCESS_CREATED,
        timestamp=start + timedelta(seconds=60),
        source="test",
        pid=100,
        ppid=1,
        uid=1000,
        process_name="worker",
        target="/usr/bin/worker",
        metadata={"starttime": 1000, "euid": 1000, "ruid": 1000},
    )
    unrelated = SecurityEvent(
        event_type=EventType.NETWORK_CONNECTION,
        timestamp=start + timedelta(seconds=70),
        source="test",
        pid=100,
        process_name="worker",
        target="127.0.0.1:8080",
        metadata={"starttime": 1000, "attribution": "observed"},
    )
    events = [process, approved, unrelated]
    raw = "".join(json.dumps(event.model_dump(mode="json")) + "\n" for event in events).encode()
    (session / "events.jsonl").write_bytes(raw)
    manifest = {
        "format": "sentinel-security-event-jsonl-v1",
        "quality": "complete",
        "started_at": start.isoformat(),
        "ended_at": (start + timedelta(seconds=130)).isoformat(),
    }
    (session / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    statuses = [MANUAL_REVIEW, BENIGN_CANDIDATE, MANUAL_REVIEW]
    decision_rows = [
        {
            "session_name": session_name,
            "line_number": index,
            "event_id": event.event_id,
            "status": status,
            "reasons": ["test"],
            "approved_benign": False,
        }
        for index, (event, status) in enumerate(zip(events, statuses), 1)
    ]
    decision_bytes = "".join(json.dumps(row, sort_keys=True) + "\n" for row in decision_rows).encode()
    (sidecar / f"{session_name}-decisions.jsonl").write_bytes(decision_bytes)
    (sidecar / "review-summary.json").write_text(json.dumps({
        "sessions": [{
            "session_name": session_name,
            "events": len(events),
            "source_events_sha256": hashlib.sha256(raw).hexdigest(),
            "decision_sidecar_sha256": hashlib.sha256(decision_bytes).hexdigest(),
        }]
    }), encoding="utf-8")
    (sidecar / "approvals.json").write_text(json.dumps({
        "schema_version": 1,
        "sessions": {
            session_name: {
                "reviewer": "test-reviewer",
                "reviewed_at": "2026-12-02T00:00:00+00:00",
                "approved_benign_event_ids": [approved.event_id],
            }
        },
    }), encoding="utf-8")

    selection = load_event_review_selection(str(session), str(sidecar))
    assert selection.approved_event_ids == {approved.event_id}
    assert selection.context_event_ids == {process.event_id}
    assert selection.quarantined_event_ids == frozenset()
    assert unrelated.event_id not in selection.approved_event_ids
    assert unrelated.event_id not in selection.context_event_ids
