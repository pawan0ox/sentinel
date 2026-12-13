"""Focused, fast tests for the streaming TPAD dataset analyzer."""
import json
from datetime import datetime, timedelta, timezone

from sentinel.tpad.dataset.analyze import analyze_paths, analyze_session, discover_sessions


def _write_session(root, events, *, quality="complete", collection=None, usef=None):
    root.mkdir(parents=True)
    (root / "events.jsonl").write_text(
        "".join(json.dumps(item) + "\n" for item in events), encoding="utf-8"
    )
    manifest = {
        "review_status": "unreviewed",
        "quality": quality,
        "started_at": "2026-01-01T00:00:00+00:00",
        "ended_at": "2026-01-01T00:02:00+00:00",
        "collection": collection or {},
        "stats": {"enqueued": len(events), "written": len(events), "queue_dropped": 0},
        "upstream_usef": {"end": usef or {
            "published": len(events), "dispatched": len(events), "dropped": 0,
            "dropped_incoming": 0, "evicted": 0, "pending": 0,
            "fanout": {"complete": len(events), "partial": 0, "failed": 0},
            "subscribers": [{"name": "recorder", "delivered": len(events), "errors": 0}],
        }},
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def _event(index, kind="process.created", *, pid=123, source="procfs"):
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=index * 10)
    return {
        "event_id": f"event-{index}", "timestamp": stamp.isoformat(),
        "event_type": kind, "pid": pid, "source": source, "metadata": {},
    }


def test_analyzer_summarizes_events_attribution_and_windows(tmp_path):
    session = tmp_path / "session"
    events = [
        _event(0), _event(1, "file.created", pid=None, source="file"),
        _event(2, "network.connection"), _event(3, "process.observed"),
        _event(4, "file.modified", pid=None, source="synthetic_ingress"),
        _event(5, "process.exited"),
    ]
    _write_session(session, events)
    report = analyze_session(session)
    assert report["events"]["total"] == 6
    assert report["events"]["synthetic"] == 1
    assert report["attribution"]["file"]["pid_rate"] == 0.0
    assert report["attribution"]["network"]["pid_rate"] == 1.0
    assert report["windows"]["candidate_windows"] == 0  # 50s span
    assert any("shorter than one" in warning for warning in report["warnings"])


def test_analyzer_counts_sliding_windows_and_duplicates(tmp_path):
    session = tmp_path / "session"
    events = [_event(i) for i in range(13)]
    events.append(dict(events[0]))
    _write_session(session, events)
    report = analyze_session(session)
    assert report["events"]["duplicate_event_ids"] == 1
    assert report["windows"]["candidate_windows"] == 7
    assert report["windows"]["populated_windows"] == 7


def test_analyzer_reports_loss_and_malformed_rows(tmp_path):
    session = tmp_path / "session"
    session.mkdir()
    (session / "events.jsonl").write_text('{bad json}\n' + json.dumps(_event(0)) + '\n')
    _write_session_manifest = {
        "quality": "degraded", "review_status": "unreviewed",
        "stats": {"queue_dropped": 1},
        "upstream_usef": {"end": {"dropped": 2, "dropped_incoming": 0, "evicted": 0,
            "fanout": {}, "subscribers": [{"errors": 1}]}},
    }
    (session / "manifest.json").write_text(json.dumps(_write_session_manifest))
    report = analyze_session(session)
    assert report["events"]["malformed_rows"] == 1
    assert report["usef"]["dropped"] == 2
    assert report["usef"]["subscriber_errors"] == 1
    assert any("malformed" in warning for warning in report["warnings"])
    assert any("USEF" in warning for warning in report["warnings"])


def test_discover_sessions_accepts_root_and_explicit_manifest(tmp_path):
    first = tmp_path / "root" / "one"
    second = tmp_path / "root" / "two"
    _write_session(first, [_event(0)])
    _write_session(second, [_event(0)])
    assert discover_sessions([tmp_path / "root"]) == [first.resolve(), second.resolve()]
    assert discover_sessions([first / "manifest.json"]) == [first.resolve()]


def test_aggregate_flags_single_day_and_never_approves_training(tmp_path):
    root = tmp_path / "root"
    session = root / "one"
    _write_session(session, [_event(0)], collection={
        "risk_category": "acceptable", "training_partition": "benign_candidate_pending_review",
        "training_eligible": False,
    })
    report = analyze_paths([root])
    assert report["session_count"] == 1
    assert report["chronological_split_suitable"] is False
    assert "human review" in report["training_gate"]
    assert report["sessions"][0]["collection"]["training_eligible"] is False
