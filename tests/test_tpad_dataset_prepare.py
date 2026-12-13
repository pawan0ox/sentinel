"""Fast tests for TPAD dataset preparation gates and chronological splitting."""
import json
from datetime import datetime, timedelta, timezone

from sentinel.tpad.dataset.prepare import prepare_dataset


def _session(root, name, day, *, risk="acceptable", partition="benign_candidate_pending_review",
             synthetic=0, quality="complete"):
    path = root / name
    path.mkdir(parents=True)
    stamp = datetime(2026, 1, day, tzinfo=timezone.utc)
    events = []
    for index in range(8):
        events.append({
            "event_id": f"{name}-{index}",
            "timestamp": (stamp + timedelta(seconds=index * 10)).isoformat(),
            "event_type": "file.modified" if index % 2 else "process.created",
            "pid": 100 + index, "source": "procfs", "metadata": {},
        })
    for index in range(synthetic):
        events.append({
            "event_id": f"{name}-synthetic-{index}",
            "timestamp": (stamp + timedelta(seconds=90 + index)).isoformat(),
            "event_type": "file.modified", "pid": 100, "source": "synthetic_ingress",
            "metadata": {"synthetic": True},
        })
    (path / "events.jsonl").write_text(
        "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
    )
    manifest = {
        "review_status": "unreviewed", "quality": quality,
        "started_at": stamp.isoformat(), "ended_at": (stamp + timedelta(minutes=2)).isoformat(),
        "collection": {"risk_category": risk, "training_partition": partition,
                       "training_eligible": False},
        "stats": {"enqueued": len(events), "written": len(events), "queue_dropped": 0,
                  "invalid_events": 0, "write_errors": 0, "shutdown_discarded": 0},
        "upstream_usef": {"end": {
            "published": len(events), "dispatched": len(events), "dropped": 0,
            "dropped_incoming": 0, "evicted": 0, "pending": 0,
            "fanout": {"complete": len(events), "partial": 0, "failed": 0},
            "subscribers": [{"name": "recorder", "delivered": len(events), "errors": 0}],
        }},
    }
    (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return path


def _approve(reviews, session):
    reviews.mkdir(parents=True, exist_ok=True)
    (reviews / f"{session.name}.json").write_text(json.dumps({
        "session": session.name, "decision": "approved_benign", "reviewer": "reviewer",
        "reviewed_at": "2026-01-05T12:00:00Z", "notes": "Reviewed as routine benign activity.",
    }), encoding="utf-8")


def test_unreviewed_sessions_are_never_eligible(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    session = _session(root, "s1", 1)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["approved_benign_session_count"] == 0
    assert report["sessions"][0]["eligible"] is False
    assert "no external human-review record" in report["sessions"][0]["exclusion_reasons"]


def test_only_explicitly_reviewed_acceptable_sessions_are_eligible(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    benign = _session(root, "benign", 1)
    suspicious = _session(root, "evaluation", 2, risk="high", partition="evaluation_only")
    _approve(reviews, benign)
    _approve(reviews, suspicious)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["approved_benign_session_count"] == 1
    assert report["sessions"][0]["eligible"] is True
    assert report["sessions"][1]["eligible"] is False
    assert "collection risk category is not acceptable" in report["sessions"][1]["exclusion_reasons"]


def test_three_approved_days_create_chronological_day_level_splits(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    for day in (1, 2, 3, 4, 5):
        session = _session(root, f"day{day}", day)
        _approve(reviews, session)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["training_ready"] is True
    assert report["split_day_counts"] == {"train": 3, "validation": 1, "test": 1}
    assert {row["split"] for row in report["sessions"]} == {"train", "validation", "test"}


def test_fewer_than_three_approved_days_does_not_assign_splits(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    for day in (1, 2):
        session = _session(root, f"day{day}", day)
        _approve(reviews, session)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["chronological_split_ready"] is False
    assert report["training_ready"] is False
    assert all(row["split"] is None for row in report["sessions"])


def test_lossy_sessions_are_excluded_even_when_reviewed(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    session = _session(root, "lossy", 1)
    manifest_path = session / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["stats"]["queue_dropped"] = 1
    manifest_path.write_text(json.dumps(manifest))
    _approve(reviews, session)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["approved_benign_session_count"] == 0
    assert "recorder queue_dropped is non-zero" in report["sessions"][0]["exclusion_reasons"]


def test_synthetic_rows_are_flagged_for_future_loader_exclusion(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    session = _session(root, "synthetic", 1, synthetic=2)
    _approve(reviews, session)
    report = prepare_dataset([root], review_directory=reviews)
    row = report["sessions"][0]
    assert row["eligible"] is True
    assert row["synthetic_event_count"] == 2
    assert "Synthetic-ingress rows" in row["note"]


def test_missing_fanout_counters_fail_closed_even_when_reviewed(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"
    session = _session(root, "missing-fanout", 1)
    manifest_path = session / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["upstream_usef"]["end"]["fanout"] = {}
    manifest_path.write_text(json.dumps(manifest))
    _approve(reviews, session)
    report = prepare_dataset([root], review_directory=reviews)
    assert report["approved_benign_session_count"] == 0
    assert "USEF fanout completion counters are unavailable" in report["sessions"][0]["exclusion_reasons"]


def test_report_cannot_be_written_inside_raw_session(tmp_path):
    import pytest

    root, reviews = tmp_path / "data", tmp_path / "reviews"
    session = _session(root, "session", 1)
    with pytest.raises(ValueError, match="inside a raw session"):
        prepare_dataset([root], review_directory=reviews, output=session / "preparation.json")



def test_verified_external_generator_label_can_be_associated_without_editing_session(tmp_path):
    root, reviews, labels, logs = (tmp_path / name for name in ("data", "reviews", "labels", "logs"))
    session = _session(root, "external-session", 1)
    manifest_path = tmp_path / "generator.manifest.json"
    log_path = logs / "generator.jsonl"
    labels.mkdir()
    logs.mkdir()
    start = "2026-01-01T00:00:10+00:00"
    end = "2026-01-01T06:00:10+00:00"
    generator = {
        "run_id": "0123456789", "profile": "background", "risk_category": "acceptable",
        "training_partition": "benign_candidate_pending_review", "training_eligible": False,
        "review_status": "unreviewed", "label_source": "synthetic_scenario_design",
        "started_at": start, "ended_at": end, "synthetic_ingress": {"enabled": False},
    }
    manifest_path.write_text(json.dumps(generator), encoding="utf-8")
    log_path.write_text("\n".join(json.dumps(row) for row in (
        {"action": "session_started", "run_id": "0123456789", "profile": "background",
         "risk_category": "acceptable", "timestamp": start},
        {"action": "session_finished", "run_id": "0123456789", "ended_at": end},
    )) + "\n", encoding="utf-8")
    raw_manifest_path = session / "manifest.json"
    raw_manifest = json.loads(raw_manifest_path.read_text())
    raw_manifest["started_at"] = "2026-01-01T00:00:00+00:00"
    raw_manifest["ended_at"] = "2026-01-01T06:01:00+00:00"
    raw_manifest["collection"] = None
    raw_manifest_path.write_text(json.dumps(raw_manifest), encoding="utf-8")
    (labels / f"{session.name}.json").write_text(json.dumps({
        "session": session.name, "generator_manifest": str(manifest_path),
        "generator_log": str(log_path),
    }), encoding="utf-8")
    _approve(reviews, session)
    before = raw_manifest_path.read_bytes()
    report = prepare_dataset([root], review_directory=reviews, collection_label_directory=labels)
    row = report["sessions"][0]
    assert row["eligible"] is True
    assert row["external_collection_association"] is True
    assert row["collection"]["run_id"] == "0123456789"
    assert raw_manifest_path.read_bytes() == before


def test_external_generator_label_rejects_mismatched_log_end_time(tmp_path):
    root, reviews, labels, logs = (tmp_path / name for name in ("data", "reviews", "labels", "logs"))
    session = _session(root, "bad-external-session", 1)
    labels.mkdir()
    logs.mkdir()
    manifest_path = tmp_path / "generator.manifest.json"
    log_path = logs / "generator.jsonl"
    start = "2026-01-01T00:00:10+00:00"
    end = "2026-01-01T06:00:10+00:00"
    manifest_path.write_text(json.dumps({
        "run_id": "0123456789", "profile": "background", "risk_category": "acceptable",
        "training_partition": "benign_candidate_pending_review", "training_eligible": False,
        "review_status": "unreviewed", "label_source": "synthetic_scenario_design",
        "started_at": start, "ended_at": end, "synthetic_ingress": {"enabled": False},
    }), encoding="utf-8")
    log_path.write_text(json.dumps({
        "action": "session_started", "run_id": "0123456789", "profile": "background",
        "risk_category": "acceptable", "timestamp": start,
    }) + "\n" + json.dumps({
        "action": "session_finished", "run_id": "0123456789",
        "ended_at": "2026-01-01T05:59:00+00:00",
    }) + "\n", encoding="utf-8")
    raw_manifest_path = session / "manifest.json"
    raw_manifest = json.loads(raw_manifest_path.read_text())
    raw_manifest["started_at"] = "2026-01-01T00:00:00+00:00"
    raw_manifest["ended_at"] = "2026-01-01T06:01:00+00:00"
    raw_manifest["collection"] = None
    raw_manifest_path.write_text(json.dumps(raw_manifest), encoding="utf-8")
    (labels / f"{session.name}.json").write_text(json.dumps({
        "session": session.name, "generator_manifest": str(manifest_path),
        "generator_log": str(log_path),
    }), encoding="utf-8")
    report = prepare_dataset([root], review_directory=reviews, collection_label_directory=labels)
    assert report["sessions"][0]["eligible"] is False
    assert any("action log timestamps do not match" in reason
               for reason in report["sessions"][0]["exclusion_reasons"])



def _accept_for_event_review(reviews, session):
    reviews.mkdir(parents=True, exist_ok=True)
    (reviews / f"{session.name}.json").write_text(json.dumps({
        "session": session.name,
        "decision": "accepted_for_event_review",
        "reviewer": "reviewer",
        "reviewed_at": "2026-01-05T12:00:00Z",
        "notes": "Accepted for separate event-level review.",
    }), encoding="utf-8")


def test_two_day_development_plan_has_no_test_split(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"

    for day in (1, 2):
        session = _session(root, f"day{day}", day)
        _accept_for_event_review(reviews, session)

    report = prepare_dataset(
        [root],
        review_directory=reviews,
        development_two_day=True,
    )

    assert report["development_ready"] is True
    assert report["training_ready"] is False
    assert report["plan_mode"] == "development_two_day"
    assert report["split_day_counts"] == {
        "train": 1,
        "validation": 1,
        "test": 0,
    }
    assert [row["split"] for row in report["sessions"]] == [
        "train", "validation"
    ]
    assert report["accepted_session_count"] == 2
    assert report["approved_benign_session_count"] == 0
    assert report["accepted_utc_days"] == [
        "2026-01-01", "2026-01-02"
    ]
    assert any("no held-out test set" in warning for warning in report["warnings"])


def test_two_day_development_requires_explicit_opt_in(tmp_path):
    root, reviews = tmp_path / "data", tmp_path / "reviews"

    for day in (1, 2):
        session = _session(root, f"day{day}", day)
        _accept_for_event_review(reviews, session)

    report = prepare_dataset([root], review_directory=reviews)

    assert report["development_ready"] is False
    assert report["training_ready"] is False
    assert all(row["split"] is None for row in report["sessions"])
    assert report["approved_benign_session_count"] == 0
