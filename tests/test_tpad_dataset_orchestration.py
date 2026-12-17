import json
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.orchestration import (
    TrainingDatasetError,
    build_training_dataset,
)


START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def make_event(event_type, seconds, *, day=0, **kwargs):
    return SecurityEvent(
        event_type=event_type,
        timestamp=START + timedelta(days=day, seconds=seconds),
        source="orchestration-test",
        **kwargs,
    )


def make_session(root, name, *, day=0, synthetic_count=0):
    session = root / name
    session.mkdir()
    started = START + timedelta(days=day)
    ended = started + timedelta(seconds=130)
    manifest = {
        "schema_version": 1,
        "format": "sentinel-security-event-jsonl-v1",
        "review_status": "approved",
        "started_at": started.isoformat(),
        "ended_at": ended.isoformat(),
        "quality": "complete",
    }
    (session / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    events = [
        make_event(
            EventType.PROCESS_CREATED, 1, day=day, pid=100, ppid=1, uid=1000,
            process_name="worker", target="/usr/bin/worker",
            metadata={"starttime": 1000, "euid": 1000, "ruid": 1000,
                      "exe": "/usr/bin/worker", "cmdline": "worker"},
        ),
        make_event(
            EventType.FILE_MODIFIED, 5, day=day, pid=100, process_name="worker",
            target="/tmp/report", metadata={"starttime": 1000},
        ),
        make_event(
            EventType.NETWORK_CONNECTION, 65, day=day, pid=100, process_name="worker",
            target="127.0.0.1:8080", metadata={"starttime": 1000},
        ),
    ]
    with (session / "events.jsonl").open("w", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event.model_dump(mode="json")) + "\n")
    return session


def plan_for(root):
    rows = []
    for name, day, split in (
        ("train-session", 0, "train"),
        ("validation-session", 1, "validation"),
        ("test-session", 2, "test"),
    ):
        path = make_session(root, name, day=day)
        rows.append({
            "session": str(path),
            "session_name": name,
            "utc_date": (START + timedelta(days=day)).date().isoformat(),
            "event_count": 3,
            "synthetic_event_count": 0,
            "collection": {
                "risk_category": "acceptable",
                "training_partition": "benign_candidate_pending_review",
            },
            "review": {"decision": "approved_benign"},
            "eligible": True,
            "split": split,
        })
    # Test-only review sidecar: all synthetic fixture events receive an
    # explicit human-approval fixture. Production approvals are never inferred.
    review_root = root / "review-sidecar"
    review_root.mkdir()
    summary_rows = []
    approval_sessions = {}
    for row in rows:
        session_path = Path(row["session"])
        raw_events = (session_path / "events.jsonl").read_bytes()
        events = [json.loads(line) for line in raw_events.splitlines() if line.strip()]
        decisions = [
            {
                "session_name": row["session_name"],
                "line_number": index,
                "event_id": event["event_id"],
                "status": "benign_candidate_pending_review",
                "reasons": ["test_fixture_candidate_requires_explicit_approval"],
                "approved_benign": False,
            }
            for index, event in enumerate(events, 1)
        ]
        decision_bytes = ("".join(json.dumps(item) + "\n" for item in decisions)).encode()
        (review_root / f'{row["session_name"]}-decisions.jsonl').write_bytes(decision_bytes)
        summary_rows.append({
            "session_name": row["session_name"],
            "events": len(events),
            "source_events_sha256": hashlib.sha256(raw_events).hexdigest(),
            "decision_sidecar_sha256": hashlib.sha256(decision_bytes).hexdigest(),
        })
        approval_sessions[row["session_name"]] = {
            "reviewer": "test-fixture",
            "reviewed_at": "2026-12-09T00:00:00+00:00",
            "approved_benign_event_ids": [event["event_id"] for event in events],
        }
    (review_root / "review-summary.json").write_text(
        json.dumps({"sessions": summary_rows}), encoding="utf-8"
    )
    (review_root / "approvals.json").write_text(
        json.dumps({"schema_version": 1, "sessions": approval_sessions}),
        encoding="utf-8",
    )

    return {
        "training_ready": True,
        "review_sidecar_dir": str(review_root),
        "safety": {
            "raw_sessions_modified": False,
            "automatic_approval": False,
            "evaluation_only_sessions_excluded": True,
            "unreviewed_sessions_excluded": True,
            "overlapping_windows_kept_within_one_utc_day": True,
        },
        "sessions": rows,
    }


def test_orchestrator_builds_three_disjoint_split_datasets(tmp_path):
    plan = plan_for(tmp_path)

    bundle = build_training_dataset(plan)

    assert bundle.train.session_count == 1
    assert bundle.validation.session_count == 1
    assert bundle.test.session_count == 1
    # The final fully captured quiet window is a valid negative prediction
    # target, so all seven adjacent-window pairs are retained.
    assert bundle.train.sample_count == 7
    assert bundle.validation.sample_count == 7
    assert bundle.test.sample_count == 7
    quiet_target = bundle.train.samples[-1].target_features.system
    quiet_mask = dict(zip(quiet_target.names, quiet_target.target_mask))
    quiet_values = quiet_target.as_dict()
    assert quiet_values["event_count"] == 0
    assert quiet_mask["event_count"] is True
    assert quiet_mask["category_count__network"] is True
    assert bundle.train.samples[0].split == "train"
    assert bundle.validation.samples[0].split == "validation"
    assert bundle.test.samples[0].split == "test"
    assert set(bundle.train.utc_days).isdisjoint(bundle.validation.utc_days)
    assert set(bundle.train.utc_days).isdisjoint(bundle.test.utc_days)
    assert set(bundle.validation.utc_days).isdisjoint(bundle.test.utc_days)


def test_orchestrator_rejects_plan_that_is_not_training_ready(tmp_path):
    plan = plan_for(tmp_path)
    plan["training_ready"] = False

    with pytest.raises(
        TrainingDatasetError,
        match="not training-ready|neither production-ready nor explicitly development-ready",
    ):
        build_training_dataset(plan)


def test_orchestrator_rejects_synthetic_ingress_sessions(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"][0]["synthetic_event_count"] = 1

    with pytest.raises(TrainingDatasetError, match="synthetic-ingress"):
        build_training_dataset(plan)


def test_orchestrator_rejects_unreviewed_or_ineligible_split_entry(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"][0]["review"]["decision"] = "unreviewed"

    with pytest.raises(
        TrainingDatasetError,
        match="approved-benign review|accepted session-level review",
    ):
        build_training_dataset(plan)


def test_orchestrator_rejects_utc_day_assigned_to_multiple_splits(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"][1]["utc_date"] = plan["sessions"][0]["utc_date"]

    with pytest.raises(TrainingDatasetError, match="multiple splits"):
        build_training_dataset(plan)


def test_orchestrator_rejects_empty_split(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"] = plan["sessions"][:2]

    with pytest.raises(TrainingDatasetError, match="no approved UTC days in test"):
        build_training_dataset(plan)


def test_orchestrator_rejects_duplicate_session_rows(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"].append(dict(plan["sessions"][0]))

    with pytest.raises(TrainingDatasetError, match="duplicate session"):
        build_training_dataset(plan)


def test_orchestrator_does_not_modify_raw_session_files(tmp_path):
    plan = plan_for(tmp_path)
    files = [
        path for row in plan["sessions"]
        for path in (Path(row["session"]) / "manifest.json",
                     Path(row["session"]) / "events.jsonl")
    ]
    before = {path: path.read_bytes() for path in files}

    build_training_dataset(plan)

    assert {path: path.read_bytes() for path in files} == before



def test_orchestrator_excludes_windows_with_unapproved_events(tmp_path):
    plan = plan_for(tmp_path)
    review_root = Path(plan["review_sidecar_dir"])
    approvals_path = review_root / "approvals.json"
    approvals = json.loads(approvals_path.read_text())
    session_name = "train-session"
    approved = approvals["sessions"][session_name]["approved_benign_event_ids"]
    # The first event occurs in the first eligible window. Removing its
    # approval must exclude that window rather than treating it as benign.
    approved.pop(0)
    approvals_path.write_text(json.dumps(approvals), encoding="utf-8")

    bundle = build_training_dataset(plan)

    assert bundle.train.session_count == 1
    assert bundle.train.sample_count < 7
    assert bundle.train.excluded_review_window_count >= 1
    assert all(sample.current_start.second != 0 or sample.current_start.minute != 0
               for sample in bundle.train.samples)


def test_orchestrator_requires_review_sidecar(tmp_path):
    plan = plan_for(tmp_path)
    plan.pop("review_sidecar_dir")

    with pytest.raises(TrainingDatasetError, match="review_sidecar_dir is required"):
        build_training_dataset(plan)



def test_development_plan_builds_train_validation_without_test(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"] = plan["sessions"][:2]
    plan["sessions"][0]["review"]["decision"] = "accepted_for_event_review"
    plan["training_ready"] = False
    plan["development_ready"] = True
    plan["plan_mode"] = "development_two_day"
    plan["split_day_counts"] = {
        "train": 1,
        "validation": 1,
        "test": 0,
    }

    bundle = build_training_dataset(plan)

    assert bundle.train.sample_count > 0
    assert bundle.validation.sample_count > 0
    assert bundle.test.sample_count == 0
    assert bundle.test.session_count == 0
    assert bundle.test.samples == ()


def test_development_plan_rejects_invalid_mode_marker(tmp_path):
    plan = plan_for(tmp_path)
    plan["training_ready"] = False
    plan["development_ready"] = True
    plan["plan_mode"] = "production"
    plan["split_day_counts"] = {
        "train": 1,
        "validation": 1,
        "test": 0,
    }

    with pytest.raises(TrainingDatasetError, match="mode marker is invalid"):
        build_training_dataset(plan)


def test_development_plan_rejects_test_split(tmp_path):
    plan = plan_for(tmp_path)
    plan["training_ready"] = False
    plan["development_ready"] = True
    plan["plan_mode"] = "development_two_day"
    plan["split_day_counts"] = {
        "train": 1,
        "validation": 1,
        "test": 1,
    }

    with pytest.raises(TrainingDatasetError, match="must not contain a test split"):
        build_training_dataset(plan)


def test_event_review_session_still_requires_event_approvals(tmp_path):
    plan = plan_for(tmp_path)
    plan["sessions"][0]["review"]["decision"] = "accepted_for_event_review"

    approvals_path = Path(plan["review_sidecar_dir"]) / "approvals.json"
    approvals_path.unlink()

    with pytest.raises(
        TrainingDatasetError,
        match="no windows whose contributing events are",
    ):
        build_training_dataset(plan)
