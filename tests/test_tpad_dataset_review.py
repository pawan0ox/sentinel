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
