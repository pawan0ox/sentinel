import pytest

from sentinel.config import IncidentConfig, ScoringConfig
from sentinel.context import ContextEngine
from sentinel.detection import Detection, Severity
from sentinel.incidents import IncidentEngine, IncidentStatus, TransitionError
from sentinel.schema import EventType
from sentinel.scoring import ThreatScorer

from .conftest import at, proc


def setup():
    ctx = ContextEngine()
    for e in (proc(1, 0, "systemd", uid=0), proc(100, 1, "bash"), proc(200, 100, "sh", t=1).model_copy(update={"event_id": "e1"}),
              proc(300, 200, "curl", t=2).model_copy(update={"event_id": "e2"}),
              proc(200, 100, "sh", t=2).model_copy(update={"event_id": "e3"}),
              proc(900, 1, "cron", uid=0, t=2).model_copy(update={"event_id": "e9"})):
        ctx.handle(e)
    return ctx, IncidentEngine(IncidentConfig(inactivity_close_seconds=600), ThreatScorer(ScoringConfig()), ctx)


def det(rule="SEN-X", pids=(200,), anchor=200, ind=None, t=3, sev=Severity.MEDIUM, events=("e1",), key="k"):
    return Detection(rule_id=rule, title=f"title {rule}", severity=sev, timestamp=at(t), explanation="x",
                     event_ids=list(events), indicators=ind or {"suspicious_process": list(events)},
                     anchor_pid=anchor, pids=list(pids), dedup_key=key)


def test_incident_created_with_score_and_timeline():
    ctx, eng = setup()
    inc = eng.on_detection(det(ind={"suspicious_process": ["e1"]}))
    assert inc.status is IncidentStatus.OBSERVED  # 20 points -> normal band
    assert inc.score.total == 20 and inc.history[0]["to"] == "observed"
    assert any(t["kind"] == "detection" for t in inc.timeline)


def test_auto_promotion_to_suspicious_but_never_confirmed():
    ctx, eng = setup()
    inc = eng.on_detection(det(ind={"privilege_change": ["e1"], "suspicious_process": ["e2"],
                                    "sensitive_file_access": ["e3"], "suspicious_network": ["e4"]},
                               events=("e1", "e2", "e3", "e4"), sev=Severity.CRITICAL))
    assert inc.score.total == 80 and inc.band.value == "critical"
    assert inc.status is IncidentStatus.SUSPICIOUS  # not CONFIRMED despite critical score
    assert inc.history[-1]["actor"] == "system"


def test_correlation_by_lineage_and_shared_pid():
    ctx, eng = setup()
    a = eng.on_detection(det(anchor=200, pids=[200], events=("e1",)))
    b = eng.on_detection(det(rule="SEN-Y", anchor=300, pids=[300], events=("e2",), t=4))  # descendant of 200
    assert a is b and "lineage" in b.detections[-1]["correlation"]
    c = eng.on_detection(det(rule="SEN-Z", anchor=None, pids=[300], events=("e2",), t=5))
    assert c is a and "shares process" in c.detections[-1]["correlation"]


def test_unrelated_process_gets_separate_incident():
    ctx, eng = setup()
    a = eng.on_detection(det(anchor=200, pids=[200]))
    b = eng.on_detection(det(anchor=900, pids=[900], events=("e9",)))  # cron, unrelated lineage, same time
    assert a is not b


def test_unattributed_detections_merge_only_on_same_subject():
    ctx, eng = setup()
    a = eng.on_detection(det(rule="SEN-004", anchor=None, pids=[], key="/data", events=("f1",)))
    b = eng.on_detection(det(rule="SEN-004", anchor=None, pids=[], key="/data", events=("f2",), t=4))
    c = eng.on_detection(det(rule="SEN-004", anchor=None, pids=[], key="/other", events=("f3",), t=4))
    assert a is b and c is not a


def test_inactivity_window_closes_correlation():
    ctx, eng = setup()
    a = eng.on_detection(det(t=3))
    b = eng.on_detection(det(rule="SEN-Y", t=3 + 601, events=("e2",)))
    assert a is not b


def test_lifecycle_transitions_validated():
    ctx, eng = setup()
    inc = eng.on_detection(det())
    with pytest.raises(TransitionError):
        eng.transition(inc.incident_id, "confirmed", "alice", "skip ahead")   # observed -> confirmed not allowed
    with pytest.raises(TransitionError):
        eng.transition(inc.incident_id, "suspicious", "alice", "  ")         # reason required
    with pytest.raises(TransitionError):
        eng.transition(inc.incident_id, "suspicious", "system", "x")         # named actor required
    eng.transition(inc.incident_id, "suspicious", "alice", "looks odd")
    eng.transition(inc.incident_id, "confirmed", "alice", "verified malicious")
    eng.transition(inc.incident_id, "contained", "alice", "host isolated manually")
    eng.transition(inc.incident_id, "resolved", "alice", "cleaned")
    assert [h["to"] for h in inc.history] == ["observed", "suspicious", "confirmed", "contained", "resolved"]
    with pytest.raises(TransitionError):
        eng.transition(inc.incident_id, "observed", "alice", "reopen")
    # resolved incidents do not absorb new evidence
    assert eng.on_detection(det(t=4, events=("e5",))) is not inc


def test_false_positive_can_be_resolved_directly():
    ctx, eng = setup()
    inc = eng.on_detection(det())
    eng.transition(inc.incident_id, IncidentStatus.RESOLVED, "bob", "false positive: admin script")
    assert inc.status is IncidentStatus.RESOLVED


def test_reused_pid_does_not_merge_unrelated_incidents():
    """Audit I1: same pid number, different process identity -> separate incidents."""
    ctx, eng = setup()
    a = eng.on_detection(det(anchor=900, pids=[900], events=("e9",)))
    new = proc(900, 1, "different", t=50, starttime=123456)
    ctx.handle(new)  # pid 900 reused by a new process
    b = eng.on_detection(det(rule="SEN-Y", anchor=900, pids=[900], events=(new.event_id,), t=51))
    assert a is not b


def test_restore_open_incidents_after_restart():
    """Audit P1: open incidents survive a restart, keep score and lifecycle; resolved ones are not reloaded."""
    ctx, eng = setup()
    a = eng.on_detection(det(ind={"privilege_change": ["e1"], "suspicious_process": ["e2"]}, events=("e1", "e2")))
    b = eng.on_detection(det(anchor=900, pids=[900], events=("e9",)))
    eng.transition(b.incident_id, "resolved", "alice", "false positive")
    rows = [a.to_dict(), b.to_dict()]
    ctx2, eng2 = setup()
    assert eng2.restore(rows) == 1
    r = eng2.get(a.incident_id)
    assert r.score.total == a.score.total and r.status is a.status and r.process_keys == a.process_keys
    eng2.transition(a.incident_id, "confirmed", "alice", "verified after restart")
    c = eng2.on_detection(det(rule="SEN-Z", anchor=200, pids=[200], events=("e3",), t=4))
    assert c is r  # identity-key merge still works after restart
