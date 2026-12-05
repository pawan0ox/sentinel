import os
import signal
import subprocess
import time

import pytest

from sentinel.config import EnforcementConfig, IncidentConfig, PolicyConfig, PolicyRule, ScoringConfig
from sentinel.context import ContextEngine
from sentinel.detection import Detection, Severity
from sentinel.incidents import IncidentEngine, IncidentStatus
from sentinel.policy import PolicyEngine
from sentinel.response import Responder
from sentinel.scoring import ThreatScorer

from .conftest import at, linux_only, proc


def make(policy: PolicyConfig):
    ctx = ContextEngine()
    inc = IncidentEngine(IncidentConfig(), ThreatScorer(ScoringConfig(confidence_weighted=False)), ctx)
    pol = PolicyEngine(policy, Responder(policy.enforcement), inc)
    inc.add_listener(pol.on_incident)
    return inc, pol


def detection(indicators, pid=4242, name="evil", rule="SEN-T", events=None):
    ids = events or [f"e-{k}" for k in indicators]
    return Detection(rule_id=rule, title="t", severity=Severity.HIGH, timestamp=at(1), explanation="x",
                     event_ids=ids, indicators={k: [f"e-{k}"] for k in indicators}, anchor_pid=pid, pids=[pid],
                     process_name=name, dedup_key="k")


def test_default_policies_by_band():
    inc, pol = make(PolicyConfig())
    inc.on_detection(detection(["suspicious_process"]))                                  # 20 normal -> LOG (default)
    inc.on_detection(detection(["privilege_change", "suspicious_process"], pid=1, name="x", events=["a"]))
    actions = [d.action for d in pol.decisions]
    assert actions == ["LOG", "ALERT"]


def test_block_is_audit_only_by_default():
    inc, pol = make(PolicyConfig())
    i = inc.on_detection(detection(["privilege_change", "suspicious_process", "sensitive_file_access", "suspicious_network"]))
    d = pol.decisions[-1]
    assert d.action == "BLOCK" and d.mode == "audit" and d.executed is False and "would SIGSTOP" in d.outcome
    assert i.status is IncidentStatus.SUSPICIOUS  # not contained: nothing was executed


def test_no_duplicate_decisions_for_same_action():
    inc, pol = make(PolicyConfig())
    for event_id in ("a", "b"):
        inc.ctx.handle(proc(4242, 1, "evil").model_copy(update={"event_id": event_id}))
        inc.on_detection(detection(["suspicious_process"], events=[event_id]))
    assert len(inc.incidents) == len(pol.decisions) == 1


def test_rule_conditions_and_allow():
    cfg = PolicyConfig(default_action="LOG", rules=[
        PolicyRule(name="allow-backup", action="ALLOW", process_names=["rsync"]),
        PolicyRule(name="sen3", action="ALERT", rule_ids=["SEN-003"]),
    ])
    inc, pol = make(cfg)
    inc.on_detection(detection(["suspicious_process"], pid=10, name="rsync"))
    inc.on_detection(detection(["suspicious_process"], pid=20, name="sh", rule="SEN-003"))
    inc.on_detection(detection(["suspicious_process"], pid=30, name="sh", rule="SEN-001"))
    assert [(d.action, d.rule_name) for d in pol.decisions] == [("ALLOW", "allow-backup"), ("ALERT", "sen3"), ("LOG", "default")]


def test_responder_guards():
    r = Responder(EnforcementConfig(mode="enforce"))
    assert "protected" in r.block(1, "systemd").detail
    assert "Sentinel" in r.block(os.getpid(), None).detail
    gone = r.block(999_999_99, "x", 1)
    assert not gone.executed and ("not available" in gone.detail or "no longer exists" in gone.detail)
    assert r.block(None, None).executed is False


@linux_only
def test_enforce_mode_targets_the_owned_pidfd_and_marks_contained(monkeypatch):
    p = subprocess.Popen(["sleep", "30"])
    try:
        time.sleep(0.1)
        cfg = PolicyConfig(enforcement=EnforcementConfig(mode="enforce", allowed_process_names=["sleep"]))
        inc, pol = make(cfg)
        evidence = proc(p.pid, os.getpid(), "sleep", starttime=real_starttime(p.pid))
        inc.ctx.handle(evidence)
        sent = []

        def record_signal(fd, sig):
            with open(f"/proc/self/fdinfo/{fd}") as stream:
                pinned = next(int(line.split()[1]) for line in stream if line.startswith("Pid:"))
            sent.append((pinned, sig))

        monkeypatch.setattr(signal, "pidfd_send_signal", record_signal)
        i = inc.on_detection(detection(["privilege_change", "suspicious_process", "sensitive_file_access",
                                        "suspicious_network"], pid=p.pid, name="sleep", events=[evidence.event_id]))
        d = pol.decisions[-1]
        assert d.action == "BLOCK" and d.executed, d.outcome
        assert sent == [(p.pid, signal.SIGSTOP)]
        assert i.status is IncidentStatus.CONTAINED and i.history[-1]["actor"] == "response"
        # allow-list: a different name is refused
        r = Responder(EnforcementConfig(mode="enforce", allowed_process_names=["nothing"]))
        assert not r.block(p.pid, "sleep", real_starttime(p.pid)).executed
    finally:
        p.terminate(); p.wait(timeout=3)


def real_starttime(pid):
    s = open(f"/proc/{pid}/stat").read()
    return int(s[s.rindex(")") + 2:].split()[19])


@linux_only
def test_enforce_refuses_reused_pid_and_bare_pid():
    """Audit R1: identity is (pid, starttime); a matching name alone must never be enough."""
    p = subprocess.Popen(["sleep", "30"])
    try:
        time.sleep(0.1)
        r = Responder(EnforcementConfig(mode="enforce", allowed_process_names=["sleep"]))
        st = real_starttime(p.pid)
        out = r.block(p.pid, "sleep", st - 1)  # same pid + same name, different process start = reused pid
        assert not out.executed and "reused" in out.detail
        out = r.block(p.pid, "sleep", None)
        assert not out.executed and "identity" in out.detail
        assert open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()[0] != "T"
    finally:
        p.kill(); p.wait()


def test_enforce_on_unattributed_incident_refuses():
    cfg = PolicyConfig(enforcement=EnforcementConfig(mode="enforce"))
    inc, pol = make(cfg)
    inc.on_detection(detection(["privilege_change", "suspicious_process", "sensitive_file_access", "suspicious_network"],
                               pid=4242, name="ghost"))  # no context node -> no identity
    d = pol.decisions[-1]
    assert d.action == "BLOCK" and not d.executed and "refused" in d.outcome



def test_synthetic_incident_is_audit_only_even_with_enforce_responder():
    cfg = PolicyConfig(enforcement=EnforcementConfig(mode="enforce"))
    inc, pol = make(cfg)
    synthetic = proc(4242, 1, "python3").model_copy(update={
        "event_id": "synthetic-event-1",
        "metadata": {
            "starttime": 123456,
            "identity": "exact",
            "identity_attribution": "exact",
            "synthetic": True,
            "synthetic_provenance": {
                "run_id": "run-test",
                "profile": "high_suspicion",
                "risk_category": "high_suspicion",
                "scenario_id": "high.process_fanout",
            },
        },
        "source": "synthetic_ingress",
    })
    inc.ctx.handle(synthetic)
    inc.on_detection(detection(
        ["privilege_change", "suspicious_process", "sensitive_file_access", "suspicious_network"],
        pid=4242, name="python3", events=[synthetic.event_id],
    ))

    decision = pol.decisions[-1]
    assert decision.action == "BLOCK"
    assert decision.mode == "audit"
    assert decision.executed is False
    assert "synthetic evidence" in decision.outcome
    assert decision.provenance == {
        "kind": "synthetic_integration",
        "runs": [{
            "run_id": "run-test", "profile": "high_suspicion",
            "risk_category": "high_suspicion", "scenario_ids": ["high.process_fanout"],
        }],
    }
