from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
import sqlite3
import threading
from types import SimpleNamespace

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from scripts.phase5.fixtures import NOW, dataset
from sentinel.api.app import create_app
from sentinel.collectors.process import ProcInfo, ProcessCollector
from sentinel.config import EvidencePolicyConfig, PolicyConfig, SentinelConfig, load_config
from sentinel.incidents import Incident, IncidentStatus
from sentinel.policy_evidence import EvidenceView, assess_evidence
from sentinel.response import Responder
from sentinel.response_workflow import confirm_target
from sentinel.runtime import SentinelRuntime
from sentinel.schema import SecurityEvent, utcnow
from sentinel.scoring import Band, ThreatScore
from sentinel.storage import Storage


SOURCES = frozenset(("process_events", "file", "network"))


def test_default_and_opt_in_configuration():
    assert not SentinelConfig().policy.evidence.enabled
    assert not load_config("config/phase4-lab.yaml").policy.evidence.enabled
    cfg = load_config("config/phase5-lab.yaml")
    assert cfg.policy.evidence.enabled and cfg.policy.enforcement.mode == "audit"
    with pytest.raises(ValidationError):
        SentinelConfig(policy={"evidence": {"enabled": True}})
    with pytest.raises(ValidationError):
        PolicyConfig(evidence={"enabled": True}, enforcement={"mode": "enforce"})
    with pytest.raises(ValidationError):
        EvidencePolicyConfig(review_score=60, simulation_score=50)


def test_authored_fixture_splits_are_deterministic_and_disjoint():
    development, held = dataset("development"), dataset("held_out")
    assert development == dataset("development")
    assert len(development["rows"]) == 48 and len(held["rows"]) == 240
    assert not {r["template"] for r in development["rows"]} & {r["template"] for r in held["rows"]}


def evidence_fixture():
    raw = next(row for row in dataset("development")["rows"] if row["variation"] == "nominal"
               and row["expected"] == "simulate_containment")
    fields = raw["incident"].copy()
    fields.pop("end_time")
    fields.pop("score")
    inc = Incident(title="qualified", created_at=NOW, start_time=NOW, end_time=NOW,
                   score=ThreatScore(55, Band.SUSPICIOUS, False), **fields)
    events = {e.event_id: e for e in map(SecurityEvent.model_validate, raw["events"])}
    return inc, events, EvidenceView(events.get, SOURCES, raw["generation"], "fixture")


@pytest.mark.parametrize(("score", "expected"), [(24.99, "observe"), (25, "review"), (49.99, "review"),
                                                  (50, "simulate_containment")])
def test_score_boundaries_and_determinism(score, expected):
    inc, _, view = evidence_fixture()
    inc.score.total = score
    cfg = EvidencePolicyConfig()
    assert assess_evidence(inc, cfg, view, NOW) == assess_evidence(inc, cfg, view, NOW)
    assert assess_evidence(inc, cfg, view, NOW)["recommendation"] == expected


@pytest.mark.parametrize(("fault", "restriction"), [
    ("missing", "incomplete_evidence"), ("pid_reuse", "contradictory_or_unverified_identity"),
    ("conditional", "contradictory_or_unverified_identity"), ("wrong_stage", "stage_provenance_mismatch"),
    ("duplicate", "independent_corroboration_required"), ("new_epoch", "continuity_changed"),
    ("degraded", "supporting_collector_unhealthy"), ("stale", "evidence_expired_or_future"),
    ("oversized", "evidence_limit"), ("confidence", "insufficient_evidence_quality"),
])
def test_proof_requires_current_independent_observations(fault, restriction):
    inc, events, view = evidence_fixture()
    now = NOW
    eid = inc.detections[-1]["event_ids"][-1]
    source = events[eid]
    if fault == "missing":
        del events[eid]
    elif fault == "pid_reuse":
        events[eid] = source.model_copy(update={"metadata": source.metadata | {"starttime": source.metadata["starttime"] + 1}})
    elif fault == "conditional":
        events[eid] = source.model_copy(update={"metadata": source.metadata | {"attribution": "fd_inode"}})
    elif fault == "wrong_stage":
        inc.detections[-1]["behavioural_context"]["stages"][-1]["kind"] = "file.created"
    elif fault == "duplicate":
        inc.detections *= 2
        for d in inc.detections:
            d["rule_id"] = "SEN-104"
    elif fault == "new_epoch":
        view = replace(view, generation=view.generation + 1)
    elif fault == "degraded":
        view = replace(view, healthy_sources=SOURCES - {"network"})
    elif fault == "stale":
        now += timedelta(seconds=65)
    elif fault == "oversized":
        inc.detections *= 13
    elif fault == "confidence":
        inc.detections[-1]["confidence"] = .79
    result = assess_evidence(inc, EvidencePolicyConfig(), view, now)
    assert result["recommendation"] == "review" and restriction in result["restrictions"]


@pytest.fixture
def case(tmp_path, monkeypatch):
    cfg = load_config("config/phase5-lab.yaml")
    cfg.storage.path = str(tmp_path / "sentinel.db")
    rt = SentinelRuntime(cfg, collectors=[])
    stamp = utcnow() - timedelta(seconds=2)
    event_specs = [
        ("process.created", "process_events", "/tmp/sentinel-lab/dash", {"exe": "/tmp/sentinel-lab/dash"}),
        ("file.modified", "file", "/etc/cron.d/fake", {}),
        ("file.modified", "file", "/etc/sudoers.d/fake", {}),
        ("network.connection", "network", "192.0.2.55:443", {"direction": "outbound", "remote_scope": "public",
                                                               "baseline": False}),
    ]
    events = [SecurityEvent(event_type=kind, source=source, uid=1000, pid=4210, process_name="dash",
                           target=target, timestamp=stamp + timedelta(milliseconds=i * 150),
                           metadata={"starttime": 115, "continuity_generation": 0,
                                     "attribution": "identity_verified", **meta})
              for i, (kind, source, target, meta) in enumerate(event_specs)]
    monkeypatch.setattr(rt, "_evidence_view",
                        lambda: EvidenceView(rt.context.get_event, SOURCES, 0, rt._response_session))
    rt.ingest(events)
    stored, = rt.storage.incidents()
    incident_id = stored["incident_id"]
    assert {d["rule_id"] for d in stored["detections"]} == {"SEN-104", "SEN-105"}
    latest = rt.storage.decisions(incident_id)[0]
    assert latest["evidence_review"]["recommendation"] == "simulate_containment"
    assert not rt.storage.response_workflow(incident_id)
    calls = []
    rt.responses.verify_target = lambda *_: None
    rt.responses.simulator = lambda attempt: calls.append(attempt) is None
    yield SimpleNamespace(rt=rt, iid=incident_id, did=latest["decision_id"], decision=latest, calls=calls)
    rt.stop()


def confirm(case):
    case.rt.incidents.transition(case.iid, IncidentStatus.CONFIRMED, "analyst", "Reviewed fixture")


def request(case):
    return case.rt.request_response_simulation(case.iid, case.did)


def test_unconfirmed_incident_then_single_durable_simulation(case):
    denied = request(case)
    assert denied["state"] == "denied" and denied["outcome"] == "incident_requires_confirmation"
    confirm(case)
    result = request(case)
    assert result["state"] == "simulated" and result["authorization"] == "authorized"
    assert result["simulator_invoked"] and not result["containment_executed"] and not result["containment_confirmed"]
    assert case.rt.storage.response_workflow(case.iid) == result
    assert case.rt.storage.incident(case.iid)["status"] == "confirmed"
    assert request(case)["request_status"] == "already_processed"
    assert case.calls == [result["attempt_id"]]


@pytest.mark.parametrize("reason", ["target_identity_changed", "protected_target", "process_gone_or_uninspectable"])
def test_current_target_failure_prevents_mock_execution(case, reason):
    confirm(case)
    case.rt.responses.verify_target = lambda *_: reason
    assert request(case)["outcome"] == reason
    assert not case.calls


def test_revalidation_after_durable_reservation(case):
    confirm(case)
    allowed = iter([None, "target_identity_changed"])
    case.rt.responses.verify_target = lambda *_: next(allowed)
    result = request(case)
    assert result["state"] == "denied" and not result["simulator_invoked"]
    assert result["attempt_id"] and request(case)["request_status"] == "already_processed"
    assert not case.calls


def test_expiry_at_boundary(case):
    confirm(case)
    offered = datetime.fromisoformat(case.decision["timestamp"])
    case.rt.responses.clock = lambda: offered + timedelta(seconds=case.rt.cfg.policy.evidence.approval_seconds)
    outcome = request(case)
    assert outcome["state"] == "expired" and outcome["outcome"] == "authorization_expired"
    assert not case.calls


@pytest.mark.parametrize("fault", ["restart", "degradation", "newer_decision", "incident_save", "event_save"])
def test_offer_invalidated_by_new_state(case, fault, monkeypatch):
    confirm(case)
    if fault == "restart":
        case.rt.recover()
    if fault == "degradation":
        case.rt._evidence_view = lambda: EvidenceView(case.rt.context.get_event, SOURCES, None, case.rt._response_session)
    if fault == "newer_decision":
        current = case.rt.storage.decisions(case.iid)[0]
        case.rt.storage.save_decision(current | {"decision_id": "a" * 32, "timestamp": utcnow().isoformat()})
    if fault == "incident_save":
        current = case.rt.storage.incident(case.iid)
        case.rt.storage.save_incident(current | {"status": "observed"})
    if fault == "event_save":
        monkeypatch.setattr(case.rt.storage, "events_by_ids", lambda *_: [])
    expected = {"restart": "runtime_session_changed", "degradation": "current_evidence_changed",
                "newer_decision": "recommendation_missing_or_superseded", "incident_save": "current_incident_not_persisted",
                "event_save": "supporting_events_not_persisted"}
    assert request(case)["outcome"] == expected[fault] and not case.calls


def test_persistence_failure_in_authorization(case, monkeypatch):
    confirm(case)

    def offline(*_args, **_kwargs):
        raise sqlite3.OperationalError("test database unavailable")

    monkeypatch.setattr(case.rt.storage, "save_response_request", offline)
    result = request(case)
    assert result["outcome"] == "authorization_unavailable" and result["attempt_id"] is None
    assert "authorization" not in result and not case.calls


def test_failed_simulator_is_final_and_not_containment(case):
    confirm(case)

    def failed(attempt):
        case.calls.append(attempt)
        raise RuntimeError("mock failed")

    case.rt.responses.simulator = failed
    result = request(case)
    assert result["state"] == "failed" and not result["containment_confirmed"]
    assert request(case)["request_status"] == "already_processed" and len(case.calls) == 1


def test_completion_write_failure_and_restart_do_not_replay(case, monkeypatch):
    confirm(case)
    monkeypatch.setattr(case.rt.storage, "finish_response_attempt", lambda *_: False)
    assert request(case)["state"] == "unconfirmed"
    assert case.rt.storage.response_workflow(case.iid)["state"] == "attempting"
    case.rt.recover()
    previous = request(case)
    assert previous["state"] == "unconfirmed" and previous["request_status"] == "already_processed"
    assert previous["simulator_invoked"] is None and not previous["containment_executed"] and len(case.calls) == 1


def test_fresh_runtime_reopens_reservation_after_stop(case):
    confirm(case)
    assert request(case)["state"] == "simulated"
    case.rt.stop()
    case.rt.storage.close()
    fresh = SentinelRuntime(case.rt.cfg, collectors=[])
    try:
        assert fresh.recover() == 1
        previous = fresh.request_response_simulation(case.iid, case.did)
        assert previous["request_status"] == "already_processed" and previous["state"] == "simulated"
        assert not previous["containment_confirmed"] and len(case.calls) == 1
    finally:
        fresh.stop()
        fresh.storage.close()


def test_native_smoke_rejects_audit_log_without_evidence():
    from scripts.phase5.native_audit_smoke import gates

    candidate = {"status": "pass", "manifest_sha256": "d"}
    record = {"environment": {"valid": True}, "source_before": candidate, "source_after": candidate,
              "workload": {"pid": 9870, "exit_code": 0}, "cn_proc_self_test": True, "errors": [],
              "shutdown_complete": True, "shutdown": {"state": "complete", "collector_pending": 0,
                                                      "fabric_pending": 0, "storage_pending": 0},
              "sqlite": {"integrity": True, "policy_decisions": [
                  {"incident_id": "a", "mode": "audit", "action": "LOG", "executed": True,
                   "evidence_review": {"recommendation": "observe", "restrictions": ["independent_corroboration_required"]}}
              ], "response_workflows": 0, "service_incidents": [{"incident_id": "a", "identity_verified": False}]}}
    result = gates(record, "d")
    assert not result["explainable_safe_recommendation"] and not result["owned_exact_sen_103"]
    assert result["zero_host_actions_or_reservations"]
    record["sqlite"]["service_incidents"][0]["identity_verified"] = True
    assert all(gates(record, "d").values())


def test_concurrent_simulation_requests(case):
    confirm(case)
    start = threading.Barrier(2)

    def worker():
        try:
            start.wait(timeout=3)
            return request(case)
        finally:
            case.rt.storage.close_thread_connection()

    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = [pool.submit(worker) for _ in range(2)]
        results = [r.result(timeout=5) for r in runs]
    assert len(case.calls) == 1
    assert sum(r.get("request_status") == "already_processed" for r in results) == 1


def test_storage_reservation_bounds_across_connections(tmp_path):
    storage = Storage(str(tmp_path / "workflow.db"))
    second = Storage(storage.path)
    time = NOW.isoformat()
    row = {"incident_id": "a", "attempt_id": "first", "attempted_at": time, "state": "attempting"}
    kwargs = dict(capacity=2, max_attempts=1, rate_since=(NOW - timedelta(seconds=60)).isoformat())
    assert storage.save_response_request(row, **kwargs) == "recorded"
    assert second.save_response_request(row | {"attempt_id": "second"}, **kwargs) == "already_processed"
    assert second.save_response_request(row | {"incident_id": "b"}, **kwargs) == "rate_limited"
    assert second.save_response_request(row | {"incident_id": "b", "attempt_id": None, "attempted_at": None,
                                               "state": "denied"}, **kwargs) == "recorded"
    assert storage.save_response_request(row | {"incident_id": "c"}, **kwargs) == "capacity_reached"
    storage.close()
    second.close()


@pytest.mark.parametrize(("variation", "expected"), [("right", None), ("changed", "target_identity_changed"),
                                                    ("gone", "process_gone_or_uninspectable"),
                                                    ("zombie", "process_gone_or_uninspectable"),
                                                    ("protected", "protected_target"),
                                                    ("different_euid", "protected_or_other_user")])
def test_read_only_target_safety(monkeypatch, variation, expected):
    inc, _, _ = evidence_fixture()
    pid, ticks = (int(x) for x in inc.anchor_key.split(":")[1:])
    proc = ProcInfo(pid, 500, inc.process_name, ticks + (variation == "changed"), inc.uid,
                    inc.uid + (variation == "different_euid"), 0, 0, "", None, "Z" if variation == "zombie" else "S")
    monkeypatch.setattr("sentinel.response_workflow.os.getuid", lambda: inc.uid)
    monkeypatch.setattr("sentinel.response_workflow.os.geteuid", lambda: inc.uid)
    monkeypatch.setattr(Responder, "_self_lineage", lambda _: {pid} if variation == "protected" else set())
    monkeypatch.setattr(ProcessCollector, "read_proc", lambda *_: None if variation == "gone" else proc)
    assert confirm_target(inc, PolicyConfig()) == expected


def test_api_scope_and_readback(case, monkeypatch):
    monkeypatch.setenv("SENTINEL_RESPONSE_TOKEN", "sim-test")
    with TestClient(create_app(case.rt.storage, runtime=case.rt, token="api-test", serve_dashboard=False)) as client:
        inc = f"/api/incidents/{case.iid}"
        path = f"{inc}/response-simulations"
        api = {"X-Sentinel-Token": "api-test"}
        both = api | {"X-Sentinel-Response-Token": "sim-test"}
        body = {"decision_id": case.did}
        assert client.post(path, json=body).status_code == 401
        assert client.post(path, headers=api, json=body).status_code == 403
        assert client.post(path, headers=both, json=body | {"pid": 1}).status_code == 422
        assert client.post(path, headers=both, json=body | {"decision_id": "invalid"}).status_code == 422
        confirm(case)
        assert "contained" not in client.get(inc).json()["allowed_transitions"]
        assert client.post(f"{inc}/transition", headers=api, json={"to": "contained", "actor": "analyst",
                                                                  "reason": "invalid test transition"}).status_code == 422
        assert not case.calls
        assert client.post(path, headers=both, json=body).json()["state"] == "simulated"
        detail = client.get(inc).json()
        assert detail["response_workflow"]["state"] == "simulated"
        assert detail["decisions"][0]["evidence_review"]["supporting_rules"] == ["SEN-104", "SEN-105"]
    monkeypatch.setenv("SENTINEL_RESPONSE_TOKEN", "api-test")
    with TestClient(create_app(case.rt.storage, runtime=case.rt, token="api-test", serve_dashboard=False)) as client:
        assert client.post(path, headers=api | {"X-Sentinel-Response-Token": "api-test"}, json=body).status_code == 403
    assert len(case.calls) == 1
