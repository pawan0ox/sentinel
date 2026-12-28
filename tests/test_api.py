import pytest
from fastapi.testclient import TestClient

from sentinel.api import create_app
from sentinel.api import presentation
from sentinel.config import SentinelConfig
from sentinel.runtime import SentinelRuntime
from sentinel.schema import EventType
from sentinel.storage import Storage

from .conftest import ev, proc


@pytest.fixture
def rt():
    r = SentinelRuntime(SentinelConfig(), collectors=[], storage=Storage(":memory:"))
    r.ingest([
        proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
        proc(400, 1, "nginx", uid=33, event_type=EventType.PROCESS_OBSERVED),
        proc(401, 400, "sh", t=1, uid=33),
        ev(EventType.FILE_MODIFIED, 2, target="/etc/hosts"),
    ])
    return r


def client(rt, token="s3cret"):
    return TestClient(create_app(rt.storage, rt, token=token, serve_dashboard=False))


def test_health_status_events(rt):
    c = client(rt)
    assert c.get("/api/health").json()["runtime_attached"] is True
    assert c.get("/api/status").json()["incidents"]["total"] == 1
    evs = c.get("/api/events", params={"category": "file"}).json()
    assert [e["target"] for e in evs] == ["/etc/hosts"]
    assert c.get("/api/events", params={"limit": 0}).status_code == 422


def test_incident_list_and_detail(rt):
    c = client(rt)
    lst = c.get("/api/incidents").json()
    assert len(lst) == 1 and "timeline" not in lst[0] and lst[0]["detection_count"] == 1
    d = c.get(f"/api/incidents/{lst[0]['incident_id']}").json()
    assert d["rule_ids"] == ["SEN-003"] and d["events"][0]["process_name"] == "sh"
    assert d["decisions"] and d["allowed_transitions"] == ["resolved", "suspicious"]
    assert d["context_graph"]["nodes"]
    assert c.get("/api/incidents/nope").status_code == 404


def test_transition_requires_token_and_validates(rt):
    iid = rt.storage.incidents()[0]["incident_id"]
    body = {"to": "suspicious", "actor": "analyst1", "reason": "investigating"}
    assert client(rt, token="").post(f"/api/incidents/{iid}/transition", json=body).status_code == 403
    c = client(rt)
    assert c.post(f"/api/incidents/{iid}/transition", json=body).status_code == 401
    h = {"X-Sentinel-Token": "s3cret"}
    assert c.post(f"/api/incidents/{iid}/transition", json={**body, "to": "contained"}, headers=h).status_code == 422
    assert c.post(f"/api/incidents/{iid}/transition", json={**body, "actor": "bad actor!"}, headers=h).status_code == 422
    r = c.post(f"/api/incidents/{iid}/transition", json=body, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "suspicious"
    assert rt.storage.incident(iid)["status"] == "suspicious"  # persisted


def test_rules_decisions_context(rt):
    c = client(rt)
    assert {r["rule_id"] for r in c.get("/api/rules").json()} >= {"SEN-001", "SEN-002", "SEN-003"}
    assert c.get("/api/decisions").json()[0]["action"] in ("LOG", "ALERT")
    assert c.get("/api/context/process/401").json()["ancestry"][1]["label"] == "nginx"
    assert c.get("/api/context/process/99999").status_code == 404


def test_read_only_mode_without_runtime(tmp_path, rt):
    st = Storage(tmp_path / "x.db")
    c = TestClient(create_app(st, None, token="t", serve_dashboard=False))
    assert c.get("/api/status").status_code == 404
    st.set_state("status", rt.status())
    assert c.get("/api/status").json()["stale"] is True
    assert c.post("/api/incidents/x/transition", json={"to": "resolved", "actor": "a", "reason": "abc"},
                  headers={"X-Sentinel-Token": "t"}).status_code == 409
    assert c.get("/api/context/process/1").status_code == 409


def test_status_projection_exposes_only_process_identity_generation(rt):
    stored = rt.status()
    stored["process_telemetry"] = {
        "registry": {
            "continuity_generation": 7,
            "processes": [{"pid": 123, "cmdline": "private"}],
            "host_path": "/private/host/path",
        },
    }
    projected = presentation.status(stored)
    assert projected["process_telemetry"] == {"registry": {"continuity_generation": 7}}
    assert "processes" not in projected["process_telemetry"]["registry"]
    assert "host_path" not in projected["process_telemetry"]["registry"]
