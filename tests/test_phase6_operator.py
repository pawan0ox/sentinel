from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from sentinel.api.app import create_app
from sentinel.api.operators import OperatorDirectory
from sentinel.schema import SecurityEvent
from sentinel.storage import Storage
from tests.test_phase5_policy import case


@pytest.fixture
def directory(tmp_path):
    registry = OperatorDirectory(tmp_path / "operators" / "registry.json")
    tokens = {name: registry.change("create", name, role) for name, role in
              (("viewer", "viewer"), ("analyst", "analyst"), ("other", "analyst"), ("approver", "approver"))}
    return registry, {k: {"Authorization": "Bearer " + v} for k, v in tokens.items()}, tokens


def managed(storage, registry, runtime=None):
    return TestClient(create_app(storage, runtime, token="legacy-for-test", operators=registry, serve_dashboard=False),
                      base_url="http://127.0.0.1")


def test_tokens_are_private_rotatable_and_revocable(directory):
    registry, _, tokens = directory
    data = registry.path.read_text()
    assert all(token not in data for token in tokens.values())
    assert registry.path.stat().st_mode & 0o777 == 0o600
    original = tokens["viewer"]
    renewed = registry.change("rotate", "viewer")
    assert registry.authenticate(original) is None
    assert registry.authenticate(renewed).identity == "viewer"
    registry.change("revoke", "viewer")
    assert registry.authenticate(renewed) is None
    with pytest.raises(ValueError):
        registry.change("create", "viewer", "viewer")


def test_concurrent_registry_edits_preserve_all_identities(directory):
    registry, _, _ = directory
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda i: registry.change("create", f"user{i}", "viewer"), range(8)))
    assert len(registry.load()) == 12


def test_loopback_host_origin_and_auth_fail_closed(directory):
    registry, h, _ = directory
    with managed(Storage(":memory:"), registry) as c:
        assert c.get("/api/health").json()["managed"]
        assert c.get("/api/workspace").status_code == 401
        assert c.get("/api/workspace", headers={"X-Sentinel-Token": "legacy-for-test"}).status_code == 401
        assert c.get("/api/workspace", headers=h["viewer"] | {"Host": "forged.test"}).status_code == 400
        assert c.get("/api/workspace", headers=h["viewer"] | {"Origin": "http://127.0.0.1:8888"}).status_code == 403
        ok = c.get("/api/workspace", headers=h["viewer"] | {"Origin": "http://127.0.0.1"})
        assert ok.status_code == 200 and ok.json()["operator"] == "viewer"
        assert ok.headers["cache-control"] == "no-store"
        assert "connect-src 'self'" in ok.headers["Content-Security-Policy"]
        registry.path.chmod(0o644)
        assert c.get("/api/workspace", headers=h["viewer"]).status_code == 503


def test_review_and_simulation_bound_to_actual_distinct_credentials(case, directory):
    registry, h, _ = directory
    path = f"/api/incidents/{case.iid}"
    simulation = f"{path}/response-simulations"
    body = {"decision_id": case.did}
    review = {"to": "confirmed", "reason": "reviewed controlled receipt"}
    with managed(case.rt.storage, registry, case.rt) as c:
        assert c.post(path + "/transition", headers=h["viewer"], json=review).status_code == 403
        assert c.post(path + "/transition", headers=h["approver"], json=review).status_code == 403
        assert c.post(path + "/transition", headers=h["analyst"], json=review | {"actor": "impersonated"}).status_code == 422
        assert c.post(path + "/transition", headers=h["analyst"], json=review | {"to": "contained"}).status_code == 422
        assert c.post(path + "/transition", headers=h["analyst"] | {"Transfer-Encoding": "chunked"},
                      json=review).status_code == 411
        assert c.post(path + "/transition", headers=h["analyst"], content="x" * 4100).status_code == 413
        assert c.post(simulation, headers=h["approver"], json=body).status_code == 403
        assert c.post(path + "/transition", headers=h["analyst"], json=review).status_code == 200
        assert case.rt.storage.incident(case.iid)["history"][-1]["actor"] == "operator:analyst"
        assert c.post(simulation, headers=h["analyst"], json=body).status_code == 403
        assert c.post(simulation, headers=h["viewer"], json=body).status_code == 403
        assert not case.calls and not case.rt.storage.response_workflow(case.iid)
        result = c.post(simulation, headers=h["approver"], json=body).json()
        assert result["state"] == "simulated" and not result["containment_executed"]
        assert result["reviewed_by"] == "operator:analyst" and result["approved_by"] == "operator:approver"
        assert c.post(simulation, headers=h["approver"], json=body).json()["request_status"] == "already_processed"
        assert len(case.calls) == 1


def test_revoked_analyst_confirmation_cannot_be_used_for_simulation(case, directory):
    registry, h, _ = directory
    path = f"/api/incidents/{case.iid}"
    with managed(case.rt.storage, registry, case.rt) as c:
        assert c.post(path + "/transition", headers=h["analyst"],
                      json={"to": "confirmed", "reason": "controlled fixture"}).status_code == 200
        registry.change("revoke", "analyst")
        assert c.post(path + "/response-simulations", headers=h["approver"],
                      json={"decision_id": case.did}).status_code == 403
        assert not case.calls and case.rt.storage.response_workflow(case.iid) is None


def test_keyset_pagination_redacts_and_rejects_pid_only(directory):
    registry, h, _ = directory
    st = Storage(":memory:")
    stamp = datetime(2026, 11, 15, tzinfo=timezone.utc)
    for i in range(104):
        st.store_event(SecurityEvent(
            event_id=f"event-{i:03}", pid=321, ppid=4, uid=1000, event_type="process.created", timestamp=stamp,
            process_name="test", source="process_events", target="/redacted/private/test",
            metadata={"cmdline": "fixture private arguments", "exe": "/redacted/private/test",
                      "starttime": 99 if i == 0 else 100, "identity": "pid_only" if i == 1 else "exact"},
        ))
    st.flush()
    with managed(st, registry) as c:
        opts = {"headers": h["viewer"]}
        query = "/api/event-page?pid=321&starttime=100&limit=100"
        first = c.get(query, **opts).json()
        second = c.get(query + "&cursor=" + first["next_cursor"], **opts).json()
        events = first["items"] + second["items"]
        assert len(events) == len({e["event_id"] for e in events}) == 102 and second["next_cursor"] is None
        assert "event-000" not in {e["event_id"] for e in events}
        assert "event-001" not in {e["event_id"] for e in events}
        assert all(e["target"] == "test" and "cmdline" not in e["metadata"] for e in events)
        assert c.get("/api/event-page?pid=321", **opts).status_code == 422
        assert c.get("/api/event-page?limit=101", **opts).status_code == 422
        assert c.get("/api/event-page?cursor=bad", **opts).status_code == 422
        assert c.get("/api/events?search=private", **opts).status_code == 422
        assert c.get("/api/context/process/321", **opts).status_code == 422
        assert not c.get("/api/investigate/321/100", **opts).json()["graph"]
        assert c.get("/api/investigate/321/101", **opts).status_code == 404


def test_private_file_and_database_guards(tmp_path, directory):
    from sentinel.local import check_database, exclusive_runtime, private_directory

    registry, _, _ = directory
    symbolic = tmp_path / "linked-credentials"
    symbolic.symlink_to(registry.path)
    with pytest.raises(OSError):
        OperatorDirectory(symbolic).load()
    private = tmp_path / "runtime"
    private_directory(private)
    (private / "sentinel.db").symlink_to(registry.path)
    with pytest.raises(ValueError):
        check_database(private / "sentinel.db")
    with exclusive_runtime(private / "lock"):
        with pytest.raises(ValueError):
            with exclusive_runtime(private / "lock"):
                pytest.fail("duplicate runtime lock")
