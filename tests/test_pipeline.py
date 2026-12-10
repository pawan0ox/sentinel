"""Integration: full pipeline (USEF -> Context -> Detection -> Incident -> Policy -> Storage)."""
import os
import socket
import subprocess
import time

from sentinel.config import SentinelConfig
from sentinel.runtime import SentinelRuntime
from sentinel.schema import EventType
from sentinel.storage import Storage

from .conftest import ev, linux_only, proc


def runtime(tmp_path=None, **detection):
    cfg = SentinelConfig.model_validate({"detection": detection})
    st = Storage(":memory:" if tmp_path is None else tmp_path / "s.db")
    return SentinelRuntime(cfg, collectors=[], storage=st)


def test_plan_example_chain_becomes_one_incident():
    """Concept doc §12 example: USB -> shell -> script -> network -> sensitive files, as ONE incident."""
    rt = runtime()
    rt.ingest([
        proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
        proc(100, 1, "bash", event_type=EventType.PROCESS_OBSERVED),
        ev(EventType.USB_CONNECTED, 10, target="usb:0781:5567:S1"),
        proc(200, 100, "sh", t=12, exe="/tmp/stage/sh"),
        proc(201, 200, "python3", t=13),
        ev(EventType.NETWORK_CONNECTION, 14, pid=201, process_name="python3", target="198.51.100.7:443",
           metadata={"direction": "outbound", "remote_scope": "public", "proto": "tcp"}),
        ev(EventType.PRIVILEGE_CHANGE, 15, pid=201, process_name="python3",
           metadata={"from_uid": 1000, "to_uid": 0, "mechanism": "credential_change"}),
        ev(EventType.FILE_MODIFIED, 16, target="/etc/shadow", metadata={"attribution": "none"}),
    ])
    incs = rt.storage.incidents()
    assert len(incs) == 1, [i["rule_ids"] for i in incs]
    inc = incs[0]
    assert {"SEN-001", "SEN-002", "SEN-005"} <= set(inc["rule_ids"])
    assert inc["severity"] in ("high_risk", "critical") and inc["status"] == "suspicious"
    indicators = {c["indicator"] for c in inc["score"]["contributions"]}
    assert indicators == {"usb_activity", "suspicious_process", "suspicious_network", "privilege_change", "sensitive_file_access"}
    stored = rt.storage.events_by_ids(inc["event_ids"])
    assert {e["event_type"] for e in stored} >= {"device.usb.connected", "network.connection", "file.modified"}
    assert rt.storage.decisions(inc["incident_id"])  # policy decision recorded
    assert rt.storage.counts()["detections"] == len(inc["detections"])


def test_benign_activity_produces_no_incident():
    rt = runtime()
    rt.ingest([
        proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
        proc(100, 1, "bash", event_type=EventType.PROCESS_OBSERVED),
        proc(200, 100, "ls", t=1), proc(201, 100, "git", t=2),
        ev(EventType.NETWORK_CONNECTION, 3, pid=201, process_name="git", target="140.82.112.3:443",
           metadata={"direction": "outbound", "remote_scope": "public", "proto": "tcp"}),
        ev(EventType.FILE_MODIFIED, 4, target="/home/u/notes.txt"),
    ])
    assert rt.storage.incidents() == []
    assert rt.storage.counts()["events"] == 4  # baseline PROCESS_OBSERVED not stored by default


def test_runtime_survives_failing_subscriber():
    rt = runtime()
    rt.fabric.subscribe("broken-plugin", lambda e: 1 / 0)
    rt.ingest([proc(1, 0, "x", t=0)])
    assert rt.storage.counts()["events"] == 1
    assert any(s["name"] == "broken-plugin" and s["errors"] == 1 for s in rt.status()["fabric"]["subscribers"])


@linux_only
def test_live_lab_simulation(tmp_path):
    """Real collectors observe real, harmless local activity generated here."""
    lab = tmp_path / "lab"
    lab.mkdir()
    cfg = SentinelConfig.model_validate({
        "collectors": {"file": {"paths": [str(lab)]}, "usb": {"enabled": False}},
        "detection": {"include_loopback_as_external": True, "mass_modification_threshold": 15},
        "storage": {"path": str(tmp_path / "live.db")},
    })
    rt = SentinelRuntime(cfg)
    rt.start_collectors()
    rt.run_once()  # baseline
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(10)
    port = srv.getsockname()[1]
    # an interpreter holding an outbound loopback connection open (reverse-shell-like, harmless)
    sh = subprocess.Popen(["python3", "-c", "import socket,sys,time;"
                           f"s=socket.create_connection(('127.0.0.1',{port}));time.sleep(5)"])
    conn, _ = srv.accept()
    for i in range(20):
        (lab / f"doc{i}.txt").write_text("x")
    time.sleep(0.3)
    for _ in range(4):
        rt.run_once(); time.sleep(0.2)
    try:
        incs = rt.storage.incidents()
        rules = {r for i in incs for r in i["rule_ids"]}
        assert "SEN-004" in rules, rules  # mass modification in lab dir
        assert "SEN-005" in rules, rules  # shell/interpreter connection (loopback treated as external in lab mode)
        assert rt.storage.counts()["events"] > 20
        proc_health = {c["name"]: c["status"] for c in rt.status()["collectors"]}
        assert proc_health["process"] == "running"
        assert proc_health["file"] in {"running", "degraded"}
    finally:
        conn.close(); srv.close(); sh.kill(); sh.wait(); rt.stop()


def test_runtime_recovers_incidents_from_storage(tmp_path):
    rt = runtime(tmp_path)
    rt.ingest([proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
               proc(400, 1, "nginx", uid=33, event_type=EventType.PROCESS_OBSERVED),
               proc(401, 400, "sh", t=1, uid=33)])
    iid = rt.storage.incidents()[0]["incident_id"]
    n_dec = len(rt.storage.decisions())
    rt2 = SentinelRuntime(SentinelConfig(), collectors=[], storage=Storage(tmp_path / "s.db"))
    assert rt2.recover() == 1 and rt2.incidents.get(iid) is not None
    rt2.incidents.transition(iid, "suspicious", "analyst", "restart check")
    assert rt2.storage.incident(iid)["status"] == "suspicious"
    assert len(rt2.storage.decisions()) == n_dec  # no duplicate policy decision after recovery



def test_runtime_replay_ingest_starts_and_stops_tpad_worker():
    rt = runtime()
    events = [
        proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
        proc(100, 1, "bash", event_type=EventType.PROCESS_OBSERVED),
    ]

    assert rt.tpad.diagnostics()["worker_running"] == 0
    assert rt.ingest(events) == 2

    tpad = rt.status()["tpad"]
    assert tpad["events_enqueued"] == 2
    assert tpad["events_processed"] == 2
    assert tpad["worker_running"] == 0
    assert not any(s.name == "tpad" for s in rt.fabric.subscriptions())


def test_runtime_collector_lifecycle_starts_and_stops_tpad_worker():
    rt = runtime()

    rt.start_collectors()
    assert rt.status()["tpad"]["worker_running"] == 1
    assert any(s.name == "tpad" for s in rt.fabric.subscriptions())

    assert rt.stop()
    assert rt.status()["tpad"]["worker_running"] == 0
    assert not any(s.name == "tpad" for s in rt.fabric.subscriptions())
    assert rt.status()["shutdown"]["state"] == "complete"
