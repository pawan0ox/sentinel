"""Test the native harness logic without treating WSL as native verification."""
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, Thread
from time import sleep
from types import SimpleNamespace

import pytest

from sentinel.collectors.base import CollectorStatus
from sentinel.collectors.network import NetworkCollector
from sentinel.config import SentinelConfig
from sentinel.runtime import SentinelRuntime
from sentinel.schema import SecurityEvent, utcnow
from sentinel.storage import Storage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "phase4"))
import native_smoke as smoke
from smoke_network import matching_events, observe_loopback, read_only, utc_stamp, wait_for_baseline


def owned_tcp(stack):
    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client = stack.enter_context(socket.create_connection(listener.getsockname(), timeout=2))
    accepted = stack.enter_context(listener.accept()[0])
    return {s.getsockname()[1] for s in (client, accepted)}


def count_connections(rows, ports):
    return sum(r.kind == "sock.connect" and {r.data["local_port"], r.data["remote_port"]} == ports for r in rows)


@pytest.mark.parametrize("before", [True, False])
def test_network_baseline_and_post_baseline_observation(before):
    collector = NetworkCollector(protocols=("tcp",))
    collector.start()
    try:
        with ExitStack() as stack:
            if before:
                ports = owned_tcp(stack)
            assert collector.poll() == []
            if not before:
                ports = owned_tcp(stack)
            assert sum(r.state == "ESTABLISHED" and {r.local_port, r.remote_port} == ports
                       for r in collector.read_sockets()) == 2
            assert count_connections(collector.poll(), ports) == (0 if before else 2)
            assert count_connections(collector.poll(), ports) == 0
    finally:
        collector.stop()


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def advance(self, interval):
        self.sleeps.append(interval)
        self.now += interval


def test_attempt_counter_does_not_satisfy_readiness():
    clock = Clock()
    collector = NetworkCollector(protocols=("tcp",))
    collector.health.status = CollectorStatus.RUNNING
    collector.health.polls = 1
    runtime = SimpleNamespace(loops=0, loop_errors=0)
    result = wait_for_baseline(runtime, collector, timeout=.11, clock=clock, sleep=clock.advance)
    assert result["status"] == "timeout" and result["collector"]["polls"] == 1
    assert result["elapsed_s"] == pytest.approx(.11)
    assert clock.sleeps == pytest.approx([.05, .05, .01])


@pytest.mark.parametrize("fault", ["absent", "unavailable", "degraded", "poll-error", "runtime-error",
                                   "no-tcp", "emits-baseline", "unreadable-tcp", "bad-header"])
def test_baseline_gate_rejects_unavailable_or_unhealthy_paths(tmp_path, fault):
    clock = Clock()
    collector = NetworkCollector(tmp_path, protocols=("tcp",))
    collector.health.status = CollectorStatus.RUNNING
    collector.health.polls = 1
    runtime = SimpleNamespace(loops=1, loop_errors=int(fault == "runtime-error"))
    if fault == "absent":
        collector = None
    elif fault in ("unavailable", "degraded"):
        collector.health.status = CollectorStatus(fault)
    elif fault == "poll-error":
        collector.health.errors = 1
    elif fault == "no-tcp":
        collector.protocols = ("udp",)
    elif fault == "emits-baseline":
        collector.emit_baseline = True
    elif fault == "bad-header":
        (tmp_path / "net").mkdir()
        (tmp_path / "net/tcp").write_text("incorrect procfs header\n")
    result = wait_for_baseline(runtime, collector, clock=clock, sleep=clock.advance)
    assert result["status"] == "failed" and result["reason"] and not clock.sleeps


def start_network(tmp_path, collector=None):
    collector = collector or NetworkCollector(protocols=("tcp",))
    cfg = SentinelConfig.model_validate({"collectors": {"poll_interval_seconds": .01},
                                        "storage": {"path": str(tmp_path / "test.db")}})
    runtime = SentinelRuntime(cfg, collectors=[collector])
    runtime.start()
    return runtime, collector


@pytest.mark.parametrize("repetition", range(10))
def test_corrected_runtime_loopback_repeated(tmp_path, repetition):
    class ControlledCollector(NetworkCollector):
        def _poll(self):
            first_poll.set()
            if not release.wait(4):
                raise RuntimeError("first poll did not receive test release")
            return super()._poll()

    first_poll, release, waited = Event(), Event(), Event()
    runtime, collector = start_network(tmp_path, ControlledCollector(protocols=("tcp",)))
    result = {}

    def pause(interval):
        waited.set()
        sleep(interval)

    def check():
        result.update(wait_for_baseline(runtime, collector, sleep=pause))

    waiter = Thread(target=check, daemon=True)
    try:
        assert first_poll.wait(4)
        assert collector.health.polls == 1 and runtime.loops == 0
        waiter.start()
        assert waited.wait(4)
        assert not result
        release.set()
        waiter.join(4)
        assert result["status"] == "ready" and result["completed_runtime_loops"] >= 1
        network = {}
        observe_loopback(runtime, collector, network)
        assert network["status"] == "observed", network
        assert len(network["procfs_rows"]) == 2
        assert len(network["stored_observations"]) == 2
        assert all(e["metadata"]["baseline"] is False for e in network["stored_observations"])
    finally:
        release.set()
        if waiter.is_alive():
            waiter.join(5)
        assert runtime.stop(5)
        runtime.storage.close()


def test_visible_sockets_without_pipeline_observation_remain_failed(tmp_path):
    class BaselineOnly(NetworkCollector):
        def _poll(self):
            super()._poll()
            return []

    runtime, collector = start_network(tmp_path, BaselineOnly(protocols=("tcp",)))
    try:
        assert wait_for_baseline(runtime, collector)["status"] == "ready"
        network = {}
        observe_loopback(runtime, collector, network, timeout=.2)
        assert network["status"] == "timeout"
        assert network["procfs_rows"] and not network["matching_event_ids"]
    finally:
        assert runtime.stop(5)
        runtime.storage.close()


def test_sqlite_matching_rejects_wrong_endpoint_old_or_baseline_rows(tmp_path):
    storage = Storage(tmp_path / "matching.db")
    now = utcnow()
    endpoint = {"local_ip": "127.0.0.1", "local_port": 12345, "remote_ip": "127.0.0.1",
                "remote_port": 45678, "inode": 111}
    valid = endpoint | {"proto": "tcp", "remote_scope": "loopback", "baseline": False, "state": "ESTABLISHED"}
    for name, changes in (("hit", {}), ("wrong-port", {"local_port": 12346}), ("other-ip", {"local_ip": "127.0.0.2"}),
                          ("other-inode", {"inode": 112}), ("baseline", {"baseline": True}),
                          ("not-established", {"state": "SYN_SENT"}), ("old", {})):
        stamp = now - timedelta(seconds=1) if name == "old" else now
        storage.store_event(SecurityEvent(event_id=name, event_type="network.connection", timestamp=stamp,
                                          source="network", target="127.0.0.1:45678", metadata=valid | changes))
    storage.flush()
    storage.close()
    with read_only(storage.path) as reader:
        assert [r["event_id"] for r in matching_events(reader, [endpoint], now.isoformat())] == ["hit"]


@pytest.fixture
def gate_record():
    endpoint = {"local_ip": "127.0.0.1", "local_port": 41001, "remote_ip": "127.0.0.1",
                "remote_port": 42001, "inode": 111}
    reverse = {"local_ip": endpoint["remote_ip"], "local_port": endpoint["remote_port"],
               "remote_ip": endpoint["local_ip"], "remote_port": endpoint["local_port"], "inode": 222}
    source = {"status": "pass", "manifest_sha256": "x"}
    return {"network": {"status": "observed", "matching_event_ids": ["net-id"],
                        "expected_endpoints": [endpoint, reverse],
                        "procfs_rows": [e | {"state": "ESTABLISHED"} for e in (endpoint, reverse)]},
            "network_baseline": {"status": "ready"}, "environment": {"valid": True},
            "cn_proc_self_test": True, "service": {"exit_code": 0}, "source_before": source,
            "source_after": source.copy(), "expected_manifest_sha256": "x", "errors": [],
            "sqlite": {"integrity": True, "service_incidents": [{"incident_id": "own", "identity_verified": True}],
                       "network_rows": [{"event_id": "net-id"}],
                       "policy_decisions": [{"incident_id": "own", "mode": "audit", "action": "LOG", "executed": 1}]},
            "shutdown_complete": True, "final_status": {"policy": {"mode": "audit"}, "shutdown": {"state": "complete",
            "failures": [], "collector_pending": 0, "fabric_pending": 0, "storage_pending": 0}}}


def test_audit_logging_is_allowed_but_executed_containment_is_not(gate_record):
    assert all(smoke.assess(gate_record).values())
    decision = gate_record["sqlite"]["policy_decisions"][0]
    decision["action"] = "BLOCK"
    assert not smoke.assess(gate_record)["audit_no_executed_response"]
    decision["executed"] = 0
    assert all(smoke.assess(gate_record).values())


@pytest.mark.parametrize("lost", ["network-timeout", "sqlite-observation", "before-source", "after-source",
                                  "identity", "sqlite-integrity", "shutdown", "missing-sen-103"])
def test_individually_missing_gates_cannot_pass(gate_record, lost):
    if lost == "network-timeout":
        gate_record["network"]["status"] = "timeout"
    elif lost == "sqlite-observation":
        gate_record["sqlite"]["network_rows"].clear()
    elif lost in ("before-source", "after-source"):
        gate_record[f"source_{lost.split('-')[0]}"]["manifest_sha256"] = "different"
    elif lost == "identity":
        gate_record["sqlite"]["service_incidents"][0]["identity_verified"] = False
    elif lost == "sqlite-integrity":
        gate_record["sqlite"]["integrity"] = False
    elif lost == "missing-sen-103":
        gate_record["sqlite"]["service_incidents"].clear()
    else:
        gate_record["final_status"]["shutdown"]["storage_pending"] = 1
    assert not all(smoke.assess(gate_record).values())


def test_readback_verifies_persisted_exact_service_pair(tmp_path):
    cfg = SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": True}},
        "storage": {"path": str(tmp_path / "pair.db"), "store_baseline_events": True}})
    runtime = SentinelRuntime(cfg, collectors=[])
    stamp = utcnow()
    service, shell = "/tmp/owned-test/nginx", "/tmp/owned-test/dash"
    runtime.ingest([
        SecurityEvent(event_type="process.created", timestamp=stamp, pid=400, process_name="nginx", source="fixture",
                      metadata={"exe": service, "starttime": 1, "continuity_generation": 0}),
        SecurityEvent(event_type="process.created", timestamp=stamp + timedelta(seconds=1), pid=401, ppid=400,
                      process_name="dash", source="fixture",
                      metadata={"exe": shell, "starttime": 2, "parent_starttime": 1, "continuity_generation": 0})])
    runtime.storage.close()
    result = smoke.readback(Path(cfg.storage.path), {"pid": 400, "shell": shell, "service": service}, {})
    assert result["integrity"] and len(result["service_incidents"]) == 1
    assert result["service_incidents"][0]["identity_verified"]
    assert result["service_incidents"][0]["anchor_key"] == "process:401:2"
    assert result["policy_decisions"][0]["action"] == "LOG" and result["policy_decisions"][0]["executed"] == 1


def test_wsl_cli_refuses_native_and_preserves_failed_report(tmp_path):
    if "microsoft" not in smoke.platform.release().lower():
        pytest.skip("requires WSL")
    output = tmp_path / "refused"
    process = subprocess.run([sys.executable, "-B", smoke.__file__, "--out", str(output),
                              "--manifest-sha256", "0" * 64], capture_output=True, text=True, timeout=10)
    assert process.returncode == 2, process.stderr
    report = smoke.json.loads((output / "smoke.json").read_text())
    assert report["gates"]["native_environment"] is False and not report["pass"]
    assert report["network"]["status"] == "not_run" and not (output / "smoke.db").exists()
