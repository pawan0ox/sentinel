from __future__ import annotations

import json
import os
import socket
import time
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from sentinel.config import SentinelConfig
from sentinel.schema import EventType, SecurityEvent
from sentinel.context import ContextEngine
from sentinel.fabric import EventFabric, STAGE_CONTEXT
from sentinel.synthetic_ingress import SyntheticIngressServer
from sentinel.runtime import SentinelRuntime


def _proc_identity(pid: int) -> tuple[int, int]:
    raw = open(f"/proc/{pid}/stat", encoding="utf-8").read()
    fields = raw[raw.rfind(")") + 2:].split()
    return int(fields[1]), int(fields[19])


def _envelope(event_type: str = EventType.PROCESS_OBSERVED.value, target: str | None = None) -> dict:
    pid = os.getpid()
    ppid, starttime = _proc_identity(pid)
    process_name = open("/proc/self/comm", encoding="utf-8").read().strip()
    return {
        "event": {
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "pid": pid,
            "ppid": ppid,
            "uid": os.getuid(),
            "process_name": process_name,
            "source": "untrusted-client-value",
            "target": target,
            "metadata": {"starttime": starttime, "attribution": "identity_verified"},
        },
        "provenance": {
            "run_id": "run-123",
            "profile": "low_suspicion",
            "risk_category": "low_suspicion",
            "scenario_id": "low.unusual_file_churn",
        },
    }


def _send(path, envelope):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect(str(path))
        client.sendall(json.dumps(envelope).encode() + b"\n")
        return json.loads(client.makefile("rb").readline())


def test_ingress_validates_and_marks_event_before_usef_publish(tmp_path):
    path = tmp_path / "sentinel.sock"
    published: list[SecurityEvent] = []
    fabric = EventFabric()
    context = ContextEngine()
    fabric.subscribe("context-engine", context.handle, stage=STAGE_CONTEXT, causal=True)

    def publish(event):
        published.append(event)
        return fabric.publish(event)

    server = SyntheticIngressServer(path, publish)
    server.start()
    try:
        result = _send(path, _envelope())
        assert result["accepted"] is True
        fabric.dispatch()
        file_result = _send(path, _envelope(EventType.FILE_CREATED.value, "/tmp/synthetic-file.txt"))
        assert file_result["accepted"] is True
        fabric.dispatch()
        assert len(published) == 2
        event = published[0]
        assert event.source == "synthetic_ingress"
        assert event.metadata["synthetic"] is True
        assert event.metadata["synthetic_provenance"]["run_id"] == "run-123"
        assert event.metadata["synthetic_provenance"]["scenario_id"] == "low.unusual_file_churn"
        process_key = context.process_key(os.getpid())
        assert process_key is not None
        assert any(
            edge.relation == "created" and edge.dst == "file:/tmp/synthetic-file.txt"
            for edge in context.graph.out_edges(process_key)
        )
        assert server.diagnostics()["accepted"] == 2
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        server.stop()
    assert not path.exists()


def test_ingress_rejects_missing_provenance(tmp_path):
    path = tmp_path / "sentinel.sock"
    server = SyntheticIngressServer(path, lambda event: True)
    server.start()
    try:
        envelope = _envelope()
        del envelope["provenance"]["scenario_id"]
        result = _send(path, envelope)
        assert result["accepted"] is False
        assert server.diagnostics()["rejected"] == 1
    finally:
        server.stop()


def test_ingress_rejects_invalid_security_event(tmp_path):
    path = tmp_path / "sentinel.sock"
    server = SyntheticIngressServer(path, lambda event: True)
    server.start()
    try:
        envelope = _envelope()
        envelope["event"]["event_type"] = "not.a.real.event"
        result = _send(path, envelope)
        assert result["accepted"] is False
        assert server.diagnostics()["rejected"] == 1
    finally:
        server.stop()


def test_synthetic_ingress_requires_audit_policy():
    with pytest.raises(ValidationError, match="requires policy enforcement mode 'audit'"):
        SentinelConfig.model_validate({
            "synthetic_ingress": {"enabled": True},
            "policy": {"enforcement": {"mode": "enforce"}},
        })


def test_synthetic_ingress_defaults_disabled():
    assert SentinelConfig().synthetic_ingress.enabled is False



def test_runtime_publishes_synthetic_events_into_live_context(tmp_path):
    socket_path = tmp_path / "runtime.sock"
    cfg = SentinelConfig.model_validate({
        "synthetic_ingress": {"enabled": True, "socket_path": str(socket_path)},
        "storage": {"path": str(tmp_path / "sentinel.db")},
        "collectors": {"poll_interval_seconds": 0.01},
    })
    runtime = SentinelRuntime(cfg, collectors=[])
    runtime.start()
    try:
        result = _send(socket_path, _envelope())
        assert result["accepted"] is True
        deadline = time.monotonic() + 2.0
        while runtime.context.process_key(os.getpid()) is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert runtime.context.process_key(os.getpid()) == f"process:{os.getpid()}:{_proc_identity(os.getpid())[1]}"
        assert runtime.synthetic_ingress.diagnostics()["accepted"] == 1
    finally:
        assert runtime.stop(timeout=5.0)
