from __future__ import annotations

import json
import socket
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from sentinel.config import SentinelConfig
from sentinel.schema import EventType, SecurityEvent
from sentinel.synthetic_ingress import SyntheticIngressServer


def _envelope() -> dict:
    return {
        "event": {
            "event_type": EventType.PROCESS_OBSERVED.value,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "pid": 1234,
            "uid": 1000,
            "process_name": "python3",
            "source": "untrusted-client-value",
            "metadata": {"starttime": 456},
        },
        "provenance": {
            "run_id": "run-123",
            "profile": "low_suspicion",
            "risk_category": "low_suspicion",
            "scenario_id": "low.process",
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
    server = SyntheticIngressServer(path, lambda event: published.append(event) is None)
    server.start()
    try:
        result = _send(path, _envelope())
        assert result["accepted"] is True
        assert len(published) == 1
        event = published[0]
        assert event.source == "synthetic_ingress"
        assert event.metadata["synthetic"] is True
        assert event.metadata["synthetic_provenance"]["run_id"] == "run-123"
        assert event.metadata["synthetic_provenance"]["scenario_id"] == "low.process"
        assert server.diagnostics()["accepted"] == 1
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
