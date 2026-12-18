#!/usr/bin/env python3
"""Send a clearly labelled synthetic SEN-105 chain through the live Sentinel pipeline.

This verifies synthetic ingress -> USEF -> Context -> BehaviourDetector ->
IncidentEngine -> SQLite/API. It does NOT generate or claim real OS telemetry.
Run only against the dedicated config/phase6-incident-demo.yaml profile.
"""
from __future__ import annotations

import json
import os
import socket
import struct
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = "http://127.0.0.1:8765"
SOCKET_PATH = Path.home() / ".local/share/sentinel/synthetic-ingress.sock"
RULE_ID = "SEN-105"


def get_json(path: str):
    request = urllib.request.Request(BASE + path, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.loads(response.read())


def proc_starttime(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    # comm is parenthesized and may itself contain spaces or ')'.
    return int(raw[raw.rfind(")") + 2:].split()[19])


def send_event(sock: socket.socket, event: dict, provenance: dict) -> dict:
    envelope = {"event": event, "provenance": provenance}
    sock.sendall(json.dumps(envelope, separators=(",", ":")).encode() + b"\n")
    stream = sock.makefile("rb")
    line = stream.readline(8192)
    if not line:
        raise RuntimeError("synthetic ingress closed the connection without a reply")
    reply = json.loads(line)
    if not reply.get("accepted"):
        raise RuntimeError(f"synthetic ingress rejected event: {reply}")
    return reply


def main() -> int:
    health = get_json("/api/health")
    if health.get("status") != "ok" or health.get("runtime_attached") is not True:
        raise RuntimeError(f"API is not attached to a live runtime: {health}")

    status = get_json("/api/status")
    if status.get("running") is not True:
        raise RuntimeError("Sentinel runtime is not running")
    if status.get("policy", {}).get("mode") != "audit":
        raise RuntimeError("Refusing demo: policy mode must be audit")

    registry = status.get("process_telemetry", {}).get("registry") or {}
    generation = registry.get("continuity_generation")
    if type(generation) is not int:
        raise RuntimeError(
            "Runtime status does not expose process identity continuity_generation. "
            "Update to the incident-demo branch and restart Sentinel."
        )

    pid, uid, ppid = os.getpid(), os.getuid(), os.getppid()
    starttime = proc_starttime(pid)
    run_id = uuid.uuid4().hex
    provenance = {
        "run_id": run_id,
        "profile": "medium_suspicion",
        "risk_category": "medium_suspicion",
        "scenario_id": "medium.loopback_connection_burst",
    }
    common = {
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "process_name": "bash",
        "source": "synthetic_ingress",
    }
    first_time = datetime.now(timezone.utc)
    identity_metadata = {
        "starttime": starttime,
        "continuity_generation": generation,
        "identity": "pid+starttime",
        "identity_attribution": "exact",
        "exe": "/tmp/sentinel-lab/bin/bash",
    }
    process_event = {
        **common,
        "timestamp": first_time.isoformat(),
        "event_type": "process.created",
        "target": "/tmp/sentinel-lab/bin/bash",
        "metadata": identity_metadata,
    }
    network_event = {
        **common,
        "timestamp": (first_time + timedelta(milliseconds=10)).isoformat(),
        "event_type": "network.connection",
        "target": "127.0.0.1:9",
        "metadata": {
            **identity_metadata,
            "attribution": "identity_verified",
            "direction": "outbound",
            "remote_scope": "loopback",
            "baseline": False,
            "synthetic_note": "No socket was opened; this is an explicitly labelled pipeline test.",
        },
    }

    if not SOCKET_PATH.is_socket():
        raise RuntimeError(
            f"Synthetic ingress socket not found: {SOCKET_PATH}. "
            "Start Sentinel with config/phase6-incident-demo.yaml."
        )

    # The ingress server accepts exactly one newline-delimited event per connection.
    def submit(event: dict) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(str(SOCKET_PATH))
            return send_event(client, event, provenance)

    process_reply = submit(process_event)
    network_reply = submit(network_event)

    print("Accepted by synthetic ingress:")
    print("  process.created:", process_reply["event_id"])
    print("  network.connection:", network_reply["event_id"])
    print("Waiting for the live pipeline to persist the incident...")

    deadline = time.monotonic() + 8
    incident = None
    while time.monotonic() < deadline:
        for row in get_json("/api/incidents"):
            if RULE_ID in row.get("rule_ids", []):
                detail = get_json(f"/api/incidents/{row['incident_id']}")
                evidence_ids = {event.get("event_id") for event in detail.get("events", [])}
                synthetic_evidence = any(
                    event.get("metadata", {}).get("synthetic") is True
                    for event in detail.get("events", [])
                )
                if ({process_reply["event_id"], network_reply["event_id"]} <= evidence_ids
                        and synthetic_evidence):
                    incident = detail
                    break
        if incident:
            break
        time.sleep(0.25)

    if incident is None:
        current = get_json("/api/status")
        raise RuntimeError(
            "Events were accepted, but no SEN-105 incident containing this run_id "
            f"appeared within 8 seconds. Detection={current.get('detection')}; "
            f"incidents={current.get('incidents')}"
        )

    print("\nINCIDENT CREATED AND PERSISTED")
    print("  incident_id:", incident["incident_id"])
    print("  title:", incident["title"])
    print("  status:", incident["status"])
    print("  severity/band:", incident.get("severity"))
    print("  score:", (incident.get("score") or {}).get("total"))
    print("  rule_ids:", incident.get("rule_ids"))
    print("  events:", len(incident.get("events", [])))
    print("  synthetic:", any(
        event.get("metadata", {}).get("synthetic") is True
        for event in incident.get("events", [])
    ))
    print(f"\nOpen the dashboard at http://127.0.0.1:5173 and inspect incident {incident['incident_id']}.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, urllib.error.URLError, ValueError, KeyError) as exc:
        raise SystemExit(f"DEMO FAILED: {exc}")
