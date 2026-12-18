#!/usr/bin/env python3
"""Submit one labelled background/low-suspicion event; no incident is expected.

This is a synthetic pipeline sanity check, not real OS telemetry or an attack.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

BASE = "http://127.0.0.1:8765"
SOCKET_PATH = Path.home() / ".local/share/sentinel/synthetic-ingress.sock"

PROFILES = {
    "background": {
        "risk_category": "acceptable",
        "scenario_id": "acceptable.short_process",
        "exe": "/usr/bin/python3",
    },
    "low_suspicion": {
        "risk_category": "low_suspicion",
        "scenario_id": "low.short_process_burst",
        "exe": "/tmp/sentinel-lab/bin/python3",
    },
}


def get_json(path: str):
    with urllib.request.urlopen(BASE + path, timeout=3) as response:
        return json.loads(response.read())


def current_starttime(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    return int(raw[raw.rfind(")") + 2:].split()[19])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=PROFILES, nargs="?", default="background")
    args = parser.parse_args()
    selected = PROFILES[args.profile]

    health = get_json("/api/health")
    status = get_json("/api/status")
    if health.get("status") != "ok" or health.get("runtime_attached") is not True:
        raise RuntimeError("Sentinel API is not attached to a running runtime")
    if status.get("running") is not True or status.get("policy", {}).get("mode") != "audit":
        raise RuntimeError("Runtime must be running with policy mode audit")
    generation = (status.get("process_telemetry", {}).get("registry") or {}).get("continuity_generation")
    if type(generation) is not int:
        raise RuntimeError("Process identity continuity generation is unavailable")
    if not SOCKET_PATH.is_socket():
        raise RuntimeError(f"Synthetic ingress socket not found: {SOCKET_PATH}")

    pid, uid, ppid = os.getpid(), os.getuid(), os.getppid()
    starttime = current_starttime(pid)
    run_id = uuid.uuid4().hex
    provenance = {
        "run_id": run_id,
        "profile": args.profile,
        "risk_category": selected["risk_category"],
        "scenario_id": selected["scenario_id"],
    }
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "process.created",
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "process_name": "python3",
        "source": "synthetic_ingress",
        "target": selected["exe"],
        "metadata": {
            "exe": selected["exe"],
            "starttime": starttime,
            "continuity_generation": generation,
            "identity": "pid+starttime",
            "identity_attribution": "exact",
        },
    }

    envelope = {"event": event, "provenance": provenance}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(SOCKET_PATH))
        client.sendall(json.dumps(envelope, separators=(",", ":")).encode() + b"\n")
        reply = json.loads(client.makefile("rb").readline(8192))
    if not reply.get("accepted"):
        raise RuntimeError(f"Ingress rejected event: {reply}")

    before = {row["incident_id"] for row in get_json("/api/incidents")}
    time.sleep(2)
    after_rows = get_json("/api/incidents")
    new_incidents = [row for row in after_rows if row["incident_id"] not in before]

    print(f"Submitted synthetic {args.profile} event.")
    print("Event ID:", reply["event_id"])
    print("Simulated executable:", selected["exe"])
    print("Synthetic provenance:", args.profile, "/", selected["scenario_id"])
    print("New incidents:", len(new_incidents))
    if new_incidents:
        print("Unexpected new incidents:")
        print(json.dumps(new_incidents, indent=2))
        return 2
    print("Expected result: event accepted; no incident created from this single event.")
    print("This demonstrates that one event alone is insufficient evidence for a behavioural chain.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        raise SystemExit(f"BASELINE DEMO FAILED: {exc}")
