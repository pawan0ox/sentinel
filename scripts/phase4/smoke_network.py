"""Observe a fresh, owned TCP connection through the unchanged live network pipeline."""
from __future__ import annotations

from contextlib import ExitStack, closing
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sqlite3
import time

from sentinel.collectors.network import NetworkCollector, parse_table

BASELINE_TIMEOUT = 5.0
OBSERVATION_TIMEOUT = 5.0
POLL_INTERVAL = 0.05
LOOPBACK = "127.0.0.1"


def utc_stamp():
    return datetime.now(timezone.utc).isoformat()


def read_only(database):
    return closing(sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1))


def tcp_rows(collector):
    text = (collector.proc_root / "net" / "tcp").read_text()
    if not text.splitlines() or text.splitlines()[0].split()[:4] != ["sl", "local_address", "rem_address", "st"]:
        raise ValueError("unexpected IPv4 TCP procfs header")
    return parse_table(text, "tcp")


def snapshot(runtime, collector):
    # CollectorHealth.polls counts attempts before _poll() starts. A completed
    # runtime loop means the synchronous collector calls and SQLite flush returned.
    completed = runtime.loops
    return {"completed_runtime_loops": completed, "runtime_loop_errors": runtime.loop_errors,
            "collector": collector.health.to_dict() if collector is not None else None}


def wait_for_baseline(runtime, collector, *, timeout=BASELINE_TIMEOUT, clock=time.monotonic, sleep=time.sleep):
    started = clock()
    deadline = started + timeout
    while True:
        info = snapshot(runtime, collector)
        health = info["collector"]
        reason = None
        if collector is None:
            reason = "network collector unavailable"
        elif collector.emit_baseline or "tcp" not in collector.protocols:
            reason = "expected IPv4 TCP with baseline emission disabled"
        elif health["status"] != "running" or health["errors"] or info["runtime_loop_errors"]:
            reason = "network collector or runtime unhealthy"
        elif info["completed_runtime_loops"] and health["polls"]:
            try:
                tcp_rows(collector)
            except (OSError, ValueError) as exc:
                reason = f"IPv4 TCP table unavailable: {exc}"
            if reason is None and clock() < deadline:
                return {**info, "status": "ready", "elapsed_s": clock() - started, "time": utc_stamp(),
                        "procfs_tcp_readable": True, "baseline_emission": collector.emit_baseline}
        remaining = deadline - clock()
        if reason is not None or remaining <= 0:
            return {**info, "status": "failed" if reason else "timeout", "reason": reason or "baseline deadline expired",
                    "elapsed_s": clock() - started, "time": utc_stamp()}
        sleep(min(POLL_INTERVAL, remaining))


def socket_identity(sock):
    local_ip, local_port = sock.getsockname()
    remote_ip, remote_port = sock.getpeername()
    # The open fd supplies the exact inode in the kernel TCP table.
    inode = os.fstat(sock.fileno()).st_ino
    return {"local_ip": local_ip, "local_port": local_port, "remote_ip": remote_ip,
            "remote_port": remote_port, "inode": inode}


def endpoint_key(record):
    return tuple(record.get(k) for k in ("local_ip", "local_port", "remote_ip", "remote_port", "inode"))


def matching_events(connection, expected, created_at):
    targets = sorted({f"{e['remote_ip']}:{e['remote_port']}" for e in expected})
    if not targets:
        return []
    placeholders = ",".join("?" for _ in targets)
    keys = {endpoint_key(e) for e in expected}
    connection.row_factory = sqlite3.Row
    rows = connection.execute(
        f"SELECT event_id,timestamp,pid,uid,source,target,metadata FROM events "
        f"WHERE event_type='network.connection' AND source='network' AND timestamp>=? "
        f"AND target IN ({placeholders}) ORDER BY timestamp,event_id",
        (created_at, *targets))
    hits = []
    for row in rows:
        meta = json.loads(row["metadata"])
        if (meta.get("proto") == "tcp" and meta.get("remote_scope") == "loopback"
                and meta.get("baseline") is False and meta.get("state") == "ESTABLISHED"
                and endpoint_key(meta) in keys and type(meta.get("inode")) is int):
            hits.append({**dict(row), "metadata": meta})
    return hits


def observe_loopback(runtime, collector: NetworkCollector, evidence, *, timeout=OBSERVATION_TIMEOUT):
    """Keep both endpoints alive until real stored evidence arrives or the deadline expires."""
    started = time.monotonic()
    evidence["status"] = "working"
    evidence["before_creation"] = snapshot(runtime, collector)
    health = evidence["before_creation"]["collector"]
    if (health["status"] != "running" or health["errors"] or evidence["before_creation"]["runtime_loop_errors"]
            or not evidence["before_creation"]["completed_runtime_loops"] or not health["polls"]):
        evidence.update(status="failed", reason="network baseline no longer healthy")
        return
    evidence["created_at"] = utc_stamp()
    try:
        with ExitStack() as stack:
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            listener.settimeout(2.0)
            client = stack.enter_context(socket.create_connection(listener.getsockname(), timeout=2.0))
            accepted = stack.enter_context(listener.accept()[0])
            expected = [socket_identity(s) for s in (client, accepted)]
            evidence.update(test_port=listener.getsockname()[1], expected_endpoints=expected,
                            connected_at=utc_stamp(), procfs_rows=[], stored_observations=[], matching_event_ids=[])
            keys = {endpoint_key(e) for e in expected}
            deadline = time.monotonic() + timeout
            with read_only(runtime.storage.path) as db:
                while time.monotonic() < deadline:
                    evidence["after_creation"] = snapshot(runtime, collector)
                    last = evidence["after_creation"]
                    health = last["collector"]
                    if health["status"] != "running" or health["errors"] or last["runtime_loop_errors"]:
                        evidence.update(status="failed", reason="network collector or runtime unhealthy during observation")
                        return
                    seen = [asdict(e) for e in tcp_rows(collector)
                            if e.state == "ESTABLISHED" and endpoint_key(asdict(e)) in keys]
                    hits = matching_events(db, expected, evidence["created_at"])
                    evidence.update(procfs_rows=seen, stored_observations=hits,
                                    matching_event_ids=[e["event_id"] for e in hits])
                    if (len({endpoint_key(e) for e in seen}) == len(keys) and hits
                            and last["collector"]["polls"] > evidence["before_creation"]["collector"]["polls"]
                            and time.monotonic() < deadline):
                        evidence["status"] = "observed"
                        return
                    time.sleep(max(0, min(POLL_INTERVAL, deadline - time.monotonic())))
            evidence.update(status="timeout", reason="deadline expired waiting for owned TCP endpoints and SQLite evidence")
    finally:
        evidence.update(elapsed_s=time.monotonic() - started, finished_at=utc_stamp())
