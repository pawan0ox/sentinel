"""Bounded operator-facing projections. Stored evidence is untouched."""
from __future__ import annotations

from copy import deepcopy
from pathlib import PurePosixPath
import re

PROCESS_KEY = re.compile(r"process:([1-9][0-9]{0,9}):([0-9]{1,19})")


def pick(value: dict, names: str) -> dict:
    return {name: value[name] for name in names.split() if name in value}


def event(row: dict) -> dict:
    projected = pick(row, "event_id timestamp event_type category pid ppid uid process_name source priority")
    metadata = pick(row.get("metadata", {}), "starttime parent_starttime identity identity_attribution attribution "
                    "continuity_generation kernel_timestamp_ns metadata_availability synthetic ruid euid rgid egid")
    for key in ("exe",):
        raw = row.get("metadata", {}).get(key)
        if isinstance(raw, str):
            metadata[key] = PurePosixPath(raw).name
    if isinstance(row.get("target"), str):
        projected["target"] = (PurePosixPath(row["target"]).name
                               if row["category"] in ("file", "process") else None)
    return projected | {"metadata": metadata}


def graph(value: dict | None) -> dict | None:
    if value is None:
        return None
    nodes = value["nodes"]
    keys = {node["key"]: node["key"] if PROCESS_KEY.fullmatch(node["key"]) else f"node:{i}"
            for i, node in enumerate(nodes)}
    output = []
    for node in nodes:
        kind = node["kind"]
        label = (node["label"] if kind == "process" else
                 PurePosixPath(node["label"]).name if kind == "file" else kind.replace("_", " ").title())
        output.append(pick(node, "kind first_seen last_seen") | {
            "key": keys[node["key"]], "label": label,
            "attrs": pick(node["attrs"], "pid ppid starttime uid identity identity_attribution"),
        })
    edges = [pick(edge, "relation timestamp confidence event_id")
             | {"src": keys[edge["src"]], "dst": keys[edge["dst"]]}
             for edge in value["edges"] if edge["src"] in keys and edge["dst"] in keys]
    return {"nodes": output, "edges": edges, "truncated": value.get("truncated", False)}


def status(stored: dict) -> dict:
    result = pick(stored, "started_at running stale loops loop_errors last_loop_ms delivery shutdown normalizer fabric context policy")
    # Expose only the process identity generation required by the synthetic demo client.
    # The full registry snapshot can contain host-specific process details and must stay private.
    process_telemetry = stored.get("process_telemetry") or {}
    registry = process_telemetry.get("registry") or {}
    result["process_telemetry"] = {
        "registry": pick(registry, "continuity_generation"),
    }
    # Expose bounded TPAD worker/recorder counters without host paths or error strings.
    tpad = stored.get("tpad", {})
    result["tpad"] = pick(tpad, "events_enqueued queue_dropped events_processed processing_errors shutdown_discarded queue_depth queue_capacity worker_running")
    recorder = stored.get("tpad_dataset", {})
    result["tpad_dataset"] = {
        "enabled": bool(recorder.get("enabled", False)),
        "diagnostics": pick(
            recorder.get("diagnostics") or {},
            "enqueued written queue_dropped invalid_events write_errors shutdown_discarded queue_depth queue_capacity writer_failed",
        ),
    }
    source = stored.get("storage", {})
    result["storage"] = pick(source, "events incidents detections policy_decisions delivery")
    # Project diagnostics explicitly so health exposes availability and counters without host-specific detail.
    result["collectors"] = []
    for collector in stored.get("collectors", []):
        value = pick(collector, "name status observations polls errors last_poll")
        diag = collector.get("diagnostics", {})
        if diag:
            safe = pick(diag, "source namespace_compatible connected queue loss sequence reconciliation epochs")
            if "transport" in diag:
                safe["transport"] = pick(diag["transport"], "enobufs socket_failures truncated_datagrams")
                safe["transport"]["socket"] = pick(diag["transport"].get("socket", {}), "status drops rcvbuf_effective")
            value["diagnostics"] = safe
        result["collectors"].append(value)
    if "fabric" in result:
        fabric = deepcopy(result["fabric"])
        for subscriber in fabric.get("subscribers", []):
            subscriber.pop("last_error", None)
        result["fabric"] = fabric
    if "shutdown" in result:
        result["shutdown"] = pick(result["shutdown"], "state collector_pending fabric_pending storage_pending wait_timeouts")
    return result
