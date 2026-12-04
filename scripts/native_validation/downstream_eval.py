"""Verify recorded downstream evidence against independently recorded test-owned process identities."""
from collections import Counter
import math
import json
from pathlib import Path


def read_sqlite(path: Path) -> tuple[dict, int]:
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as reader:
        reader.row_factory = sqlite3.Row
        return {
            "events": [{"event_id": row[0], "pid": row[1], "starttime": json.loads(row[2]).get("starttime")}
                       for row in reader.execute("SELECT event_id,pid,metadata FROM events ORDER BY event_id")],
            "incidents": [json.loads(row[0]) for row in reader.execute("SELECT data FROM incidents ORDER BY incident_id")],
            "detections": [dict(row) for row in reader.execute("SELECT detection_id,rule_id,incident_id FROM detections ORDER BY detection_id")],
            "links": [list(row) for row in reader.execute("SELECT incident_id,event_id FROM incident_events ORDER BY incident_id,event_id")],
        }, reader.execute("SELECT COUNT(*) FROM policy_decisions WHERE action='BLOCK' AND executed<>0").fetchone()[0]


def verify_downstream(raw):
    observations = raw["observations"]
    events = raw["events"]
    detections = raw["detections"]
    nodes = raw["nodes"]
    edges = raw["edges"]
    saved = raw["sqlite"]
    saved_links = {tuple(link) for link in saved["links"]}
    traces = []
    for child in raw["children"]:
        pid, start = child["pid"], child.get("gt_starttime")
        ppid, parent_start = child.get("expected_ppid"), child.get("parent_starttime")
        rule = child["rule"]
        key = f"process:{pid}:{start}"
        parent = f"process:{ppid}:{parent_start}"
        kernel_types = {kind for kind, number, _, _, receipt, *_ in raw["kernel"]
                        if number == pid and child["t_spawn_ns"] <= receipt <= child["t_reap_ns"] + 5_000_000_000}
        observed = [o for o in observations if o["kind"] == "proc.exec" and o["data"].get("pid") == pid
                    and o["data"].get("starttime") == start and o["data"].get("name") == child["expected_name"]]
        accepted = [e for e in events if e["pid"] == pid and e["metadata"].get("starttime") == start
                    and e["event_type"] == "process.created" and e["process_name"] == child["expected_name"]]
        event_ids = {e["event_id"] for e in accepted}
        matches = [d for d in detections if d["rule_id"] == rule and d["anchor_pid"] == pid
                   and event_ids.intersection(d["event_ids"])]
        ids = {d["detection_id"] for d in matches}
        rows = [d for d in saved["detections"] if d["detection_id"] in ids and d["rule_id"] == rule]
        incidents = {d["incident_id"] for d in rows}
        persisted = [i for i in saved["incidents"] if i["incident_id"] in incidents and i["anchor_key"] == key]
        stored_events = {e["event_id"] for e in saved["events"] if e["pid"] == pid and e["starttime"] == start}
        score = (persisted[0].get("score") or {}).get("total") if len(persisted) == 1 else None
        checks = {
            "ground_truth": type(start) is int and isinstance(child["expected_name"], str)
            and (rule != "SEN-003" or (type(parent_start) is int and child.get("gt_ppid") == ppid)),
            "kernel_exec_and_exit": {"exec", "exit"} <= kernel_types,
            "collector_exact_image": bool(observed),
            "normalized_and_usef_exact_identity": bool(accepted),
            "graph_exact_node": key in nodes and nodes[key]["attrs"].get("identity_starttime") == start,
            "parent_child_edge": rule != "SEN-003" or any(
                e["src"] == parent and e["dst"] == key and e["relation"] == "spawned" for e in edges),
            "rule_detection_count": len(matches) == 1,
            "sqlite_detection_and_incident": len(rows) == len(persisted) == 1,
            "sqlite_event_link": any((incident, event_id) in saved_links
                                     for incident in incidents for event_id in event_ids & stored_events),
            "persisted_score": type(score) in (int, float) and math.isfinite(score) and score > 0,
        }
        traces.append({"pid": pid, "starttime": start, "rule": rule, "checks": checks,
                       "kernel_types": sorted(kernel_types), "event_ids": sorted(event_ids),
                       "detection_count": len(matches), "incident_ids": sorted(incidents), "score": score})
    status = raw["status"]
    delivery, storage, fabric = status["delivery"], status["storage"]["delivery"], status["fabric"]
    totals = Counter(c["rule"] for c in raw["children"])
    global_checks = {
        "workload_counts": dict(totals) == {"SEN-003": raw["expected_per_rule"], "SEN-006": raw["expected_per_rule"]},
        "audit_policy": status["policy"]["mode"] == "audit" and not raw["executed_responses"],
        "completed_shutdown": status["shutdown"]["state"] == "complete",
        "no_pending_work": fabric["pending"] == storage["pending"] == raw["collector_pending"] == 0,
        "no_normalization_or_publication_failure": delivery["translation_failed"] == delivery["publication_failed"] == 0,
        "no_fabric_or_subscriber_failure": fabric["dropped"] == fabric["fanout"]["partial"] == fabric["fanout"]["failed"] == 0,
        "no_persistence_failure": storage["flush_errors"] == storage["incident_write_errors"]
        == storage["decision_write_errors"] == storage["rejected"] == 0,
        "no_detection_or_listener_failure": status["detection"]["listener_errors"] == status["incidents"]["listener_errors"] == 0
        and status["policy"]["listener_errors"] == 0 and not any(status["detection"]["rule_errors"].values()),
    }
    return {"schema": "phase3d7-downstream-v1", "traces": traces, "checks": global_checks,
            "passed": bool(traces) and all(global_checks.values()) and all(all(t["checks"].values()) for t in traces)}
