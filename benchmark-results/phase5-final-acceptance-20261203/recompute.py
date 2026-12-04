"""Independently verify the Phase 5 native archive and emit a minimal public result."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import statistics
import tarfile
import tempfile

SESSION = "phase5-audit-20261203T070912Z-nP4FcS"
ARCHIVE = f"{SESSION}.tar.gz"
ARCHIVE_SHA = "7af1ee6e4a52013bcba183192dd52781189987057145dbd1050ccaaeb1e5d56d"
MANIFEST = "scripts/native_validation/phase5_policy_candidate_20261203.sha256"
MANIFEST_SHA = "ebf51c1062d9056ab9278e33d76812ef4d13eafa2851f1c9455012b87dc663b3"
SEAL = "benchmark-results/phase5-policy-20261203/CANDIDATE_SHA256SUMS"
INCIDENT = "58ef0c7a84904594"
DETECTION = "88517c579d9f4873990a506375d9e759"
DECISION = "de6ecb94757b4d4795a5e3f6767cf674"
EVENT_IDS = ["647d7bdc1a5748c89a16100df8305f13", "d57d705d422b4944960d1880da7bcda1"]
CLOSURE_DOCS = {
    "README.md", "CHANGELOG.md", "IMPLEMENTATION_STATUS.md", "docs/IMPLEMENTATION_ROADMAP.md",
    "docs/PHASE5_DEVELOPMENT_CHECKPOINT.md", "docs/SENTINEL_TEAM_HANDOVER.md", "docs/SENTINEL_HANDOVER_CHECKLIST.md",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_checksum(path):
    out = {}
    for line in path.read_text().splitlines():
        sha, name = line.split(maxsplit=1)
        relative = PurePosixPath(name)
        require(re.fullmatch(r"[0-9a-f]{64}", sha) and not relative.is_absolute() and relative.parts
                and ".." not in relative.parts and name not in out, "Unsafe or duplicate checksum entry")
        out[name] = sha
    return out


def check_candidate(repo, backup):
    require(digest(repo / MANIFEST) == MANIFEST_SHA, "Candidate manifest digest mismatch")
    rows = read_checksum(repo / MANIFEST)
    require(len(rows) == 194 and read_checksum(repo / SEAL) == {MANIFEST: MANIFEST_SHA}, "Unexpected candidate inventory")
    inventory = read_checksum(backup / "BACKUP_SHA256SUMS.txt") if backup else {}
    if backup:
        require(set(inventory) == CLOSURE_DOCS and all(rows[name] == sha == digest(backup / name)
                for name, sha in inventory.items()), "Closure backup checksum mismatch")
    reconstructed = []
    for name, expected in rows.items():
        if digest(repo / name) != expected:
            require(inventory.get(name) == expected, f"Unexpected candidate mismatch: {name}")
            reconstructed.append(name)
    return rows, {
        "manifest_sha256": MANIFEST_SHA, "entries": len(rows), "current_entries_matching": len(rows) - len(reconstructed),
        "reconstructed_from_verified_backup": reconstructed,
        "backup_inventory_sha256": digest(backup / "BACKUP_SHA256SUMS.txt") if backup else None,
    }


def extract_archive(export_dir, out):
    archive = export_dir / ARCHIVE
    require(read_checksum(export_dir / "SHA256SUMS") == {ARCHIVE: ARCHIVE_SHA}
            and digest(archive) == ARCHIVE_SHA, "Export archive checksum mismatch")
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        regular = set()
        seen = set()
        require(len(members) <= 20 and sum(m.size for m in members) <= 4 * 1024 * 1024, "Archive exceeds limits")
        for member in members:
            path = PurePosixPath(member.name)
            require(not path.is_absolute() and ".." not in path.parts and path not in seen
                    and (member.isdir() or (path.parts and member.isfile())), "Unsafe or duplicate archive member")
            seen.add(path)
            if member.isfile():
                regular.add(str(path))
        require(regular == {
            "transfer-files.txt", "environment.log", "source-verification.log", "smoke.log", "exit-status.txt",
            "destination-before.log", "destination-after.log", "source-manifest.log",
            "smoke/acceptance.json", "smoke/smoke.db", "smoke/smoke.db-wal", "smoke/smoke.db-shm",
        }, "Unexpected archive members")
        tar.extractall(out, filter="data")
    return {"session": SESSION, "sha256": ARCHIVE_SHA, "bytes": archive.stat().st_size, "regular_members": len(regular)}


def singleton(connection, query, parameters=()):
    rows = connection.execute(query, parameters).fetchall()
    require(len(rows) == 1, "Expected exactly one matching SQLite row")
    return rows[0]


def read_database(root, workload, summary):
    db = root / "smoke/smoke.db"
    require((db.parent / "smoke.db-wal").stat().st_size == 0, "Immutable read requires an empty WAL")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        integrity = [row[0] for row in conn.execute("PRAGMA integrity_check")]
        foreign_keys = list(conn.execute("PRAGMA foreign_key_check"))
        counts = {table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in
                  ("events", "incidents", "detections", "incident_events", "policy_decisions", "response_workflows")}
        incident = singleton(conn, "SELECT * FROM incidents")
        detection = singleton(conn, "SELECT * FROM detections")
        decision = singleton(conn, "SELECT * FROM policy_decisions")
        inc, det, pol = (json.loads(row["data"]) for row in (incident, detection, decision))
        receipts = conn.execute(
            "SELECT events.* FROM incident_events JOIN events USING(event_id) WHERE incident_id=? ORDER BY timestamp",
            (INCIDENT,),
        ).fetchall()
        require(len(receipts) == 2 and [e["event_id"] for e in receipts] == EVENT_IDS, "Wrong linked observations")
        parent, child = receipts
        parent_meta, child_meta = (json.loads(row["metadata"]) for row in receipts)
        source_counts = dict(conn.execute("SELECT source,count(*) FROM events GROUP BY source"))
        type_counts = dict(conn.execute("SELECT event_type,count(*) FROM events GROUP BY event_type"))
        final_status = json.loads(singleton(conn, "SELECT value FROM runtime_state WHERE key='status'")[0])
        last_shutdown = json.loads(singleton(conn, "SELECT value FROM runtime_state WHERE key='last_shutdown'")[0])

    start, end = (datetime.fromisoformat(workload[key]) for key in ("started_at", "finished_at"))
    parent_stamp, child_stamp = (datetime.fromisoformat(row["timestamp"]) for row in receipts)
    identities = [
        {"pid": row["pid"], "starttime": meta["starttime"], "event_id": row["event_id"]}
        for row, meta in zip(receipts, (parent_meta, child_meta), strict=True)
    ]
    key = f"process:{child['pid']}:{child_meta['starttime']}"
    exact = (
        (parent["pid"], parent_meta["starttime"], child["pid"], child_meta["starttime"]) == (56988, 666802, 57005, 667002)
        and child["ppid"] == parent["pid"] == workload["pid"] and child_meta["parent_starttime"] == parent_meta["starttime"]
        and all(row["source"] == "process_events" and row["uid"] == 1000
                and row["event_type"] == "process.created" for row in receipts)
        and all(meta["identity"] == "pid+starttime" and meta["source"] == "cn_proc"
                and meta["continuity_generation"] == 0 for meta in (parent_meta, child_meta))
        and parent["target"] == parent_meta["exe"] == workload["service"]
        and child["target"] == child_meta["exe"] == workload["shell"]
        and parent["process_name"] == "nginx" and child["process_name"] == "dash"
        and start <= parent_stamp < child_stamp <= end and parent_meta["kernel_timestamp_ns"] < child_meta["kernel_timestamp_ns"]
        and inc["anchor_key"] == key == det["behavioural_context"]["identity"]
        and inc["anchor_pid"] == det["anchor_pid"] == child["pid"]
        and inc["incident_id"] == incident["incident_id"] == detection["incident_id"] == INCIDENT
        and det["detection_id"] == detection["detection_id"] == DETECTION
        and det["rule_id"] == detection["rule_id"] == "SEN-103" and det["severity"] == detection["severity"] == "high"
        and det["confidence"] == detection["confidence"] == 1.0
        and det["behavioural_context"]["continuity_generation"] == 0
        and det["behavioural_context"]["evidence_quality"] == "observed"
        and inc["event_ids"] == det["event_ids"] == EVENT_IDS and inc["detections"] == [det]
        and [(s["event_id"], s["kind"], datetime.fromisoformat(s["observed_at"]))
             for s in det["behavioural_context"]["stages"]]
        == [(e["event_id"], e["event_type"], datetime.fromisoformat(e["timestamp"])) for e in receipts]
    )
    offer = pol["evidence_review"]
    threshold = offer["thresholds"]
    score = inc["score"]["total"]
    restrictions = []
    if score < threshold["simulation_score"]:
        restrictions.append("below_simulation_score")
    if len(set(inc["rule_ids"])) < 2 or len({(e["event_type"], e["timestamp"], e["pid"], e["target"])
                                            for e in receipts}) < 3:
        restrictions.append("independent_corroboration_required")
    recommendation = "observe" if score < threshold["review_score"] else "review" if restrictions else "simulate_containment"
    policy_verified = (
        pol["decision_id"] == decision["decision_id"] == DECISION and pol["incident_id"] == decision["incident_id"] == INCIDENT
        and decision["action"] == pol["action"] == "LOG" and decision["executed"] == pol["executed"] == 1
        and pol["mode"] == "audit" and pol["outcome"] == "logged" and pol["target_pid"] == child["pid"]
        and score == incident["score"] == pol["score"] == 20.0 and inc["score"]["band"] == pol["band"] == "normal"
        and threshold["review_score"] == 25 and threshold["simulation_score"] == 50
        and offer["recommendation"] == recommendation == "observe" and offer["restrictions"] == restrictions
        and offer["evidence_ids"] == EVENT_IDS and offer["supporting_rules"] == ["SEN-103"]
        and offer["target_key"] == key and offer["continuity_generation"] == 0
    )
    saved = summary["sqlite"]
    reported_service = saved["service_incidents"]
    require(len(reported_service) == 1 and reported_service[0]["incident_id"] == INCIDENT
            and reported_service[0]["detection_id"] == DETECTION and reported_service[0]["detection"] == det
            and reported_service[0]["identity_verified"] == exact and saved["policy_decisions"] == [pol]
            and saved["response_workflows"] == counts["response_workflows"]
            and saved["integrity"] == (integrity == ["ok"]), "SQLite does not match archived readback")
    return {
        "database_sha256": digest(db), "empty_wal": True, "integrity_check": integrity, "foreign_key_check_violations": len(foreign_keys),
        "table_counts": counts, "persisted_sources": source_counts, "persisted_event_types": type_counts,
        "exact_owned_relationship": exact, "incident_id": INCIDENT, "detection_id": DETECTION, "decision_id": DECISION,
        "incident_status": inc["status"], "parent": identities[0], "child": identities[1], "child_anchor": key,
        "rule": det["rule_id"], "rule_severity": det["severity"], "evidence_quality": det["behavioural_context"]["evidence_quality"],
        "evidence_confidence": det["confidence"], "continuity_generation": offer["continuity_generation"],
        "risk_score": score, "risk_band": pol["band"], "recommendation": recommendation,
        "policy_action": pol["action"], "policy_mode": pol["mode"], "policy_outcome": pol["outcome"],
        "audit_executed_flag": pol["executed"], "observed_containment_actions": int(pol["action"] == "BLOCK" and pol["executed"]),
        "thresholds": threshold, "restrictions": restrictions, "policy_recomputed": policy_verified,
        "durable_shutdown_timestamp": bool(datetime.fromisoformat(last_shutdown)),
    }, final_status


def recompute_native(root, rows):
    report = json.loads((root / "smoke/acceptance.json").read_text())
    log = json.loads((root / "smoke.log").read_text())
    env_log = (root / "environment.log").read_text()
    env = report["environment"]
    native = (
        env["kernel"] == "6.16.8+kali-amd64" and env["python"] == "3.14.7" and env["uid"] == 1000 and env["cpus"] == 4
        and f" {env['kernel']} " in env_log and re.search(r"^Linux ", env_log, re.M)
        and re.search(r"^uid=1000\(", env_log, re.M) and re.search(r"^4\s*$", env_log, re.M)
        and re.search(r"^Mem:\s+5\.9Gi\b", env_log, re.M) and f"Python {env['python']}" in env_log
        and re.search(r"^/\s+\S+\s+ext4\s+", env_log, re.M)
        and all(re.search(rf"^{clock}\s+0\s+0\s*$", env_log, re.M) for clock in ("monotonic", "boottime"))
    )
    exit_status = dict(line.split("=") for line in (root / "exit-status.txt").read_text().splitlines())
    require(exit_status == {"runner": "0", "logging": "0", "source_after": "0"}, "Native commands failed")
    transfers = (root / "transfer-files.txt").read_text().splitlines()
    require(transfers == list(rows) + [MANIFEST, SEAL], "Native transfer list mismatch")
    require((root / "source-manifest.log").read_text().splitlines() == [f"{MANIFEST}: OK"] * 2
            and report["expected_manifest_sha256"] == MANIFEST_SHA, "Native manifest seal mismatch")

    def source_pass(key, file):
        return (root / file).read_text().splitlines() == [f"{n}: OK" for n in rows] and report[key] == {
            "status": "pass", "failures": [], "files_checked": 194, "manifest_sha256": MANIFEST_SHA}

    before_source = (root / "source-verification.log").read_text().splitlines() == [f"{n}: OK" for n in rows]
    pre = next(c for c in report["preflight"] if c["name"] == "process_events")
    diag = pre["diagnostics"]
    self_test = (pre["status"] == "running" and diag["namespace_compatible"] is True and diag["connected"] is True
                 and diag["source"] == "cn_proc"
                 and bool(re.search(r"self-test child pid \d+ matched FORK and EXIT", diag["namespace_reason"])))
    sqlite, stored = read_database(root, report["workload"], report)
    final = report["final_status"]
    # These consecutive snapshots can differ in freshness of the already closed socket.
    socket_views = []
    for snapshot in (stored, final):
        connector = next(c for c in snapshot["collectors"] if c["name"] == "process_events")
        socket = connector["diagnostics"]["transport"]["socket"]
        socket_views.append({k: socket.pop(k) for k in ("source", "age_s")})
    require(stored == final, "SQLite shutdown status differs beyond socket diagnostic freshness")
    end_diag = connector["diagnostics"]
    shutdown = report["shutdown"]
    require(all(final["shutdown"][k] == v for k, v in shutdown.items()), "Inconsistent final shutdown")
    observations = {c["name"]: c["observations"] for c in final["collectors"]}
    require(observations == {"process_events": 98, "process": 209, "usb": 2, "file": 0, "network": 0}
            and {k: v for k, v in observations.items() if v} == sqlite["persisted_sources"], "Collector or SQLite totals mismatch")
    fabric = final["fabric"]
    delivery = final["storage"]["delivery"]
    event_totals = {
        "normalized": final["normalizer"]["translated"], "published": fabric["published"],
        "dispatched": fabric["dispatched"], "complete_fanouts": fabric["fanout"]["complete"],
        "persisted": sqlite["table_counts"]["events"],
    }
    errors = {
        "runtime": final["loop_errors"], "normalizer": final["normalizer"]["failed"],
        "collector": sum(c["errors"] for c in final["collectors"]),
        "connector_listener": end_diag["listener_errors"], "rules": sum(final["detection"]["rule_errors"].values()),
        "listener": sum(final[k]["listener_errors"] for k in ("detection", "incidents", "policy")),
        "subscriber": sum(sub["errors"] for sub in fabric["subscribers"]),
        "storage": sum(delivery[k] for k in ("decision_write_errors", "flush_errors", "incident_write_errors", "rejected")),
    }
    require(set(event_totals.values()) == {309} and final["loops"] == 43 and delivery["written"] == 309
            and final["delivery"]["polled"] == final["delivery"]["publication_admitted"] == 309
            and final["delivery"]["publication_failed"] == final["delivery"]["fabric_dropped_before_fanout"] == 0
            and fabric["per_type"] == sqlite["persisted_event_types"] and fabric["dropped"] == 0
            and all(fabric["fanout"][k] == 0 for k in ("failed", "partial", "unrouted"))
            and all(s["delivered"] == 309 and s["dependency_skips"] == 0 for s in fabric["subscribers"])
            and not any(errors.values()), "Delivery or error counters differ from reported native results")
    require(sqlite["table_counts"] == {"events": 309, "incidents": 1, "detections": 1, "incident_events": 2,
                                      "policy_decisions": 1, "response_workflows": 0}, "Unexpected SQLite counts")
    gates = {
        "native_ordinary_user": bool(native) and env["valid"] is True,
        "candidate_before": before_source and source_pass("source_before", "destination-before.log"),
        "candidate_after": source_pass("source_after", "destination-after.log"),
        "cn_proc_self_test": self_test and report["cn_proc_self_test"] is True,
        "owned_workload": report["workload"]["exit_code"] == 0 and sqlite["exact_owned_relationship"],
        "owned_exact_sen_103": sqlite["exact_owned_relationship"],
        "sqlite_integrity": sqlite["integrity_check"] == ["ok"] and sqlite["foreign_key_check_violations"] == 0,
        "explainable_safe_recommendation": sqlite["policy_recomputed"],
        "zero_host_actions_or_reservations": final["policy"]["mode"] == "audit"
        and sqlite["observed_containment_actions"] == sqlite["table_counts"]["response_workflows"] == 0,
        "clean_shutdown": report["shutdown_complete"] is True and shutdown["state"] == "complete"
        and all(shutdown[k] == 0 for k in ("collector_pending", "fabric_pending", "storage_pending"))
        and not shutdown["failures"] and not final["running"] and fabric["pending"] == delivery["pending"] == end_diag["queue"]["depth"] == 0
        and end_diag["shutdown"]["listener_alive"] is False and sqlite["durable_shutdown_timestamp"],
        "no_harness_errors": report["errors"] == log["errors"] == [],
    }
    require(report["schema"] == "sentinel-phase5-native-audit-v1" and gates == report["gates"] == log["gates"]
            and report["pass"] == log["pass"] == all(gates.values()), "Recomputed gates disagree with the native reports")
    return {
        "gates": gates, "pass": all(gates.values()), "source_logs": {"files_before": 194, "files_after": 194, "transfer_entries": len(transfers)},
        "exit_status": {k: int(v) for k, v in exit_status.items()}, "harness_errors": [], "sqlite": sqlite,
        "native": {"os": "Kali Linux", "kernel": env["kernel"], "python": env["python"], "cpus": env["cpus"], "uid": env["uid"],
                   "ram_gib_approx": 5.9, "filesystem": "ext4", "time_offsets_ns": {"monotonic": 0, "boottime": 0}},
        "telemetry": {"observations": observations, "delivery": event_totals, "runtime_loops": final["loops"],
                      "errors": errors, "shutdown": shutdown, "sequence_discontinuities_advisory": end_diag["sequence"]["discontinuities"],
                      "sequence_records_inspected": end_diag["sequence"]["observed"], "loss_indicators": end_diag["loss"]["by_category"],
                      "queue_drops": end_diag["queue"]["dropped"], "known_dropped_observations": end_diag["loss"]["known_dropped_observations"],
                      "fabric_drops": fabric["dropped"], "reconciliation_outcome": end_diag["reconciliation"]["outcome"],
                      "connector_queue_high_water": end_diag["queue"]["high_water"],
                      "connector_queue_drained": end_diag["queue"]["after_drain"]["delivered"],
                      "socket_drops_at_preflight": diag["transport"]["socket"].get("drops"),
                      "socket_drops_at_final_read": end_diag["transport"]["socket"].get("drops"),
                      "lost_notification_count": end_diag["loss"]["lost_notification_count"],
                      "connector_metadata": end_diag["emitted_observations"], "shutdown_socket_snapshot_freshness": socket_views},
    }


def recompute_research(repo):
    directory = repo / "benchmark-results/phase5-policy-20261203"
    held_out, development, original = (json.loads((directory / name).read_text()) for name in
                                       ("held-out.json", "development.json", "held-out-result.json"))
    sha = digest(directory / "held-out.json")
    require(original["dataset_sha256"] == sha, "Held-out data mismatch")
    truth = {r["scenario_id"]: r["expected"] for r in held_out["rows"]}
    templates = {r["scenario_id"]: r["template"] for r in held_out["rows"]}
    require(len(truth) == 240 and len(development["rows"]) == 48 and len(set(templates.values())) == 10, "Unexpected study size")
    results = {}
    for name, profile in original["profiles"].items():
        require({r["scenario_id"]: r["expected"] for r in profile["rows"]} == truth and len(profile["rows"]) == len(truth),
                "Candidate input rows differ from frozen truth")
        matrix = Counter((truth[r["scenario_id"]], r["prediction"]) for r in profile["rows"])
        strong = "simulate_containment"
        correct = sum(matrix[label, label] for label in set(truth.values()))
        counts = {"correct": correct, "incorrect": 240 - correct, "unnecessary_intervention": matrix["observe", strong] + matrix["review", strong],
                  "missed_simulation": matrix[strong, "observe"] + matrix[strong, "review"], "unnecessary_review": matrix["observe", "review"]}
        require(all(profile["metrics"][k] == v for k, v in counts.items()) and len(profile["repetitions"]) == 5,
                "Original comparison counts or repetition count mismatch")
        medians = {key: statistics.median(row[key] for row in profile["repetitions"]) for key in profile["medians"]}
        require(medians == profile["medians"], "Original timing statistics mismatch")
        if name == "phase5":
            require({templates[r["scenario_id"]] for r in profile["rows"] if r["expected"] != strong and r["prediction"] == strong}
                    == {"approved_maintenance_with_strong_signals"}, "Unexpected unnecessary escalation cohort")
        results[name] = {"counts": counts, "recommendation_accuracy_percent": round(correct / 240 * 100, 2),
                         "medians": medians, "repetitions": 5, "config_sha256": profile["config_sha256"]}
    return {"development_cases": 48, "held_out_cases": 240, "held_out_templates": 10, "held_out_sha256": sha,
            "original_result_sha256": digest(directory / "held-out-result.json"),
            "phase4_manifest_sha256": original["phase4_manifest_sha256"], "profiles": results, "conclusion": "partially_supported",
            "scope": "Controlled recommendations only. No equivalent Phase 4 authorization workflow."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export_dir", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--closure-backup", type=Path, help="Required if the accepted documentation has changed")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rows, candidate = check_candidate(args.repo, args.closure_backup)
    with tempfile.TemporaryDirectory(prefix="sentinel-phase5-recompute-") as scratch:
        root = Path(scratch)
        archive = extract_archive(args.export_dir, root)
        native = recompute_native(root, rows)
    output = {"schema": "sentinel-phase5-independent-acceptance-v1", "archive": archive,
              "candidate": candidate, **native, "research": recompute_research(args.repo)}
    formatted = json.dumps(output, indent=2, sort_keys=True) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(formatted)
    else:
        print(formatted, end="")
    return 0 if native["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
