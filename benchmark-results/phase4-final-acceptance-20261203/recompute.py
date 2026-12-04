"""Independently read the Phase 4 native archive and SQLite records."""
from argparse import ArgumentParser
from collections import Counter
from contextlib import closing
from datetime import datetime
from hashlib import file_digest
import json
from pathlib import Path, PurePosixPath
import sqlite3
import tarfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256"
CANDIDATE = "0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1"
ARCHIVE = "phase4-native-smoke.tar.gz"
ARCHIVE_HASH = "2ccfdbe2cc6eb7e5f9493108520792a4a163134a77d27d83f0f61aac6fad360a"
SESSION = "phase4-corrected-20261203T054144Z-U3s9m9"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read_json(path):
    with path.open() as stream:
        return json.load(stream)


def parse_inventory(path):
    result = {}
    for line in path.read_text().splitlines():
        value, name = line.split("  ", 1)
        p = PurePosixPath(name)
        assert not p.is_absolute() and ".." not in p.parts and str(p) not in result, name
        result[str(p)] = value
    return result


def extract(archive, destination):
    names = set()
    with tarfile.open(archive) as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            assert path not in names and not path.is_absolute() and ".." not in path.parts, member.name
            assert member.isdir() or member.isreg(), member.name
            names.add(path)
        stream.extractall(destination, filter="data")
    return len(names)


def source_checks(a, r):
    manifest = ROOT / MANIFEST
    assert digest(manifest) == CANDIDATE
    names = parse_inventory(manifest)
    assert len(names) == 173
    assert parse_inventory(a / "candidate.sha256") == {MANIFEST: CANDIDATE}
    logged = [f"{n}: OK" for n in (MANIFEST, *names)]
    transfer = (a / "transfer.list").read_text().splitlines()
    assert transfer == [*names, MANIFEST]
    for name in ("source-share.log", "source-before.log", "source-after.log"):
        assert (a / name).read_text().splitlines() == logged, name
    backup = parse_inventory(a / "backup.sha256")
    present = {p.relative_to(a / "backup").as_posix() for p in (a / "backup").rglob("*") if p.is_file()}
    absent = (a / "previously-absent.txt").read_text().splitlines()
    assert len(backup) == 167 and len(absent) == len(set(absent)) == 7
    assert present == backup.keys() and not (present & set(absent))
    assert set(transfer) == present | set(absent)
    assert all(digest(a / "backup" / n) == value for n, value in backup.items())
    record = {"status": "pass", "manifest_sha256": CANDIDATE, "files_checked": len(names), "failures": []}
    assert r["source_before"] == r["source_after"] == record
    return {**record, "manifest_path": MANIFEST, "transfer_entries": len(transfer),
            "backup_entries": len(backup), "backup_inventory_sha256": digest(a / "backup.sha256"),
            "previously_absent": absent, "source_share_verified": True}


def sqlite_evidence(a):
    db = a / "native/smoke.db"
    wal = db.with_name(db.name + "-wal")
    # An immutable read is safe for this archived snapshot only after confirming
    # there are no archived WAL frames to apply.
    assert not wal.exists() or wal.stat().st_size == 0
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        assert [row[0] for row in conn.execute("PRAGMA integrity_check")] == ["ok"]
        events = [dict(row) for row in conn.execute(
            "SELECT event_id,timestamp,event_type,pid,ppid,uid,process_name,source,target,metadata FROM events")]
        for e in events:
            e["metadata"] = json.loads(e["metadata"])
        counts = dict(Counter(e["event_type"] for e in events))
        policies = [dict(r) for r in conn.execute("SELECT decision_id,incident_id,action,executed,data FROM policy_decisions")]
        for p in policies:
            data = json.loads(p.pop("data"))
            assert all(p[k] == data[k] for k in ("decision_id", "incident_id", "action"))
            assert bool(p["executed"]) == data["executed"]
            p.update(mode=data["mode"], outcome=data["outcome"])
        incidents = [dict(row) for row in conn.execute("SELECT incident_id,score,severity,data FROM incidents")]
        detects = [dict(row) for row in conn.execute(
            "SELECT detection_id,incident_id,rule_id,severity,confidence,data FROM detections")]
        links = [dict(row) for row in conn.execute("SELECT incident_id,event_id FROM incident_events")]
        shutdown = {r["key"]: json.loads(r["value"]) for r in conn.execute("SELECT key,value FROM runtime_state")}
    assert set(shutdown) == {"status", "last_shutdown"}
    return {"integrity_check": "ok", "database_sha256": digest(db), "wal_bytes": wal.stat().st_size if wal.exists() else 0,
            "event_counts": counts, "incidents": incidents, "detections": detects, "links": links,
            "decisions": policies, "events": events, "runtime_state": shutdown}


def endpoint(meta):
    return tuple(meta[k] for k in ("local_ip", "local_port", "remote_ip", "remote_port", "inode"))


def timestamp(s):
    return datetime.fromisoformat(s)


def gate_records(r, db):
    final, net, base, work = (r[k] for k in ("final_status", "network", "network_baseline", "service"))
    assert not r["errors"]
    assert r["environment"]["kernel"] == "6.16.8+kali-amd64" and r["environment"]["python"] == "3.14.7"
    assert type(r["environment"]["uid"]) is int and r["environment"]["uid"] > 0
    assert r["environment"]["cpu_count"] == 4 and r["environment"]["valid"] is True
    preflight = {c["name"]: c for c in r["preflight"]}
    connector = preflight["process_events"]
    assert connector["status"] == "running" and connector["errors"] == 0
    assert connector["diagnostics"]["namespace_compatible"] is True
    assert "matched FORK and EXIT" in connector["diagnostics"]["namespace_reason"]
    assert r["cn_proc_self_test"] is True
    assert base["status"] == "ready" and base["completed_runtime_loops"] >= 1
    assert base["procfs_tcp_readable"] is True and base["baseline_emission"] is False
    assert base["elapsed_s"] < 5 and base["runtime_loop_errors"] == 0
    assert base["collector"]["status"] == "running" and base["collector"]["errors"] == 0 and base["collector"]["polls"] >= 1
    before, after = net["before_creation"], net["after_creation"]
    assert before["completed_runtime_loops"] >= base["completed_runtime_loops"]
    assert before["collector"]["polls"] >= base["collector"]["polls"]
    assert timestamp(base["collector"]["last_poll"]) <= timestamp(base["time"]) < timestamp(net["created_at"])
    assert timestamp(net["created_at"]) <= timestamp(net["connected_at"]) <= timestamp(net["finished_at"])
    assert after["collector"]["polls"] > before["collector"]["polls"]
    for snapshot in (before, after):
        assert snapshot["collector"]["status"] == "running" and snapshot["collector"]["errors"] == 0
        assert snapshot["runtime_loop_errors"] == 0
    keys = {endpoint(e) for e in net["expected_endpoints"]}
    visible = {endpoint(e) for e in net["procfs_rows"] if e["state"] == "ESTABLISHED" and e["proto"] == "tcp"}
    assert len(keys) == 2 and keys == visible
    left, right = sorted(keys)
    assert left[:2] == right[2:4] and right[:2] == left[2:4] and left[-1] != right[-1]
    assert all(k[0] == k[2] == "127.0.0.1" for k in keys) and net["test_port"] in (left[1], right[1])
    hits = [e for e in db["events"] if e["event_type"] == "network.connection"]
    assert len(hits) == 2 and len({e["event_id"] for e in hits}) == 2 and {endpoint(e["metadata"]) for e in hits} == keys
    for e in hits:
        m = e["metadata"]
        assert e["source"] == "network" and m["baseline"] is False
        assert m["proto"] == "tcp" and m["state"] == "ESTABLISHED" and m["remote_scope"] == "loopback"
        assert timestamp(net["created_at"]) <= timestamp(e["timestamp"]) <= timestamp(net["finished_at"])
    ids = [e["event_id"] for e in sorted(hits, key=lambda e: (e["timestamp"], e["event_id"]))]
    assert ids == net["matching_event_ids"] and len(ids) == r["loopback_observations"]
    assert net["status"] == "observed" and net["elapsed_s"] < 5
    def compact(e):
        return {k: e[k] for k in ("event_id", "timestamp", "pid", "uid", "source", "target", "metadata")}
    assert [compact(e) for e in sorted(hits, key=lambda e: (e["timestamp"], e["event_id"]))] == (
        net["stored_observations"]) == r["sqlite"]["network_rows"]

    assert work["exit_code"] == 0 and len(db["incidents"]) == len(db["detections"]) == 1
    row_i = db["incidents"][0]
    row_d = db["detections"][0]
    i, d = json.loads(row_i["data"]), json.loads(row_d["data"])
    assert row_i["incident_id"] == row_d["incident_id"] == i["incident_id"]
    assert row_d["detection_id"] == d["detection_id"] and row_d["rule_id"] == d["rule_id"] == "SEN-103"
    assert row_d["severity"] == d["severity"] == "high" and row_d["confidence"] == d["confidence"] == 1.0
    assert row_i["score"] == i["score"]["total"] == 20.0 and row_i["severity"] == i["score"]["band"] == "normal"
    assert i["detections"] == [d] and len(d["event_ids"]) == 2
    assert {(x["incident_id"], x["event_id"]) for x in db["links"]} == {(i["incident_id"], e) for e in d["event_ids"]}
    by_id = {e["event_id"]: e for e in db["events"]}
    parent, child = (by_id[e] for e in d["event_ids"])
    p, c = parent["metadata"], child["metadata"]
    assert parent["pid"] == child["ppid"] == work["pid"] and parent["pid"] != child["pid"]
    assert child["pid"] == d["anchor_pid"] == i["anchor_pid"]
    assert p["exe"] == work["service"] and c["exe"] == work["shell"]
    assert all(e["source"] == "process_events" and e["event_type"] == "process.created" for e in (parent, child))
    assert timestamp(work["started_at"]) <= timestamp(parent["timestamp"]) < timestamp(child["timestamp"]) <= timestamp(work["finished_at"])
    assert type(p["starttime"]) is int and type(c["starttime"]) is int
    assert p["identity"] == c["identity"] == "pid+starttime" and c["parent_starttime"] == p["starttime"]
    context = d["behavioural_context"]
    assert context["identity"] == i["anchor_key"] == f"process:{child['pid']}:{c['starttime']}"
    assert p["continuity_generation"] == c["continuity_generation"] == context["continuity_generation"] == 0
    assert context["evidence_quality"] == "observed"
    assert [s["event_id"] for s in context["stages"]] == d["event_ids"]
    reported = r["sqlite"]["service_incidents"]
    assert len(reported) == 1 and reported[0]["identity_verified"] is True
    assert reported[0]["incident_id"] == i["incident_id"] and reported[0]["detection"] == d
    assert set(reported[0]["score"]) == set(i["score"]) and reported[0]["score"] == i["score"]
    assert r["sqlite"]["integrity"] is True and r["sqlite"]["policy_decisions"] == db["decisions"]
    assert {x["incident_id"] for x in db["decisions"]} == {i["incident_id"]}
    assert final["policy"]["mode"] == "audit" and all(
        x["mode"] == "audit" and x["action"] in ("ALLOW", "LOG", "ALERT", "BLOCK")
        and not (x["action"] == "BLOCK" and x["executed"]) for x in db["decisions"])
    shut = final["shutdown"]
    assert r["shutdown_complete"] and final["running"] is False and shut["state"] == "complete" and not shut["failures"]
    assert all(shut[k] == 0 for k in ("collector_pending", "fabric_pending", "storage_pending", "wait_timeouts"))
    assert db["runtime_state"]["status"]["shutdown"]["state"] == "complete"
    assert timestamp(db["runtime_state"]["last_shutdown"]) >= timestamp(work["finished_at"])
    final_collectors = {x["name"]: x for x in final["collectors"]}
    assert set(final_collectors) == set(preflight) and all(
        x["status"] == "stopped" and x["errors"] == 0 for x in final_collectors.values())
    diagnostics = final_collectors["process_events"]["diagnostics"]
    assert not any(diagnostics["loss"]["by_category"].values()) and diagnostics["queue"]["dropped"] == 0
    assert not diagnostics["listener_errors"] and not diagnostics["shutdown"]["listener_alive"]
    assert not final["loop_errors"] and not final["detection"]["rule_errors"] and not final["detection"]["listener_errors"]
    assert not final["incidents"]["listener_errors"] and not final["policy"]["listener_errors"]
    fabric, storage, delivery = (final[k] for k in ("fabric", "storage", "delivery"))
    n = sum(db["event_counts"].values())
    assert n == final["normalizer"]["translated"] == storage["events"] == fabric["published"] == fabric["dispatched"] == delivery["publication_admitted"]
    assert fabric["fanout"] == {"complete": n, "partial": 0, "failed": 0, "unrouted": 0}
    assert not any(fabric[k] for k in ("pending", "dropped", "dropped_incoming", "evicted"))
    assert all(s["delivered"] == n and not s["errors"] and not s["dependency_skips"] for s in fabric["subscribers"])
    assert not any(storage["delivery"][k] for k in ("pending", "rejected", "filtered", "flush_errors",
                                                    "incident_write_errors", "decision_write_errors"))
    assert not any(delivery[k] for k in ("translation_discarded", "translation_failed", "publication_failed",
                                          "fabric_dropped_before_fanout")) and not final["normalizer"]["failed"]
    return {
        "network": {"baseline_elapsed_s": base["elapsed_s"], "baseline": base, "probe_elapsed_s": net["elapsed_s"],
                    "created_at": net["created_at"], "connected_at": net["connected_at"], "procfs": net["procfs_rows"],
                    "before_creation": before, "after_creation": after, "matching_events": hits},
        "sqlite": {**{k:v for k,v in db.items() if k not in ("events", "runtime_state")}, "sen_103_evidence": [parent,child]},
        "telemetry": {"event_count": n, "loops": final["loops"], "normalizer": final["normalizer"],
                      "collected_by_source": {k:c["observations"] for k,c in final_collectors.items()},
                      "context": final["context"], "fabric": fabric, "delivery": delivery,
                      "storage": storage["delivery"], "shutdown": shut, "connector_namespace": connector["diagnostics"]["namespace_reason"],
                      "connector_loss": diagnostics["loss"], "connector_queue": diagnostics["queue"],
                      "connector_sequence": diagnostics["sequence"], "final_socket_snapshot": diagnostics["transport"]["socket"]},
    }


def main():
    if not __debug__:
        raise SystemExit("Run the evidence audit without Python optimization")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("output", type=Path, help="New summary path")
    args = parser.parse_args()
    archive = args.export / ARCHIVE
    assert parse_inventory(args.export / "SHA256SUMS") == {ARCHIVE: ARCHIVE_HASH}
    assert digest(archive) == ARCHIVE_HASH and archive.stat().st_size == 681485
    with TemporaryDirectory(prefix="phase4-acceptance-replay-") as folder:
        a = Path(folder)
        members = extract(archive, a)
        r = read_json(a / "native/smoke.json")
        source = source_checks(a, r)
        stat = gate_records(r, sqlite_evidence(a))
        exits = {k: int((a / f"{k}.exit").read_text()) for k in ("native", "source-after", "gate-review")}
        assert set(exits.values()) == {0}
        assert r["schema"] == "sentinel-phase4-native-smoke-v2" and r["expected_manifest_sha256"] == CANDIDATE
        gates = {
            "native_environment": True, "source_before": True, "cn_proc_self_test": True, "network_baseline": True,
            "owned_service_workload": True, "persisted_sen_103": True, "exact_parent_child_evidence": True,
            "owned_tcp_visible_in_procfs": True, "new_loopback_observation": True, "sqlite_readback": True,
            "audit_no_executed_response": True, "clean_shutdown": True, "source_after": True, "coherent_report": True,
        }
        native_log = read_json(a / "native.log")
        assert r["gates"] == native_log["gates"] == gates and r["pass"] is native_log["pass"] is True
        assert native_log["loopback_observations"] == r["loopback_observations"] == 2
        assert native_log["network_status"] == "observed" and native_log["errors"] == []
        native_summary = [f"PASS {k}" for k in gates] + ["Persisted loopback matches 2"]
        assert (a / "gate-review.log").read_text().splitlines() == native_summary
        assert "/dev/sda1 ext4" in (a / "environment.log").read_text()
        result = {"schema": "sentinel-phase4-closure-verification-v1", "native_session": SESSION,
                  "archive": {"name": ARCHIVE, "sha256": ARCHIVE_HASH, "bytes": archive.stat().st_size, "members": members},
                  "environment": r["environment"], "gates": gates, "exit_statuses": exits, "source": source, **stat}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"Verified {len(gates)} mandatory gates, {len(stat['network']['matching_events'])} persisted loopback receipts")


if __name__ == "__main__":
    main()
