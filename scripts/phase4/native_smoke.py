"""Short native Kali pilot with a harmless test-owned service and loopback traffic."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts/native_validation"))
from phase3d6_native_runner import verify_source
from sentinel.collectors.network import NetworkCollector
from sentinel.context.behaviour import exact_identity
from sentinel.schema import SecurityEvent
from smoke_network import endpoint_key, matching_events, observe_loopback, read_only, utc_stamp, wait_for_baseline
from sentinel.config import load_config
from sentinel.runtime import SentinelRuntime

SERVICE = r"""
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    sleep(2);
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) { execl(argv[1], argv[1], "-c", "sleep 3; :", (char *)0); _exit(127); }
    int status;
    if (waitpid(child, &status, 0) < 0) return 2;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}
"""


MANIFEST = "scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256"
REQUIRED_GATES = (
    "native_environment", "source_before", "cn_proc_self_test", "network_baseline",
    "owned_service_workload", "persisted_sen_103", "exact_parent_child_evidence",
    "owned_tcp_visible_in_procfs", "new_loopback_observation", "sqlite_readback",
    "audit_no_executed_response", "clean_shutdown", "source_after", "coherent_report",
)


def run_owned_service(workload):
    with tempfile.TemporaryDirectory(prefix="sentinel-phase4-", dir="/tmp") as tmp:
        tmp = Path(tmp)
        compiler = shutil.which("cc")
        if not compiler:
            raise RuntimeError("C compiler unavailable")
        src, service, shell = tmp / "service.c", tmp / "nginx", tmp / "dash"
        src.write_text(SERVICE)
        subprocess.run([compiler, str(src), "-O2", "-o", str(service)], timeout=10, check=True)
        shutil.copyfile("/bin/dash", shell)
        shell.chmod(0o700)
        workload.update(started_at=utc_stamp(), service=str(service), shell=str(shell))
        owned = subprocess.Popen([str(service), str(shell)], start_new_session=True)
        workload["pid"] = owned.pid
        try:
            code = owned.wait(timeout=10)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(owned.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    owned.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    continue
                break
            raise
        workload.update(exit_code=code, finished_at=utc_stamp())


def verified_pair(detection, incident, evidence, workload):
    ids = detection["event_ids"]
    events = {e.event_id: e for e in evidence}
    if len(ids) != 2 or set(ids) != events.keys():
        return False
    parent, child = (events[i] for i in ids)
    pkey, ckey = exact_identity(parent), exact_identity(child)
    context = detection.get("behavioural_context") or {}
    if not pkey or not ckey:
        return False
    anchor = f"process:{ckey[0]}:{ckey[1]}"
    return (parent.pid == workload["pid"] == child.ppid and parent.pid != child.pid
            and parent.metadata.get("exe") == workload["service"] and child.metadata.get("exe") == workload["shell"]
            and parent.event_type.value in ("process.created", "process.observed")
            and child.event_type.value == "process.created"
            and parent.timestamp < child.timestamp
            and child.metadata.get("parent_starttime") == pkey[1]
            and type(context.get("continuity_generation")) is int
            and parent.metadata.get("continuity_generation") == child.metadata.get("continuity_generation")
            == context["continuity_generation"]
            and detection["anchor_pid"] == incident["anchor_pid"] == child.pid
            and incident["anchor_key"] == context.get("identity") == anchor
            and context.get("evidence_quality") == "observed"
            and [s.get("event_id") for s in context.get("stages", [])] == ids)


def readback(database, workload, network):
    """Open a separate read-only connection after shutdown."""
    with read_only(database) as db:
        db.row_factory = sqlite3.Row
        integrity = [r[0] for r in db.execute("PRAGMA quick_check")] == ["ok"]
        decisions = [dict(r) for r in db.execute("SELECT decision_id,incident_id,action,executed,data FROM policy_decisions")]
        for d in decisions:
            detail = json.loads(d.pop("data"))
            d.update(mode=detail.get("mode"), outcome=detail.get("outcome"))
        service = []
        network_rows = matching_events(db, network["expected_endpoints"], network["created_at"]) if (
            network.get("expected_endpoints") and network.get("created_at")) else []
        for row in db.execute(
            "SELECT d.detection_id,d.incident_id,d.data,i.data AS incident_data "
            "FROM detections AS d JOIN incidents AS i USING(incident_id) WHERE d.rule_id='SEN-103'"
        ):
            detection, incident = json.loads(row["data"]), json.loads(row["incident_data"])
            evidence = []
            for event in db.execute(
                "SELECT event_id,timestamp,event_type,pid,ppid,uid,process_name,source,target,metadata "
                "FROM events JOIN incident_events USING(event_id) WHERE incident_id=?", (row["incident_id"],)
            ):
                if event["event_id"] in detection["event_ids"]:
                    evidence.append(SecurityEvent.model_validate({**dict(event), "metadata": json.loads(event["metadata"])}))
            if not workload.get("pid") or not any(e.pid == workload["pid"] for e in evidence):
                continue
            service.append({"incident_id": row["incident_id"], "detection_id": row["detection_id"],
                            "score": incident["score"], "rule_severity": detection["severity"],
                            "confidence": detection["confidence"], "anchor_key": incident["anchor_key"],
                            "detection": detection, "evidence": [e.model_dump(mode="json") for e in evidence],
                            "identity_verified": verified_pair(detection, incident, evidence, workload)})
    return {"integrity": integrity, "service_incidents": service, "network_rows": network_rows,
            "policy_decisions": decisions}


def assess(result):
    network, db = result["network"], result.get("sqlite", {})
    captured_ids = set(network.get("matching_event_ids", ()))
    stored_ids = {r["event_id"] for r in db.get("network_rows", ())}
    service = db.get("service_incidents", [])
    decisions = db.get("policy_decisions", [])
    last = result.get("final_status", {})
    shutdown = last.get("shutdown", {})
    before, after = result["source_before"], result["source_after"]
    before_ok = before.get("status") == "pass" and before.get("manifest_sha256") == result["expected_manifest_sha256"]
    expected = {endpoint_key(e) for e in network.get("expected_endpoints", ())}
    visible = {endpoint_key(e) for e in network.get("procfs_rows", ()) if e["state"] == "ESTABLISHED"}
    gates = {
        "native_environment": result["environment"]["valid"],
        "source_before": before_ok,
        "cn_proc_self_test": result.get("cn_proc_self_test") is True,
        "network_baseline": result.get("network_baseline", {}).get("status") == "ready",
        "owned_service_workload": result["service"].get("exit_code") == 0,
        "persisted_sen_103": len(service) == 1,
        "exact_parent_child_evidence": len(service) == 1 and service[0]["identity_verified"],
        "owned_tcp_visible_in_procfs": len(expected) == 2 and expected == visible,
        "new_loopback_observation": network.get("status") == "observed" and bool(captured_ids)
        and captured_ids <= stored_ids,
        "sqlite_readback": db.get("integrity") is True,
        "audit_no_executed_response": last.get("policy", {}).get("mode") == "audit" and bool(service)
        and {i["incident_id"] for i in service} <= {d["incident_id"] for d in decisions}
        and all(d["mode"] == "audit" and d["action"] in ("ALLOW", "LOG", "ALERT", "BLOCK")
                and (d["action"] != "BLOCK" or d["executed"] == 0) for d in decisions),
        "clean_shutdown": result.get("shutdown_complete") is True and shutdown.get("state") == "complete"
        and not shutdown.get("failures") and all(shutdown.get(k) == 0 for k in
                                                ("collector_pending", "fabric_pending", "storage_pending")),
        "source_after": before_ok and before == after,
        "coherent_report": not result["errors"] and captured_ids <= stored_ids,
    }
    assert tuple(gates) == REQUIRED_GATES
    return gates


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--manifest-sha256", required=True)
    args = p.parse_args()
    args.out.mkdir()
    kernel, uid = platform.release(), os.geteuid()
    result = {
        "schema": "sentinel-phase4-native-smoke-v2", "expected_manifest_sha256": args.manifest_sha256,
        "environment": {"kernel": kernel, "python": platform.python_version(), "cpu_count": os.cpu_count(), "uid": uid,
                        "valid": platform.system() == "Linux" and "microsoft" not in kernel.lower() and uid > 0},
        "errors": [], "network": {"status": "not_run"}, "service": {},
        "source_before": verify_source(ROOT, MANIFEST),
    }
    database = args.out / "smoke.db"
    runtime = None
    try:
        if not result["environment"]["valid"]:
            raise RuntimeError("requires ordinary-user native Linux")
        if (result["source_before"]["status"] != "pass"
                or result["source_before"]["manifest_sha256"] != args.manifest_sha256):
            raise RuntimeError("candidate source verification failed")
        cfg = load_config(ROOT / "config/phase4-lab.yaml")
        if not cfg.detection.behaviour.enabled or cfg.policy.enforcement.mode != "audit":
            raise RuntimeError("smoke requires the contextual audit profile")
        cfg.storage.path = str(database)
        runtime = SentinelRuntime(cfg)
        runtime.start()
        result["preflight"] = runtime.status()["collectors"]
        result["cn_proc_self_test"] = any(
            c["name"] == "process_events" and c["status"] == "running"
            and c.get("diagnostics", {}).get("namespace_compatible") is True for c in result["preflight"])
        if not result["cn_proc_self_test"]:
            raise RuntimeError("native CN_PROC self-test did not pass")
        collector = next((c for c in runtime.collectors if isinstance(c, NetworkCollector)), None)
        result["network_baseline"] = wait_for_baseline(runtime, collector)
        if result["network_baseline"]["status"] == "ready":
            try:
                observe_loopback(runtime, collector, result["network"])
            except (OSError, ValueError, sqlite3.Error) as exc:
                result["network"].update(status="failed", reason=f"{type(exc).__name__}: {exc}")
        run_owned_service(result["service"])
    except (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if runtime is not None:
            try:
                result["shutdown_complete"] = runtime.stop(timeout=10)
                if result["shutdown_complete"]:
                    result["final_status"] = runtime.status()
                else:
                    # A blocked worker can still hold storage or context locks.
                    result["final_status"] = {"shutdown": dict(runtime.shutdown_status),
                                              "policy": {"mode": runtime.cfg.policy.enforcement.mode},
                                              "collectors": [c.health.to_dict() for c in runtime.collectors]}
            except (OSError, RuntimeError, sqlite3.Error, KeyboardInterrupt) as exc:
                result["errors"].append(f"shutdown: {type(exc).__name__}: {exc}")
            finally:
                runtime.storage.close()
        if database.is_file():
            try:
                result["sqlite"] = readback(database, result["service"], result["network"])
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
                result["errors"].append(f"readback: {type(exc).__name__}: {exc}")
        result["source_after"] = verify_source(ROOT, MANIFEST)
        result["gates"] = assess(result)
        result["loopback_observations"] = len(result["network"].get("matching_event_ids", ()))
        result["pass"] = all(result["gates"].values())
        (args.out / "smoke.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
        print(json.dumps({"pass": result["pass"], "gates": result["gates"],
                          "network_status": result["network"]["status"],
                          "loopback_observations": result["loopback_observations"],
                          "errors": result["errors"]}, indent=2), flush=True)
    return 0 if result["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
