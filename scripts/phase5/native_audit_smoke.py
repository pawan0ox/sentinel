"""Ordinary-user native audit integration smoke. No response request is made."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts/phase4")]
from native_smoke import readback, run_owned_service, verify_source
from smoke_network import read_only
from sentinel.config import load_config
from sentinel.runtime import SentinelRuntime

MANIFEST = "scripts/native_validation/phase5_policy_candidate_20261203.sha256"


def audit_readback(database, workload):
    result = readback(database, workload, {})
    with read_only(database) as conn:
        result["policy_decisions"] = [json.loads(r[0]) for r in conn.execute("SELECT data FROM policy_decisions")]
        result["response_workflows"] = conn.execute("SELECT COUNT(*) FROM response_workflows").fetchone()[0]
    return result


def gates(record, expected):
    saved = record.get("sqlite", {})
    workload_result = record["workload"]
    decisions = saved.get("policy_decisions", [])
    service = {r["incident_id"] for r in saved.get("service_incidents", []) if r["identity_verified"]}
    shutdown = record.get("shutdown", {})
    output = {
        "native_ordinary_user": record["environment"]["valid"],
        "candidate_before": record["source_before"]["status"] == "pass"
        and record["source_before"].get("manifest_sha256") == expected,
        "candidate_after": record["source_after"]["status"] == "pass"
        and record["source_after"].get("manifest_sha256") == expected,
        "cn_proc_self_test": record.get("cn_proc_self_test") is True,
        "owned_workload": workload_result.get("exit_code") == 0 and bool(workload_result.get("pid")),
        "owned_exact_sen_103": bool(service),
        "sqlite_integrity": saved.get("integrity") is True,
        "explainable_safe_recommendation": any(
            d["incident_id"] in service and d["mode"] == "audit" and d["action"] == "LOG"
            and d.get("evidence_review", {}).get("recommendation") == "observe"
            and "independent_corroboration_required" in d["evidence_review"]["restrictions"] for d in decisions
        ),
        "zero_host_actions_or_reservations": bool(decisions) and saved.get("response_workflows") == 0
        and all(d["mode"] == "audit" and not (d["action"] == "BLOCK" and d["executed"]) for d in decisions),
        "clean_shutdown": record.get("shutdown_complete") is True and shutdown.get("state") == "complete"
        and all(shutdown.get(k) == 0 for k in ("collector_pending", "fabric_pending", "storage_pending")),
        "no_harness_errors": not record["errors"],
    }
    return output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--manifest-sha256", required=True)
    args = p.parse_args()
    args.out.mkdir()
    kernel = platform.release()
    # The copy and independent checks can run on WSL. The workload is native only.
    valid = platform.system() == "Linux" and "microsoft" not in kernel.lower() and os.geteuid() > 0
    run = {"schema": "sentinel-phase5-native-audit-v1", "errors": [], "workload": {},
           "expected_manifest_sha256": args.manifest_sha256,
           "environment": {"valid": valid, "uid": os.geteuid(), "kernel": kernel,
                           "python": platform.python_version(), "cpus": os.cpu_count()},
           "source_before": verify_source(ROOT, MANIFEST)}
    database = args.out / "smoke.db"
    runtime = None
    try:
        if not valid:
            raise RuntimeError("requires ordinary-user native Linux")
        if (run["source_before"]["status"] != "pass"
                or run["source_before"].get("manifest_sha256") != args.manifest_sha256):
            raise RuntimeError("candidate source verification failed")
        cfg = load_config(ROOT / "config/phase5-lab.yaml")
        if not cfg.policy.evidence.enabled or cfg.policy.enforcement.mode != "audit":
            raise RuntimeError("requires the Phase 5 evidence profile in audit mode")
        cfg.storage.path = str(database)
        runtime = SentinelRuntime(cfg)
        runtime.start()
        run["preflight"] = runtime.status()["collectors"]
        run["cn_proc_self_test"] = any(
            c["name"] == "process_events" and c["status"] == "running"
            and c.get("diagnostics", {}).get("namespace_compatible") is True for c in run["preflight"])
        if not run["cn_proc_self_test"]:
            raise RuntimeError("native CN_PROC self-test failed")
        run_owned_service(run["workload"])
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        run["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if runtime is not None:
            run["shutdown_complete"] = runtime.stop(timeout=10)
            run["shutdown"] = dict(runtime.shutdown_status)
            if run["shutdown_complete"]:
                run["final_status"] = runtime.status()
            runtime.storage.close()
        if database.is_file():
            try:
                run["sqlite"] = audit_readback(database, run["workload"])
            except (sqlite3.Error, ValueError, KeyError, TypeError, OSError) as exc:
                run["errors"].append(f"SQLite readback: {exc}")
        run["source_after"] = verify_source(ROOT, MANIFEST)
        run["gates"] = gates(run, args.manifest_sha256)
        run["pass"] = all(run["gates"].values())
        (args.out / "acceptance.json").write_text(json.dumps(run, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"pass": run["pass"], "gates": run["gates"], "errors": run["errors"]}, indent=2))
    return 0 if run["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
