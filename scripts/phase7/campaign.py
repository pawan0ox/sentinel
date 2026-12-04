"""Plan or run a bounded Phase 7 live campaign. Raw output stays in private custody."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from .common import PROTOCOL, ROOT, digest, environment, mem_available, native_eligible, plan, read, source_hashes, verify_manifest, write
from .analysis import analyze_campaign


def plan_summary(mode, protocol):
    return {"mode": mode, "protocol_sha256": digest(PROTOCOL), "rows": plan(mode, protocol),
            "sustained": {"total_seconds": protocol["sustained"][f"{mode}_seconds"], "segments": 2},
            "unsupported_profiles": ["events", "hybrid", "context-hybrid", "managed-hybrid"] if mode == "wsl" else []}


def managed_process(command, log_path, timeout):
    """Own a process group from launch to bounded cleanup, including its workload children."""
    with log_path.open("x") as log:
        process = subprocess.Popen(command, start_new_session=True, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        try:
            return process.wait(timeout=timeout), None
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=3)
            if isinstance(exc, KeyboardInterrupt):
                raise
            return None, "timeout"


def admission(mode, destination, protocol):
    checks = protocol["safety"]
    if shutil.disk_usage(destination).free < checks["min_free_bytes"]:
        return False, "free-space floor"
    elapsed = 0
    while True:
        available = mem_available()
        memory_ok = available is not None and available >= checks["min_available_kib"]
        load_ok = mode != "native" or os.getloadavg()[0] <= checks["native_load_per_cpu"] * (os.cpu_count() or 1)
        if memory_ok and load_ok:
            return True, None
        if mode != "native" or elapsed >= checks["native_admission_timeout_seconds"]:
            return False, "memory/load admission floor"
        time.sleep(5)
        elapsed += 5


def worker(out, row, protocol, seconds=None, database=None):
    location = out / row["run_id"]
    location.mkdir()
    command = [sys.executable, "-B", "-m", "scripts.phase7.live", str(location),
               row["profile"], row["level"], str(row["seed"])]
    if seconds:
        command += ["--seconds", str(seconds)]
    if database:
        command += ["--database", str(database)]
    try:
        code, reason = managed_process(command, location / "worker.log", protocol["safety"]["trial_timeout_seconds"] + (seconds or 0))
    except KeyboardInterrupt:
        write(location / "supervisor.json", {"exit": None, "status": "interrupted"})
        raise
    result = read(location / "result.json") if (location / "result.json").is_file() else None
    item = {**row, "exit": code, "status": "complete" if code == 0 and result and result["ok"] else "failed",
            "supervisor_condition": reason, "result": result}
    write(location / "supervisor.json", {key: value for key, value in item.items() if key != "result"})
    return item


def run(mode, out, smoke):
    protocol = read(PROTOCOL)
    paths = plan_summary(mode, protocol)
    native = environment(out.parent)
    if mode == "native":
        if not native_eligible(native["system"], native["kernel"], native["uid"], native["filesystem"]):
            raise ValueError("native campaign requires ordinary-user, non-WSL Linux on local ext4")
        seal = verify_manifest()
    else:
        if "microsoft" not in native["kernel"].lower() or native["uid"] == 0:
            raise ValueError("WSL campaign requires ordinary-user WSL2")
        seal = None
    out.mkdir(mode=0o700)
    before = source_hashes()
    rows = paths["rows"] if not smoke else paths["rows"][:4]
    write(out / "planned.json", paths | {"smoke_only": smoke, "selected_rows": rows, "environment": native,
                                         "candidate": seal, "source_before": before})
    completed, sustained = [], []
    abort = None
    fault = None
    controls = None
    try:
        admitted, reason = admission(mode, out, protocol)
        if not admitted:
            abort = reason
        if mode == "native" and not abort:
            preflight = worker(out, {"run_id": "preflight", "level": "idle", "profile": "events", "seed": protocol["order_seed"]}, protocol)
            write(out / "native-preflight.json", preflight)
            if preflight["status"] != "complete":
                abort = "failed native CN_PROC preflight"
        for row in rows:
            if not abort and shutil.disk_usage(out).free < protocol["safety"]["min_free_bytes"]:
                abort = "free-space floor"
            if abort:
                completed.append({**row, "status": "not_run", "result": None, "exit": None, "supervisor_condition": "aborted"})
                continue
            print(f"{row['run_id']}", flush=True)
            trial = worker(out, row, protocol)
            completed.append(trial)
            if trial["result"] and any(reason.startswith("safety:") for reason in trial["result"]["errors"]):
                abort = "worker resource guard"
        if not smoke and not abort:
            rounds = paths["sustained"]["total_seconds"] // 2
            for part in range(2):
                item = {"run_id": f"sustained-{part}", "level": "moderate",
                        "profile": "managed-hybrid" if mode == "native" else "managed-polling",
                        "seed": protocol["order_seed"] + 1000 + part}
                print(f"{item['run_id']} ({rounds} s)", flush=True)
                sustained.append(worker(out, item, protocol, rounds, out / "sustained.sqlite"))
                if sustained[-1]["status"] != "complete":
                    abort = "sustained segment failed"
                    break
        if not smoke and not abort:
            print("accepted synthetic loss/recovery suite", flush=True)
            code, reason = managed_process(
                [sys.executable, "-B", "scripts/native_validation/phase3d6_fault_injection.py", "--outdir",
                 str(out / "injected"), "--resource-counts", "100", "400", "1000"], out / "faults.log", 100)
            record = out / "injected" / "phase3d6_fault_results.json"
            fault = {"exit_code": code, "condition": reason}
            if record.is_file():
                faces = read(record)
                fault.update(status=faces["status"], cases=len(faces["results"]), failed=faces["failure_count"],
                             sha256=digest(record))
            if mode == "native":
                code, reason = managed_process(
                    [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                     "tests/test_phase5_policy.py", "tests/test_phase6_operator.py", "tests/test_phase3d7_delivery.py"],
                    out / "native-controls.log", 180)
                controls = {"exit_code": code, "condition": reason}
    except KeyboardInterrupt:
        abort = "operator interruption"
    after = source_hashes()
    try:
        stable = before == after and (mode != "native" or seal == verify_manifest())
    except (OSError, ValueError):
        stable = False
    if not stable:
        abort = "source drift"
    result = {"mode": mode, "smoke_only": smoke, "environment": native, "protocol_sha256": digest(PROTOCOL),
              "selected_rows": rows, "rows": completed, "sustained": sustained, "fault": fault, "native_controls": controls,
              "abort": abort, "source_intact": stable, "source_hashes": after}
    write(out / "campaign-private.json", result)
    summary = analyze_campaign(result)
    write(out / "summary.json", summary)
    return 0 if not abort and (smoke and all(row["status"] == "complete" for row in completed)
                                or not smoke and summary["engineering_pass"]) else 2


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", required=True, choices=("wsl", "native"))
    p.add_argument("--out", type=Path)
    p.add_argument("--plan-only", action="store_true")
    p.add_argument("--smoke", action="store_true")
    args = p.parse_args()
    os.umask(0o077)
    if args.plan_only:
        import json
        print(json.dumps(plan_summary(args.mode, read(PROTOCOL)), sort_keys=True, indent=2))
        return 0
    if not args.out or args.out.exists() or args.smoke and args.mode == "native":
        p.error("execution requires a fresh output path; smoke is for WSL only")
    return run(args.mode, args.out.resolve(), args.smoke)


if __name__ == "__main__":
    raise SystemExit(main())
