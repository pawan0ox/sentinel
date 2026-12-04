#!/usr/bin/env python3
"""Plan, execute and independently classify the owner-operated native Phase 3 acceptance campaign."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
import time

from phase3d6_native_runner import (_cmd_args, _preflight, _write_json, dependency_provenance,
                                    environment_resources, run_bounded, verify_source)
from phase3d8_native_aggregate import _junit, aggregate, regression_passed
from phase3d8_native_plan import FAMILIES, MANIFEST, SEED, plan
from phase3d8_resources import Recovery, STOP_STATUSES

REPO = Path(__file__).resolve().parents[2]


def clock_compatibility():
    path = Path("/proc/self/timens_offsets")
    try:
        offsets = {clock: [int(sec), int(ns)] for clock, sec, ns in (
            line.split() for line in path.read_text().splitlines())}
        monotonic_before = time.monotonic_ns()
        boottime = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        monotonic_after = time.monotonic_ns()
        namespace = Path("/proc/self/ns/time").readlink().name
    except (OSError, AttributeError, ValueError) as exc:
        return {"compatible": False, "error": str(exc)}
    delta = boottime - (monotonic_before + monotonic_after) // 2
    return {"compatible": offsets.get("monotonic") == offsets.get("boottime") == [0, 0]
            and abs(delta) <= 1_000_000_000,
            "offsets": offsets, "time_namespace": namespace, "boottime_minus_monotonic_ns": delta,
            "sample_window_ns": monotonic_after - monotonic_before}


def _checksum_directory(root):
    lines = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            with p.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            lines.append(f"{digest}  {p.relative_to(root).as_posix()}\n")
    with (root / "SHA256SUMS").open("x", encoding="utf-8") as stream:
        stream.writelines(lines)


def _native_command(row, out, repo):
    return _cmd_args({**row, "output": str(out / row["output"])}, sys.executable, repo)


def _synthetic_command(row, out, repo, seed):
    out = out / row["output"]
    if row["name"] == "collector-fault-campaign":
        return [sys.executable, str(repo / "scripts/native_validation/phase3d6_fault_injection.py"),
                "--scenario", "all", "--outdir", str(out), "--seed", str(seed),
                "--repetitions", "2", "--timeout", "75", "--resource-counts", "100", "1000", "5000"]
    return [sys.executable, "-m", "pytest", "-q", "-rs", str(repo / "tests/test_phase3d7_delivery.py"),
            "--junitxml", str(out / "report.xml")]


def _progress(message):
    print(f"[phase3d8] {message}", flush=True)


def execute(args, repo=REPO, *, clock=time.monotonic, sleep=time.sleep):
    out_root = Path(args.out_root).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = Path(tempfile.mkdtemp(prefix=f"phase3d8-{timestamp}-", dir=out_root))
    selected = args.family or (("N1", "N2", "N8") if args.mode == "focused" else FAMILIES)
    matrix = plan(args.seed, selected)
    matrix.update(mode=args.mode, manifest_path=MANIFEST, max_duration_s=args.max_duration,
                  preflight_regression_timeout_s=args.command_timeout)
    matrix_file = out / "plan.json"
    _write_json(matrix_file, matrix)
    if args.mode == "plan-only":
        _checksum_directory(out)
        return 0, out

    initial = None

    def finish(code, state):
        _progress("final source integrity verification")
        final_source = verify_source(repo, MANIFEST)
        if initial is not None and initial["status"] == "pass" and final_source != initial:
            code, state = 3, "source_integrity_changed"
        matrix["status"] = state
        _write_json(matrix_file, matrix)
        _write_json(out / "source_after.json", final_source)
        _progress(f"aggregating evidence for {state}")
        acceptance = aggregate(out)
        _write_json(out / "acceptance.json", acceptance)
        _progress("generating evidence checksums")
        _checksum_directory(out)
        _progress(f"final acceptance {acceptance['status']}; campaign {state}")

        if code is not None:
            return code, out
        return (0 if acceptance["status"] == "pass" else 2), out

    _progress(f"environment checks for {out} ({platform.release()}, Python {platform.python_version()})")
    if platform.system() != "Linux" or "microsoft" in platform.release().lower() or os.geteuid() == 0:
        return finish(3, "refused_non_native_or_root")
    _progress("verifying candidate files")
    initial = verify_source(repo, MANIFEST)
    _write_json(out / "source_integrity.json", initial)
    if initial["status"] != "pass":
        return finish(3, "source_integrity_failed")
    shutil.copyfile(repo / MANIFEST, out / Path(MANIFEST).name)
    dependencies = dependency_provenance(sys.executable)
    dependencies["compiler"] = shutil.which("cc") or shutil.which("gcc")
    _write_json(out / "dependencies.json", dependencies)
    if not dependencies["compiler"] or not all(dependencies["distributions"].values()):
        return finish(3, "dependencies_unavailable")
    _progress("native preflight started (time namespace, environment, CN_PROC)")
    clocks = clock_compatibility()
    _write_json(out / "time_namespace.json", clocks)
    if not clocks["compatible"] or not _preflight(repo, out, sys.executable, args.command_timeout, matrix, MANIFEST):
        if matrix.get("native_preflight_status") == "interrupted":
            return finish(130, "interrupted_during_preflight")
        return finish(3, "preflight_failed")
    _progress("native preflight passed")
    if args.mode == "preflight":
        return finish(0, "preflight_only")
    if "N2" in selected or args.mode == "full":
        command = [sys.executable, "-m", "pytest", "-q", "-rs", "--junitxml", str(out / "native_regression.xml")]
        matrix["status"] = "regression_running"
        _write_json(matrix_file, matrix)
        _progress(f"N2 regression started, timeout {args.command_timeout}s; progress in logs/native_regression.log")
        result = run_bounded(command, args.command_timeout, out / "logs/native_regression.log",
                             out / "native_regression_command.json", cwd=repo)
        elapsed = result.get("elapsed_s")
        timing = f"{elapsed:.1f}s" if elapsed is not None else "duration unavailable"
        _progress(f"N2 regression {result['status']} in {timing} (exit {result.get('exit_code')})")
        if result["status"] == "interrupted":
            return finish(130, "interrupted_during_regression")
        if result["status"] != "complete":
            return finish(3, "native_regression_failed")
        regression = _junit(out / "native_regression.xml")
        if not regression_passed(regression, result):
            return finish(3, "native_regression_evidence_invalid")
        _progress(f"N2 accepted: {regression['passed']} passed, {len(regression['skipped'])} skipped")

    matrix["status"] = "resource_admission"
    _write_json(matrix_file, matrix)
    _progress(f"resource stabilization started; {args.max_duration}s campaign budget includes recovery")
    recovery = Recovery(args.max_duration, clock=clock, sleep=sleep, sample=environment_resources,
                        verify_source=lambda: verify_source(repo, MANIFEST) == initial,
                        save=lambda evidence: _write_json(out / "resource_recovery.json", evidence),
                        progress=_progress)

    def halt(state, reason):
        for row in (*matrix["native"], *matrix["synthetic"]):
            if row["status"] == "planned":
                row.update(status=STOP_STATUSES[state], reason=reason)
        code = 130 if state == "interrupted_during_recovery" else 3 if state in (
            "source_integrity_changed", "resource_precondition_failed") else 2
        return finish(code, state)

    for key in ("native", "synthetic"):
        for index, row in enumerate(matrix[key], 1):
            outcome, reason = recovery.check(row)
            if outcome != "ready":
                return halt(outcome, reason)
            if index == 1 and key == "native":
                _progress("resource stabilization succeeded; native workload admission is healthy")
            argv = (_native_command(row, out, repo) if key == "native" else
                    _synthetic_command(row, out, repo, args.seed))
            base = out / row["output"]
            previous_attempted = matrix["native_verification_performed"]
            row.update(status="running", argv=argv)
            matrix["native_verification_performed"] |= key == "native"
            matrix["status"] = f"{key}_workloads_running"
            _write_json(matrix_file, matrix)
            _progress(f"{key} {index}/{len(matrix[key])} {row.get('family') or row.get('name')} {row['output']}")
            remaining = recovery.remaining()
            if remaining < 1:
                row.pop("argv")
                row["status"] = "planned"
                matrix["native_verification_performed"] = previous_attempted
                return halt("campaign_deadline_exhausted", "campaign deadline reached before launch")
            row["launch_elapsed_s"] = args.max_duration - remaining
            # The collector fault writer requires a unique, initially absent directory.
            status_path = base / "command.json"
            if key == "synthetic" and row["name"] == "collector-fault-campaign":
                temp_status = out / "logs/collector-fault-command.json"
                result = run_bounded(argv, min(row["timeout_s"], remaining), out / "logs/collector-fault.log",
                                     temp_status, cwd=repo)
                _write_json(status_path, result)
            else:
                result = run_bounded(argv, min(row["timeout_s"], remaining), base / "runner.log",
                                     status_path, cwd=repo)
            clean = verify_source(repo, MANIFEST) == initial
            row.update({k: result[k] for k in ("status", "exit_code", "elapsed_s", "timed_out")})
            row.update(source_integrity_after_run="pass" if clean else "fail",
                       validity="valid_candidate" if result["status"] == "complete" and clean else "invalid")
            _write_json(matrix_file, matrix)
            if not clean:
                return halt("source_integrity_changed", "candidate changed during workload")
            if result["status"] == "interrupted":
                return finish(130, "interrupted_during_workload")
    return finish(None, "campaign_recorded")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("plan-only", "preflight", "focused", "full", "aggregate"), required=True)
    parser.add_argument("--family", nargs="+", choices=FAMILIES)
    parser.add_argument("--out-root", type=Path, default=REPO / "benchmark-results")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--max-duration", type=int, default=3600)
    parser.add_argument("--command-timeout", type=int, default=900)
    parser.add_argument("--experiment-dir", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    if args.mode == "aggregate":
        if args.experiment_dir is None or args.report is None:
            parser.error("aggregate mode requires --experiment-dir and a new --report path")
        report = aggregate(args.experiment_dir.resolve())
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
        return 0 if report["status"] == "pass" else 2
    if args.family and args.mode not in ("plan-only", "focused"):
        parser.error("family selection is available in plan-only or focused mode")
    if not 1 <= args.max_duration <= 7200 or not 10 <= args.command_timeout <= 1800:
        parser.error("execution limits are outside allowed bounds")
    code, out = execute(args)
    print(json.dumps({"output": str(out), "exit_code": code}))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
