#!/usr/bin/env python3
"""Bounded Phase 3D.6 native orchestration. ``plan-only`` is portable and never counts as native verification."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from phase3d6_native_plan import EXPERIMENTS, build_plan  # noqa: E402


def unique_run_dir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = root / f"phase3d6-native-{stamp}-{os.getpid()}"
    for n in range(1000):
        path = base if n == 0 else base.with_name(f"{base.name}-{n}")
        try:
            path.mkdir(exist_ok=False)
            return path
        except FileExistsError:
            continue
    raise RuntimeError("could not allocate unique native output directory")


DEFAULT_MANIFEST = "scripts/native_validation/phase3d6_native_candidate_manifest.sha256"


def source_manifest(repo: Path, manifest: str = DEFAULT_MANIFEST) -> tuple[str, dict[str, str]]:
    root = repo.resolve()
    path = (root / manifest).resolve()
    if not path.is_relative_to(root):
        raise ValueError("manifest path escapes the repository")
    if not path.is_file():
        raise FileNotFoundError(f"candidate manifest missing: {path}")
    rows = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64 or any(c not in "0123456789abcdefABCDEF" for c in parts[0]):
            raise ValueError(f"invalid SHA-256 manifest row {line_number}")
        digest, rel = parts
        rel = rel.strip().lstrip("*")
        relative = PurePosixPath(rel)
        if (not rel or "\\" in rel or relative.is_absolute()
                or any(part in ("", ".", "..") for part in relative.parts)):
            raise ValueError(f"unsafe manifest path at row {line_number}: {rel!r}")
        if rel in rows:
            raise ValueError(f"duplicate manifest path at row {line_number}: {rel!r}")
        rows[rel] = digest.lower()
    if not rows:
        raise ValueError("source manifest is empty")
    return hashlib.sha256(path.read_bytes()).hexdigest(), rows


def verify_source(repo: Path, manifest: str = DEFAULT_MANIFEST) -> dict:
    repo = repo.resolve()
    try:
        manifest_hash, expected = source_manifest(repo, manifest)
    except (OSError, UnicodeError, ValueError) as exc:
        return {"status": "fail", "manifest_sha256": None, "files_checked": 0,
                "failures": [{"path": manifest,
                              "status": "invalid_manifest", "detail": f"{type(exc).__name__}: {exc}"}]}
    bad = []
    for rel, digest in expected.items():
        p = (repo / Path(*PurePosixPath(rel).parts)).resolve()
        if repo not in p.parents:
            bad.append({"path": rel, "status": "outside_repository"})
            continue
        if not p.is_file():
            bad.append({"path": rel, "status": "missing"})
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != digest:
            bad.append({"path": rel, "status": "hash_mismatch", "expected": digest, "actual": actual})
    return {"status": "pass" if not bad else "fail", "manifest_sha256": manifest_hash,
            "files_checked": len(expected), "failures": bad}


def environment_resources() -> dict:
    available = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                available = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    try:
        load = [float(x) for x in Path("/proc/loadavg").read_text().split()[:3]]
    except (OSError, ValueError):
        load = None
    return {"memory_available_kib": available, "cpu_count": os.cpu_count(), "load_average": load,
            "kernel": platform.release(), "python": platform.python_version()}


def resource_gate(row: dict, max_children: int) -> tuple[bool, str, dict]:
    env = environment_resources()
    peak = int(row.get("estimated_peak_children") or 0)
    if peak > max_children:
        return False, f"planned child peak {peak} exceeds configured limit {max_children}", env
    if env["memory_available_kib"] is None:
        return False, "MemAvailable is unavailable", env
    if env["memory_available_kib"] < 512 * 1024:
        return False, "less than 512 MiB is currently available", env
    if env["load_average"] and env["cpu_count"] and env["load_average"][0] > env["cpu_count"] * 2:
        return False, "one-minute load exceeds twice the online CPU count", env
    return True, "resource preflight passed", env


def _write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, default=str)
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def run_bounded(argv: list[str], timeout_s: float, log_path: Path, result_path: Path,
                cwd: Path = ROOT) -> dict:
    """Run one owned process group. On timeout, signal only this group and preserve its log and status."""
    t0 = time.monotonic()
    timed_out = interrupted = False
    exit_code = None
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log:
        try:
            proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                    cwd=str(cwd))
        except OSError as exc:
            result = {"argv": argv, "status": "failed", "exit_code": 127, "timed_out": False,
                      "elapsed_s": time.monotonic() - t0, "log": str(log_path),
                      "startup_error": f"{type(exc).__name__}: {exc}"}
            _write_json(result_path, result)
            return result
        try:
            exit_code = proc.wait(timeout=timeout_s)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            timed_out = isinstance(exc, subprocess.TimeoutExpired)
            interrupted = not timed_out
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                exit_code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                exit_code = proc.wait(timeout=5)
    status = "interrupted" if interrupted else "timeout" if timed_out else "complete" if exit_code == 0 else "failed"
    result = {"argv": argv, "status": status,
              "exit_code": exit_code, "timed_out": timed_out, "elapsed_s": time.monotonic() - t0,
              "log": str(log_path)}
    _write_json(result_path, result)
    return result


def _cmd_args(row: dict, python: str, repo: Path) -> list[str]:
    c = row["command"]
    if "cmd" in c:
        args = [python, str(repo / "scripts/native_validation/phase3d2_harness.py"), c["cmd"],
                "--out-root", str(repo / row["output"]), "--seed", str(row.get("seed", 0))]
        for key in ("n", "reps", "spacing", "interval", "batches", "gap", "life", "burst", "rcvbuf", "loss_anchors", "duration"):
            if key in c:
                option = key.replace("_", "-")
                args.extend((f"--{option}", str(c[key])))
        if "modes" in c:
            args.extend(("--modes", *c["modes"]))
        args.extend(("--collector-instrumentation", c.get("instrumentation", "off")))
        return args
    args = [python, str(repo / "scripts/native_validation/phase3d6_fault_injection.py"),
            "--scenario", c["scenario"], "--seed", str(row.get("seed", 0))]
    for key in ("workload_size", "repetitions", "timeout_s", "loss_indications", "queue_capacity"):
        if key in c:
            cli_key = "timeout" if key == "timeout_s" else key.replace("_", "-")
            args.extend((f"--{cli_key}", str(c[key])))
    if "resource_counts" in c:
        args.append("--resource-counts")
        args.extend(str(x) for x in c["resource_counts"])
    return args


def record_run(plan: dict, key: str, index: int, result: dict, validity: str | None = None) -> None:
    rows = plan[key]
    row = next(x for x in rows if x["index"] == index)
    row.update(status=result["status"], exit_code=result["exit_code"],
               validity=validity or ("valid_candidate" if result["status"] == "complete" else "invalid"),
               elapsed_s=result.get("elapsed_s"), log=result.get("log"), timed_out=result.get("timed_out"))


def dependency_provenance(python: str) -> dict:
    versions = {}
    for dist in ("pytest", "pydantic", "PyYAML", "fastapi", "uvicorn", "httpx"):
        try:
            versions[dist] = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            versions[dist] = None
    return {"python_executable": python, "python_version": platform.python_version(), "distributions": versions,
            "project_requires_python": ">=3.11", "dependency_source": "pyproject.toml and installed distribution metadata"}


def _preflight(repo: Path, run_dir: Path, python: str, timeout: int, plan: dict,
               manifest: str = DEFAULT_MANIFEST) -> bool:
    source = verify_source(repo, manifest)
    plan["source_integrity_status"] = source["status"]
    plan["source_manifest_sha256"] = source["manifest_sha256"]
    _write_json(run_dir / "source_integrity.json", source)
    if source["status"] != "pass":
        plan["native_preflight_status"] = "not_run_source_integrity_failure"
        return False
    p = run_bounded([python, str(repo / "scripts/native_validation/phase3d6_native_preflight.py"),
                     "--out", str(run_dir / "native_preflight.json")], timeout,
                    run_dir / "logs/preflight_environment.log", run_dir / "native_preflight_command.json", cwd=repo)
    if p["status"] != "complete":
        plan["native_preflight_status"] = p["status"]
        return False
    p2 = run_bounded([python, str(repo / "scripts/native_validation/phase3d2_harness.py"), "preflight",
                      "--out-root", str(run_dir / "preflight-harness")], timeout,
                     run_dir / "logs/preflight_cn_proc.log", run_dir / "cn_proc_preflight_command.json", cwd=repo)
    if p2["status"] == "interrupted":
        plan["native_preflight_status"] = "interrupted"
        return False
    candidates = list((run_dir / "preflight-harness").glob("phase3d2-native-preflight-*/preflight.json"))
    cn = json.loads(candidates[0].read_text()) if len(candidates) == 1 else None
    _write_json(run_dir / "cn_proc_preflight.json", cn or {"status": "missing_or_ambiguous"})
    environment = json.loads((run_dir / "native_preflight.json").read_text())
    ready = (p2["status"] == "complete" and cn is not None and cn.get("native_candidate") is True
             and environment.get("native_candidate") is True)
    plan["native_preflight_status"] = "pass" if ready else "fail_or_non_native"
    plan["environment_comparability"] = environment.get("environment_differences")
    return ready


def _merge_fault_outputs(run_dir: Path, plan: dict) -> dict:
    results = []
    sources = []
    errors = []
    for row in plan["synthetic_campaigns"]:
        p = run_dir / row["output"] / "evidence" / "phase3d6_fault_results.json"
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            results.extend(doc.get("results", []))
            sources.append({"path": str(p.relative_to(run_dir)), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                            "status": doc.get("status")})
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{p}: {exc}")
    out = {"schema": "phase3d6-fault-results-v1", "scenario": "native_campaign_synthetic_subcampaigns",
           "seed": plan["randomization_seed"], "repetitions": plan["repetitions_per_comparative_cell"],
           "source_sha256": {"campaigns": sources}, "scenario_count": len(results), "results": results,
           "status": "fail" if errors or any(x.get("status") != "pass" for x in results) else
           "pass" if results and len(sources) == len(plan["synthetic_campaigns"]) else "incomplete",
           "source_campaigns": sources, "missing_or_invalid_campaigns": errors}
    path = run_dir / "fault/phase3d6_fault_results.json"
    _write_json(path, out)
    (path.parent / "phase3d6_fault_results.sha256").write_text(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n", encoding="ascii")
    return out


def execute(args) -> tuple[int, Path]:
    repo = Path(args.repo).resolve()
    mode = args.mode
    manifest = getattr(args, "manifest", DEFAULT_MANIFEST)
    selected = (args.experiment,) if args.experiment else EXPERIMENTS
    run_dir = unique_run_dir(Path(args.out_root).resolve())
    plan = build_plan(run_dir, selected, args.repetitions, args.seed, args.max_children)
    plan.update({"run_id": run_dir.name, "mode": mode, "repository": str(repo),
                 "native_verification_performed": False, "dependency_provenance": dependency_provenance(args.python),
                 "execution_started_at_utc": datetime.now(timezone.utc).isoformat()})
    plan_path = run_dir / "plan.json"
    _write_json(plan_path, plan)
    if mode == "plan-only":
        plan["execution_classification"] = "dry_run_non_acceptance"
        _write_json(plan_path, plan)
        return 0, run_dir
    if platform.system() != "Linux" or os.geteuid() == 0:
        plan["execution_classification"] = "refused_non_linux_or_root"
        plan["refusal_reason"] = "native experiments require a native Linux non-root session"
        _write_json(plan_path, plan)
        return 3, run_dir
    source = verify_source(repo, manifest)
    plan["source_integrity_status"] = source["status"]
    plan["source_manifest_sha256"] = source["manifest_sha256"]
    _write_json(run_dir / "source_integrity.json", source)
    if source["status"] != "pass":
        _write_json(plan_path, plan)
        return 3, run_dir

    if mode in ("preflight-only", "full", "experiment"):
        if not _preflight(repo, run_dir, args.python, args.command_timeout, plan, manifest):
            plan["execution_classification"] = "preflight_failed_or_incomparable"
            _write_json(plan_path, plan)
            return 3, run_dir
    if mode in ("regression-only", "full"):
        result = run_bounded([args.python, "-m", "pytest", "-q", "-rs"], args.command_timeout,
                             run_dir / "logs/native_regression.log", run_dir / "native_regression_command.json", cwd=repo)
        plan["native_regression"] = result
        _write_json(plan_path, plan)
        if result["status"] != "complete":
            plan["execution_classification"] = "native_regression_failed"
            _write_json(plan_path, plan)
            return 3, run_dir
    if mode == "preflight-only":
        plan["native_verification_performed"] = True
        plan["execution_classification"] = "preflight_only_no_experiment_acceptance"
        _write_json(plan_path, plan)
        return 0, run_dir
    if mode == "regression-only":
        plan["execution_classification"] = "native_regression_only"
        _write_json(plan_path, plan)
        return 0, run_dir

    plan["native_verification_performed"] = True
    start = time.monotonic()
    for key in ("native_runs", "synthetic_campaigns"):
        for row in plan[key]:
            if time.monotonic() - start >= args.max_duration:
                row.update(status="skipped_global_timeout", validity="invalid")
                _write_json(plan_path, plan)
                continue
            ok, reason, resources = resource_gate(row, args.max_children)
            row["resource_preflight"] = resources
            if not ok:
                row.update(status="skipped_resource_limit", validity="invalid", skip_reason=reason)
                _write_json(plan_path, plan)
                continue
            before = verify_source(repo, manifest)
            if before["status"] != "pass" or before["manifest_sha256"] != plan["source_manifest_sha256"]:
                row.update(status="source_integrity_changed", validity="invalid", skip_reason="candidate changed during run")
                plan["source_integrity_status"] = "fail_during_run"
                _write_json(plan_path, plan)
                break
            row["seed"] = args.seed + row["index"] * 1009 + row.get("repetition", 0)
            command = _cmd_args(row, args.python, repo)
            log_base = run_dir / row["output"]
            if key == "synthetic_campaigns":
                command.extend(("--outdir", str(log_base / "evidence")))
            else:
                command[command.index("--out-root") + 1] = str(run_dir / row["output"])
            timeout_s = min(int(row["timeout_s"]), max(1, args.max_duration - int(time.monotonic() - start)))
            result = run_bounded(command, timeout_s, log_base / "runner.log",
                                 log_base / "runner_status.json", cwd=repo)
            interrupted = result["status"] == "interrupted"
            after = verify_source(repo, manifest)
            if after["status"] != "pass" or after["manifest_sha256"] != plan["source_manifest_sha256"]:
                result["status"] = "source_integrity_changed"
                plan["source_integrity_status"] = "fail_during_run"
            record_run(plan, key, row["index"], result)
            row["source_integrity_after_run"] = after["status"]
            if interrupted:
                plan["execution_classification"] = "interrupted_during_workload"
            _write_json(plan_path, plan)
            if interrupted:
                return 130, run_dir
    fault = _merge_fault_outputs(run_dir, plan)
    plan["fault_campaign_status"] = fault["status"]
    plan["execution_classification"] = "completed_campaign_with_failures" if (
        fault["status"] != "pass" or any(x.get("validity") != "valid_candidate" for x in plan["native_runs"])
        or any(x.get("validity") != "valid_candidate" for x in plan["synthetic_campaigns"])) else "campaign_complete_pending_aggregate"
    _write_json(plan_path, plan)
    from phase3d6_native_aggregate import write_aggregate
    aggregate = write_aggregate(run_dir, manifest=source_manifest(repo, manifest)[1])
    plan["aggregate_status"] = aggregate.get("status")
    if aggregate.get("status") == "pass":
        plan["execution_classification"] = "accepted_by_aggregate"
    _write_json(plan_path, plan)
    return (0 if aggregate.get("status") == "pass" else 2), run_dir


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=("plan-only", "preflight-only", "regression-only", "experiment", "full"),
                    required=True)
    ap.add_argument("--experiment", choices=EXPERIMENTS)
    ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--out-root", default=str(ROOT / "benchmark-results"))
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--repetitions", type=int, default=5)
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--max-children", type=int, default=100)
    ap.add_argument("--max-duration", type=int, default=3600)
    ap.add_argument("--command-timeout", type=int, default=900)
    args = ap.parse_args(argv)
    if args.mode == "experiment" and not args.experiment:
        ap.error("--experiment E1..E8 is required with --mode experiment")
    if args.mode not in ("experiment", "plan-only") and args.experiment:
        ap.error("--experiment is valid only with --mode experiment or plan-only")
    if args.mode == "plan-only":
        args.max_duration = 3600
    if not 1 <= args.max_duration <= 7200 or not 10 <= args.command_timeout <= 1800:
        ap.error("duration limits are outside the declared safety bounds")
    code, out = execute(args)
    print(json.dumps({"output": str(out), "exit_code": code,
                      "native_verification_performed": json.loads((out / "plan.json").read_text())["native_verification_performed"]}, indent=1))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
