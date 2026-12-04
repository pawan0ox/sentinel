#!/usr/bin/env python3
"""Aggregate Phase 3D.6 native and deterministic synthetic evidence without inventing missing measurements.

The evaluator keeps failed/invalid runs, distinguishes exact from conditional attribution, and treats unsupported
values as null. It reports experiment validity and correctness evidence; it never chooses an ingestion architecture.
"""
from __future__ import annotations

import argparse
import json
import hashlib
import statistics
from collections import defaultdict
from pathlib import Path

from phase3d6_artifacts import evidence_path, read_harness, read_json as _read

FAULT_SCHEMA = "phase3d6-fault-results-v1"


def _spread(values: list):
    xs = [x for x in values if isinstance(x, (int, float)) and not isinstance(x, bool)]
    return {"median": statistics.median(xs), "min": min(xs), "max": max(xs), "n": len(xs)} if xs else None


def aggregate_fault_results(path: Path) -> dict:
    doc = _read(path)
    if not isinstance(doc, dict) or doc.get("schema") != FAULT_SCHEMA:
        return {"valid": False, "status": "invalid", "reason": "missing or unsupported fault-results schema",
                "source": str(path)}
    rows = doc.get("results")
    if not isinstance(rows, list):
        return {"valid": False, "status": "invalid", "reason": "results must be an array", "source": str(path)}
    invalid, failed = [], []
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        if not isinstance(row, dict) or not row.get("scenario_id"):
            invalid.append("malformed scenario row")
            continue
        groups[row["scenario_id"]].append(row)
        if row.get("status") != "pass":
            failed.append({"scenario_id": row["scenario_id"], "status": row.get("status"),
                           "error": row.get("error")})
    per_scenario = {}
    total_fabricated = total_wrong_exact = total_queue_dropped = 0
    total_exact = total_conditional = total_unknown = 0
    resource_peak, recovery = [], []
    saw_evaluation = saw_queue_count = False
    for name, group in sorted(groups.items()):
        evs, drops, fails = [], [], 0
        for row in group:
            candidate_evaluation = row.get("evaluation") or row.get("observed")
            ev = candidate_evaluation if isinstance(candidate_evaluation, dict) else {}
            observed = row.get("observed") if isinstance(row.get("observed"), dict) else {}
            if "fabricated_lifecycle_observations" in ev:
                saw_evaluation = True
                total_fabricated += ev["fabricated_lifecycle_observations"]
                total_wrong_exact += ev.get("wrong_exact_identity_attributions", 0)
                total_exact += ev.get("exact_identity_observations", 0)
                total_conditional += ev.get("conditional_or_pid_only_observations", 0)
                total_unknown += ev.get("unknown_identity_observations", 0)
            q = row.get("queue") or ev.get("queue") or observed.get("queue")
            if q and isinstance(q.get("dropped"), int):
                saw_queue_count = True
                total_queue_dropped += q["dropped"]
                drops.append(q["dropped"])
            if row.get("scenario_id") == "resource_bound":
                resource_peak.append(observed.get("tracemalloc_peak_bytes"))
            rec = row.get("reconciliation") or observed.get("reconciliation")
            if rec and isinstance(rec.get("completed_epoch"), int):
                recovery.append(rec.get("completed_epoch"))
            if row.get("status") != "pass":
                fails += 1
        per_scenario[name] = {"repetitions": len(group), "passed": len(group) - fails, "failed": fails,
                              "queue_drops": _spread(drops),
                              "resource_peak_bytes": _spread(resource_peak) if name == "resource_bound" else None}
    declared = doc.get("status")
    status = ("incomplete" if not rows or declared in ("unsupported", "incomplete") else
              "fail" if failed or invalid or declared == "fail" else "pass")
    return {"valid": status == "pass" and not invalid, "status": status,
            "source": str(path), "schema": doc.get("schema"), "scenario": doc.get("scenario"),
            "seed": doc.get("seed"), "repetitions": doc.get("repetitions"),
            "execution_order": doc.get("execution_order", []), "source_sha256": doc.get("source_sha256"),
            "scenario_count": len(rows), "per_scenario": per_scenario,
            "ground_truth_evaluation": ({"fabricated_lifecycle_observations": total_fabricated,
                "wrong_exact_identity_attributions": total_wrong_exact,
                "exact_identity_observations": total_exact, "conditional_or_pid_only_observations": total_conditional,
                "unknown_identity_observations": total_unknown, "incorrect_merges": None,
                "incorrect_merges_note": "Not inferable from one collector's suppression counter; compare independent source facts."}
                if saw_evaluation else {"fabricated_lifecycle_observations": None,
                "wrong_exact_identity_attributions": None, "exact_identity_observations": None,
                "conditional_or_pid_only_observations": None, "unknown_identity_observations": None,
                "incorrect_merges": None,
                "incorrect_merges_note": "No independent evaluation rows were present."}),
            "queue_drops_total": total_queue_dropped if saw_queue_count else None,
            "resource_peak_bytes": _spread(resource_peak),
            "failures": failed, "invalid_rows": invalid}


def aggregate_harness_run(plan_row: dict, root: Path, manifest=None) -> dict:
    result = {k: plan_row.get(k) for k in ("index", "experiment", "repetition", "exit_code", "status", "validity")}
    result.update(valid=False, evidence_status="incomplete", objective_status="unavailable")
    if plan_row.get("timed_out") or plan_row.get("status") == "timeout":
        return {**result, "execution": "timeout", "reasons": ["runner timed out"]}
    if plan_row.get("exit_code") != 0 or plan_row.get("status") != "complete":
        return {**result, "execution": "failed", "reasons": ["runner did not complete successfully"]}
    result["execution"] = "completed"
    if plan_row.get("validity") != "valid_candidate" or plan_row.get("source_integrity_after_run") != "pass":
        return {**result, "reasons": ["runner declared invalid evidence or source integrity is missing"]}
    command = (plan_row.get("command") or {}).get("cmd")
    run_dir = evidence_path(root, plan_row.get("output"))
    candidates = sorted(run_dir.glob(f"phase3d2-native-{command}-*")) if run_dir and command else []
    if len(candidates) != 1 or not candidates[0].is_dir() or not candidates[0].resolve().is_relative_to(run_dir):
        return {**result, "reasons": ["missing or ambiguous harness directory for experiment"]}
    hdir = candidates[0]
    try:
        cfg, env, metrics, diagnostics, raw, loss = read_harness(hdir, plan_row, manifest)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return {**result, "reasons": [str(exc)]}
    event_diag = [d["event_collector"] for d in diagnostics if isinstance(d.get("event_collector"), dict)]
    categories = (event_diag[0].get("loss") or {}).get("by_category") if loss else None
    socket = (event_diag[0].get("transport") or {}).get("socket") if loss else None
    if isinstance(categories, dict):
        transport_observed = any(categories.get(k, 0) for k in ("transport_enobufs", "transport_truncation"))
        if isinstance(socket, dict) and (socket.get("drops_delta") or 0) > 0:
            transport_observed = True
        objective = "observed" if transport_observed else "unobserved"
    else:
        objective = "unsupported" if loss else "measured"
    return {**result, "valid": True, "evidence_status": "valid", "reasons": [],
            "harness_dir": str(hdir.relative_to(root)), "environment": env,
            "configuration": plan_row["command"], "source_sha256": cfg.get("source_sha256"),
            "methodology": cfg["methodology_version"], "instrumentation": cfg["collector_instrumentation"],
            "objective_status": objective,
            "loss": {k: v for k, v in loss.items() if k != "summary"} if loss else None,
            "modes": metrics, "diagnostics": diagnostics,
            "transport_loss_evidence": [
                {"loss": d.get("loss"), "socket": (d.get("transport") or {}).get("socket"),
                 "advisory_sequence": d.get("sequence")} for d in event_diag],
            "observation_delivery_loss": [d.get("queue") for d in event_diag],
            "reconciliation_outcomes": [d.get("reconciliation") for d in event_diag],
            "resource_measurements": [d["recomputed"] for d in diagnostics]}


def _synthetic_rows(exp, plan):
    runs = []
    for row in plan:
        directory = evidence_path(exp, row.get("output"))
        path = directory / "evidence/phase3d6_fault_results.json" if directory else None
        if not path or not path.is_file() or row.get("source_integrity_after_run") != "pass" or (
            row.get("status"), row.get("exit_code"), row.get("validity")
        ) != ("complete", 0, "valid_candidate") or row.get("timed_out"):
            runs.append({"index": row.get("index"), "valid": False, "status": "incomplete"})
            continue
        checksum = path.with_suffix(".sha256")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        checksum_ok = checksum.is_file() and checksum.read_text().split()[:1] == [digest]
        result = aggregate_fault_results(path)
        runs.append({"index": row["index"], **result, "sha256": digest,
                     "checksum_verified": checksum_ok, "valid": checksum_ok and result.get("valid") is True})
    return runs


def aggregate_experiment(exp: Path, manifest=None) -> dict:
    plan = _read(exp / "plan.json")
    if not isinstance(plan, dict) or not isinstance(plan.get("native_runs"), list):
        return {"valid": False, "status": "incomplete", "reason": "missing native runs plan", "runs": []}
    planned = plan["native_runs"]
    synthetic = plan.get("synthetic_campaigns")
    if not isinstance(synthetic, list) or not all(isinstance(r, dict) for r in planned + synthetic):
        return {"valid": False, "status": "incomplete", "reason": "malformed run plan", "runs": []}
    rows = [aggregate_harness_run(row, exp, manifest) for row in planned]
    synthetic_rows = _synthetic_rows(exp, synthetic)
    invalid = sum(not row["valid"] for row in rows)
    synthetic_invalid = sum(not row["valid"] for row in synthetic_rows)
    env = _read(exp / "native_preflight.json")
    cn = _read(exp / "cn_proc_preflight.json")
    ready = all(isinstance(p, dict) and p.get("native_candidate") is True for p in (env, cn))
    source = _read(exp / "source_integrity.json")
    source_ok = (isinstance(source, dict) and source.get("status") == "pass"
                 and plan.get("source_integrity_status") == "pass"
                 and bool(source.get("manifest_sha256"))
                 and source["manifest_sha256"] == plan.get("source_manifest_sha256"))
    regression = _read(exp / "native_regression_command.json")
    regression_ok = (isinstance(regression, dict) and regression.get("status") == "complete"
                     and regression.get("exit_code") == 0 and regression.get("timed_out") is False)
    expected = (plan.get("planned_native_invocation_count"), plan.get("planned_synthetic_campaign_count"))
    counts_ok = expected == (len(rows), len(synthetic_rows))
    valid = bool(rows) and not invalid and not synthetic_invalid and counts_ok and source_ok and ready
    accepted_evidence = valid and regression_ok and plan.get("mode") == "full"
    return {"schema": "phase3d6-independent-aggregate-v2", "valid": valid,
            "status": "pass" if accepted_evidence else "fail" if invalid or synthetic_invalid else "incomplete",
            "native_acceptance_scope": "Evidence validity only; native objectives require separate analysis.",
            "native_preflight": env, "cn_proc_preflight": cn, "native_preflight_passed": ready,
            "source_integrity_status": "pass" if source_ok else "fail",
            "environment_comparability": plan.get("environment_comparability"),
            "native_regression_passed": regression_ok, "planned_run_count": len(planned),
            "valid_run_count": len(rows) - invalid, "invalid_run_count": invalid,
            "synthetic_campaign_count": len(synthetic_rows), "invalid_synthetic_campaign_count": synthetic_invalid,
            "runs": rows, "synthetic_campaigns": synthetic_rows,
            "native_pid_reuse": _aggregate_pid_reuse(rows, exp),
            "recovery_duration_s": None}


def _aggregate_pid_reuse(run_rows: list[dict], root: Path) -> dict:
    identities: dict[int, set[int]] = defaultdict(set)
    for row in run_rows:
        hdir = row.get("harness_dir")
        if not hdir or not row["valid"]:
            continue
        raw = _read(root / hdir / "raw_runs.json")
        if isinstance(raw, dict):
            raw = [raw]
        if not isinstance(raw, list):
            continue
        for raw_run in raw:
            for child in raw_run.get("children", []):
                pid, start = child.get("pid"), child.get("gt_starttime")
                if isinstance(pid, int) and isinstance(start, int):
                    identities[pid].add(start)
    pairs = {str(pid): sorted(starts) for pid, starts in identities.items() if len(starts) > 1}
    return {"status": "observed" if pairs else "unobserved", "reuse_pairs": pairs,
            "note": "No same-PID/different-starttime pair is inconclusive, not a pass."}


def write_aggregate(exp: Path, out: Path | None = None, manifest=None) -> dict:
    result = aggregate_experiment(exp, manifest)
    target = out or exp
    if out is not None:
        target.mkdir(parents=True, exist_ok=False)
    acceptance = {k: result.get(k) for k in (
        "schema", "status", "valid", "native_acceptance_scope", "native_preflight_passed", "native_regression_passed",
        "planned_run_count", "valid_run_count", "invalid_run_count", "synthetic_campaign_count",
        "invalid_synthetic_campaign_count")}
    paths = {name: target / name for name in ("aggregate.json", "acceptance.json", "AGGREGATE.md")}
    if any(path.exists() for path in paths.values()):
        raise FileExistsError(f"refusing to overwrite aggregate files in {target}")
    for name, value in (("aggregate.json", result), ("acceptance.json", acceptance)):
        with paths[name].open("x", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
    paths["AGGREGATE.md"].write_text(
        f"# Phase 3D.6 evidence evaluation v2\n\nEvidence status **{result.get('status')}**\n\n"
        f"{result.get('valid_run_count', 0)} valid and {result.get('invalid_run_count', 0)} invalid runs. "
        "See aggregate.json for raw-evidence recomputation and per-run objectives.\n", encoding="utf-8")
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exp", type=Path, required=True)
    ap.add_argument("--analysis-out", type=Path)
    ap.add_argument("--manifest-repo", type=Path)
    args = ap.parse_args(argv)
    manifest = None
    if args.manifest_repo:
        from phase3d6_native_runner import source_manifest
        digest, manifest = source_manifest(args.manifest_repo)
        verification = _read(args.exp / "source_integrity.json")
        if not isinstance(verification, dict) or digest != verification.get("manifest_sha256"):
            ap.error("manifest does not identify the evidence source")
    result = write_aggregate(args.exp.resolve(), args.analysis_out, manifest)
    print(json.dumps({k: result.get(k) for k in (
        "status", "valid_run_count", "invalid_run_count", "synthetic_campaign_count", "invalid_synthetic_campaign_count")}))
    return 0 if result.get("status") == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
