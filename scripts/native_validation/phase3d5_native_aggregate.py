"""Phase 3D.5 native comparison aggregation (offline; reads harness outputs, writes nothing else).

    python scripts/native_validation/phase3d5_native_aggregate.py --exp <experiment dir>

Inputs: <exp>/plan.json (written by phase3d5_native_comparison.sh: one entry per planned run with configuration,
repetition, order index, output root, exit code and pre-run resources) and, per run, the harness concurrent output
directory (summary.json, diagnostics.json, raw_runs.json, config.json, execution.json).

Outputs (refuses to overwrite): <exp>/aggregate.json, <exp>/AGGREGATE.md, <exp>/acceptance.json.

Rules: identity/metadata numbers come from the harness's methodology-3d4f.3 summaries unchanged. Performance numbers
are COLLECTOR-WIDE (not restricted to benchmark children). Per-batch-size distributions are interval histograms from
bucket-count differences between consecutive epochs (never from subtracting percentiles); interval min/max are not
derivable. Anything not present is reported as null ("unavailable"), never 0. The acceptance file states whether the
experiment ran as planned; it never declares an architectural improvement.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from sentinel.collectors.perf_stats import NBUCKETS, delta  # noqa: E402

EXPECTED_ARCH = {"A": "3d4-single-lock", "B": "3d5-split-queue-lock", "C": "3d5-split-queue-lock",
                 "D": "3d4-single-lock"}
EXPECTED_INSTR = {"A": True, "B": True, "C": False, "D": False}
SUMMARY_FRACS = ("creation_captured", "creation_captured_exact", "creation_captured_conditional", "exit_captured",
                 "full_metadata")
SUMMARY_COUNTS = ("duplicate_creations", "duplicate_exits", "missing_creation")
HISTS = ("receipt_to_processing_start", "ingest_lock_wait", "ingest_lock_hold", "poll_lock_wait", "poll_lock_hold",
         "poll_queue_lock_wait", "poll_queue_lock_hold", "procfs_child", "parent_lookup_listener", "handle_exec",
         "queue_residence", "grace_scan", "poll_total")
# Instrumentation definitions shared by the original-layout snapshot (A/D) and the revised build (B/C). Lock metrics
# are NOT comparable across layouts: A/D time one state-lock acquisition per DATAGRAM and poll's single lock covers
# grace scan + drain; B/C time one acquisition per NOTIFICATION, poll's state lock covers the grace scan only and the
# drain is under the queue lock (poll_queue_lock_* exists only in B/C).
COMPARABLE_ACROSS_LAYOUTS = ("receipt_to_processing_start", "procfs_child", "parent_lookup_listener", "handle_exec",
                             "queue_residence", "poll_total")
LAYOUT_SPECIFIC = ("ingest_lock_wait", "ingest_lock_hold", "poll_lock_wait", "poll_lock_hold",
                   "poll_queue_lock_wait", "poll_queue_lock_hold", "grace_scan")
EPOCHS = (("batch10", "before_batch10", "before_batch50"), ("batch50", "before_batch50", "before_batch100"),
          ("batch100", "before_batch100", "after_last_batch"), ("drain", "after_last_batch", "after_drain"))


def load(p: Path):
    return json.loads(p.read_text()) if p.exists() else None


def num(m):
    return m.get("num") if isinstance(m, dict) else m


def harness_dir(run_root: Path) -> Path | None:
    ds = sorted(run_root.glob("phase3d2-native-concurrent-*")) if run_root.exists() else []
    return ds[0] if len(ds) == 1 else None


def run_record(entry: dict, exp: Path) -> dict:
    rr = {k: entry.get(k) for k in ("index", "config", "rep", "rc", "resources_before")}
    d = harness_dir(exp / entry["out_root"])
    if d is None:
        return {**rr, "valid": False, "reason": "harness output directory missing or ambiguous"}
    # actual harness artifacts (phase3d2_harness.write_status / dump / main): run_status.json {"state": ...}
    status, cfg, ex = load(d / "run_status.json") or {}, load(d / "config.json") or {}, load(d / "execution.json") or {}
    summ, diags, raw = load(d / "summary.json"), load(d / "diagnostics.json"), load(d / "raw_runs.json")
    rr.update(dir=str(d.relative_to(exp)), status=status.get("state"), arch=cfg.get("collector_lock_architecture"),
              instrumentation=cfg.get("collector_perf_instrumentation"), module=cfg.get("collector_module_file"),
              methodology=cfg.get("methodology_version"), schema=cfg.get("output_schema_version"),
              modes_requested=cfg.get("modes_requested"),
              modes_executed=[e.get("mode") for e in ex.get("executed", [])],
              instrumentation_active=[e.get("perf_instrumentation_active") for e in ex.get("executed", [])],
              source_sha256=cfg.get("source_sha256"))
    problems = []
    if entry.get("rc") != 0 or status.get("state") != "complete":
        problems.append(f"harness rc={entry.get('rc')} run_status={status.get('state')}")
    if rr["modes_executed"] != rr["modes_requested"] or not rr["modes_executed"]:
        problems.append(f"executed modes {rr['modes_executed']} != requested {rr['modes_requested']}")
    if rr["arch"] != EXPECTED_ARCH[entry["config"]]:
        problems.append(f"architecture {rr['arch']} != {EXPECTED_ARCH[entry['config']]}")
    if rr["instrumentation"] != EXPECTED_INSTR[entry["config"]] or \
            any(a is not EXPECTED_INSTR[entry["config"]] for a in rr["instrumentation_active"]):
        problems.append("instrumentation setting mismatch")
    if summ is None or diags is None or raw is None:
        problems.append("summary/diagnostics/raw missing")
    rr["valid"], rr["problems"] = not problems, problems
    if summ is None or diags is None or raw is None:
        return rr
    modes = {}
    for row in summ:
        m = modes.setdefault(row["mode"], {"batches": {}})
        m["batches"][str(row.get("batch"))] = {**{k: num(row.get(k)) for k in SUMMARY_FRACS},
                                               **{k: row.get(k) for k in SUMMARY_COUNTS},
                                               "generated": (row.get("creation_captured") or {}).get("den")}
    dg_by_mode = {dg.get("mode"): dg for dg in diags}
    for r in raw:
        dg = dg_by_mode.get(r["mode"], {})
        m = modes.setdefault(r["mode"], {"batches": {}})
        ev = dg.get("event_collector") or {}
        p = ev.get("perf") or {}
        m["collector_wide"] = {
            "loss_events": ev.get("loss_events"), "queue_dropped": ev.get("queue_dropped"),
            "enrichment_attempts_exec": (ev.get("enrichment_attempts") or {}).get("exec"),
            "perf_status": p.get("status", "unavailable"),
            "queue_high_water": (p.get("queue") or {}).get("high_water"),
            "throughput": p.get("throughput"), "grace": {k: v for k, v in (p.get("grace") or {}).items()
                                                         if k in ("deferred", "forced_acquisitions")} or None,
            "harness_cpu_s": r.get("harness_cpu_s"), "maxrss_kb_after": r.get("maxrss_kb_after"),
            "durations": {h: _cumulative((p.get("durations") or {}).get(h)) for h in HISTS}}
        m["epochs"] = epoch_deltas(r.get("perf_epochs"))
    rr["modes"] = modes
    return rr


def _cumulative(h):
    """Whole-run histogram for quantitative use, or None when missing or not a validated (consistent) snapshot."""
    if h is None or h.get("consistent") is False:
        return None
    return {k: v for k, v in h.items() if k != "buckets"}


def interval(ha, hb):
    """Interval distribution between two snapshots of one histogram from BUCKET differences, or an explicit reason.
    Cumulative percentiles are never subtracted."""
    if ha is None or hb is None:
        return {"unavailable": "not measured by this implementation"}
    if "buckets" not in ha or "buckets" not in hb:
        return {"unavailable": "snapshot has no buckets"}
    if len(ha["buckets"]) != NBUCKETS or len(hb["buckets"]) != NBUCKETS:
        return {"unavailable": "incompatible bucket layout"}
    if ha.get("consistent") is not True or hb.get("consistent") is not True:
        return {"unavailable": "inconsistent (unvalidated) snapshot"}
    if hb["count"] < ha["count"] or any(y < x for x, y in zip(ha["buckets"], hb["buckets"])):
        return {"unavailable": "non-monotonic counts (snapshots out of order or from different histograms)"}
    return delta(ha, hb)


def epoch_deltas(epochs):
    if not epochs:
        return None
    by = {e["label"]: e for e in epochs if e}
    out = {}
    for name, a, b in EPOCHS:
        ea, eb = by.get(a), by.get(b)
        if not ea or not eb or not ea.get("perf") or not eb.get("perf") or eb["perf"].get("status") != "collected":
            out[name] = None
            continue
        da, db = ea["perf"]["durations"], eb["perf"]["durations"]
        hs = {h: interval(da.get(h), db.get(h)) for h in HISTS}
        ex_a = ((ea.get("enrichment_attempts") or {}).get("exec") or {})
        ex_b = ((eb.get("enrichment_attempts") or {}).get("exec") or {})
        out[name] = {"interval_ns": eb["t_ns"] - ea["t_ns"], "durations": hs,
                     "loss_events": _d(ea.get("loss_events"), eb.get("loss_events")),
                     "queue_dropped": _d(ea.get("queue_dropped"), eb.get("queue_dropped")),
                     "events_received": _d(ea.get("events_received"), eb.get("events_received")),
                     "exec_enrichment": {k: _d(ex_a.get(k), ex_b.get(k)) for k in ex_b} or None,
                     "queue_high_water_cumulative_at_end": (eb["perf"].get("queue") or {}).get("high_water")}
    return out


def _d(a, b):
    return None if a is None or b is None else b - a


def spread(vals):
    v = [x for x in vals if isinstance(x, (int, float)) and not isinstance(x, bool)]
    if not v:
        return None
    return {"median": statistics.median(v), "min": min(v), "max": max(v), "n": len(v)}


def aggregate(runs: list[dict]) -> dict:
    agg: dict = {}
    for r in runs:
        if not r.get("valid"):
            continue
        for mode, m in r.get("modes", {}).items():
            slot = agg.setdefault(r["config"], {}).setdefault(mode, {"batches": {}, "collector_wide": {},
                                                                     "epochs": {}})
            for b, vals in m["batches"].items():
                for k, v in vals.items():
                    slot["batches"].setdefault(b, {}).setdefault(k, []).append(v)
            cw = m.get("collector_wide") or {}
            for k in ("loss_events", "queue_dropped", "queue_high_water", "harness_cpu_s", "maxrss_kb_after"):
                slot["collector_wide"].setdefault(k, []).append(cw.get(k))
            for h, s in (cw.get("durations") or {}).items():
                for stat in ("p50_ns", "p95_ns", "mean_ns", "max_ns"):
                    slot["collector_wide"].setdefault(f"{h}.{stat}", []).append((s or {}).get(stat))
            for e, ed in (m.get("epochs") or {}).items():
                for h, s in ((ed or {}).get("durations") or {}).items():
                    ok = s is not None and "unavailable" not in s
                    for stat in ("p50_ns", "p95_ns", "mean_ns", "count"):
                        slot["epochs"].setdefault(e, {}).setdefault(f"{h}.{stat}", []).append(
                            s.get(stat) if ok else None)
    for cfg in agg.values():
        for slot in cfg.values():
            slot["batches"] = {b: {k: spread(v) for k, v in d.items()} for b, d in slot["batches"].items()}
            slot["collector_wide"] = {k: spread(v) for k, v in slot["collector_wide"].items()}
            slot["epochs"] = {e: {k: spread(v) for k, v in d.items()} for e, d in slot["epochs"].items()}
    return agg


def overlap(a, b):
    if not a or not b:
        return None
    return not (a["max"] < b["min"] or b["max"] < a["min"])


def indicators(agg: dict) -> dict:
    """Descriptive comparisons only (ranges across runs). No decision is taken here."""
    out = {}
    for x, y, label in (("A", "B", "architecture (A vs B)"), ("B", "C", "instrumentation (B vs C)"),
                        ("A", "D", "instrumentation, original layout (A vs D)")):
        if x not in agg or y not in agg:
            out[label] = "unavailable (configuration missing or no valid runs)"
            continue
        rows = {}
        same_layout = EXPECTED_ARCH[x] == EXPECTED_ARCH[y]
        keys = ["poll_total.p95_ns", "receipt_to_processing_start.p95_ns", "procfs_child.mean_ns",
                "handle_exec.mean_ns", "queue_residence.p95_ns"]
        if same_layout:
            keys.append("ingest_lock_hold.p95_ns")
        else:
            rows["note"] = ("lock metrics excluded: definitions differ between layouts (" + ", ".join(LAYOUT_SPECIFIC)
                            + ")")
        if {x, y} == {"A", "D"}:
            rows["caveat"] = ("A vs D is NOT a clean instrumentation-overhead measurement: the original-layout "
                              "snapshot still takes timestamps with instrumentation disabled")
        for mode in sorted(set(agg[x]) & set(agg[y])):
            for key in keys:
                a, b = agg[x][mode]["collector_wide"].get(key), agg[y][mode]["collector_wide"].get(key)
                rows[f"{mode}:{key}"] = {x: a, y: b, "ranges_overlap": overlap(a, b)}
            for batch in sorted(set(agg[x][mode]["batches"]) & set(agg[y][mode]["batches"])):
                for key in ("creation_captured_exact", "full_metadata"):
                    a, b = agg[x][mode]["batches"][batch].get(key), agg[y][mode]["batches"][batch].get(key)
                    rows[f"{mode}:{batch}:{key}"] = {x: a, y: b, "ranges_overlap": overlap(a, b)}
        out[label] = rows
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", required=True)
    a = ap.parse_args(argv)
    exp = Path(a.exp)
    plan = load(exp / "plan.json")
    if plan is None:
        raise SystemExit("plan.json missing")
    for name in ("aggregate.json", "AGGREGATE.md", "acceptance.json"):
        if (exp / name).exists():
            raise SystemExit(f"refusing to overwrite {exp / name}")
    runs = [run_record(e, exp) if e.get("executed") else {**{k: e.get(k) for k in ("index", "config", "rep")},
                                                           "valid": False, "reason": e.get("skip_reason", "not run")}
            for e in plan["runs"]]
    agg = aggregate(runs)
    ind = indicators(agg)
    hashes = {}
    for r in runs:
        if r.get("source_sha256"):
            hashes.setdefault(r["config"], set()).add(json.dumps(r["source_sha256"], sort_keys=True))
    per_cfg = {}
    for cfg in sorted({e["config"] for e in plan["runs"]}):
        rs = [r for r in runs if r["config"] == cfg]
        per_cfg[cfg] = {"planned": len(rs), "valid": sum(bool(r.get("valid")) for r in rs),
                        "invalid": [{"index": r.get("index"), "problems": r.get("problems") or r.get("reason")}
                                    for r in rs if not r.get("valid")],
                        "source_hashes_consistent": len(hashes.get(cfg, ())) <= 1}
    pre = plan.get("preconditions", {})
    expected_cfgs = sorted({x.split(":")[0] for x in pre.get("sequence", [])}) or sorted(per_cfg)
    missing = [c for c in expected_cfgs if per_cfg.get(c, {}).get("planned", 0) == 0]
    complete = (not missing and all(v["planned"] > 0 and v["valid"] == v["planned"]
                                    and v["source_hashes_consistent"] for v in per_cfg.values()))
    blockers = []
    if missing:
        blockers.append(f"configurations without runs: {missing}")
    if not complete:
        blockers.append("not every planned run is valid")
    if pre.get("historical_inputs_unchanged") is not True:
        blockers.append("historical inputs changed or not verified")
    if pre.get("regression_suite_rc") != 0:
        blockers.append(f"native regression suite rc={pre.get('regression_suite_rc')} (must be 0)")
    if pre.get("preflight_rc") != 0:
        blockers.append(f"preflight rc={pre.get('preflight_rc')}")
    acceptance = {
        "experiment": exp.name, "preconditions": pre, "configurations": per_cfg,
        "all_planned_runs_valid": complete,
        "historical_inputs_unchanged": pre.get("historical_inputs_unchanged"),
        "environment_matches_expected": pre.get("environment_matches_expected"),
        "environment": pre.get("environment"),
        "blockers": blockers,
        # complete: every planned run of every configuration valid AND all preconditions met. A run set that is
        # complete but on a non-matching environment is preserved and labelled, never classified as complete.
        "experiment_status": ("incomplete_or_invalid" if blockers else
                              "complete" if pre.get("environment_matches_expected") is True else
                              "complete_environment_mismatch"),
        "comparability": {"comparable_across_layouts": list(COMPARABLE_ACROSS_LAYOUTS),
                          "layout_specific": list(LAYOUT_SPECIFIC),
                          "a_vs_d": "not a clean instrumentation-overhead measurement (see caveat)"},
        "architectural_decision": "NOT DETERMINED AUTOMATICALLY: owner review against the documented decision "
                                  "framework (docs/PHASE3D5_CONCURRENCY_AND_NATIVE_EXPERIMENT_PLAN.md section 19)",
        "unavailable_note": "null values are measurements not collected by that configuration"}
    (exp / "aggregate.json").write_text(json.dumps({"runs": runs, "aggregate": agg, "indicators": ind}, indent=1,
                                                   default=str))
    (exp / "acceptance.json").write_text(json.dumps(acceptance, indent=1))
    lines = [f"# Phase 3D.5 native comparison: {exp.name}", "",
             f"Experiment status: **{acceptance['experiment_status']}**. "
             "No architectural conclusion is drawn automatically.", "",
             "| Config | Planned | Valid | Source hashes consistent |", "|---|---|---|---|"]
    lines += [f"| {c} | {v['planned']} | {v['valid']} | {v['source_hashes_consistent']} |" for c, v in per_cfg.items()]
    lines += ["", "## Per batch (median [min-max] over valid runs; methodology 3d4f.3)", "",
              "| Config | Mode | Batch | Exact creation | Full metadata | Generated |", "|---|---|---|---|---|---|"]
    fmt = (lambda s: "null" if not s else f"{s['median']:.4g} [{s['min']:.4g}-{s['max']:.4g}] n={s['n']}")
    for cfg, modes in sorted(agg.items()):
        for mode, slot in sorted(modes.items()):
            for b, d in sorted(slot["batches"].items()):
                lines.append(f"| {cfg} | {mode} | {b} | {fmt(d.get('creation_captured_exact'))} | "
                             f"{fmt(d.get('full_metadata'))} | {fmt(d.get('generated'))} |")
    lines += ["", "## Collector-wide timing (ns; median [min-max] of per-run values)", "",
              "| Config | Mode | Metric | Value |", "|---|---|---|---|"]
    for cfg, modes in sorted(agg.items()):
        for mode, slot in sorted(modes.items()):
            for k in ("receipt_to_processing_start.p95_ns", "procfs_child.mean_ns", "handle_exec.mean_ns",
                      "ingest_lock_hold.p95_ns", "poll_total.p95_ns", "queue_residence.p95_ns", "loss_events",
                      "queue_dropped", "queue_high_water", "harness_cpu_s", "maxrss_kb_after"):
                lines.append(f"| {cfg} | {mode} | {k} | {fmt(slot['collector_wide'].get(k))} |")
    (exp / "AGGREGATE.md").write_text("\n".join(lines) + "\n")
    print(json.dumps({k: acceptance[k] for k in ("experiment_status", "all_planned_runs_valid",
                                                  "historical_inputs_unchanged")}, indent=1))
    return 0 if acceptance["experiment_status"] == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
