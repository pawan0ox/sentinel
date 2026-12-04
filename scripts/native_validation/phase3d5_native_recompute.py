"""Independent recomputation of the Phase 3D.5 native comparison from per-run harness artifacts (summary.json,
diagnostics.json, raw_runs.json, config.json); it does NOT read the aggregator's aggregate.json, so its output can be
cross-checked against it. Read-only on the experiment directory; writes JSON to stdout or --out (never overwrites).

    python scripts/native_validation/phase3d5_native_recompute.py --exp EXTRACTED/phase3d5-native-comparison-... \\
        [--out recomputed.json]

Statistics: per configuration x mode, the median and min-max over the whole-run repetitions (n = 3 per cell).
Individual processes are NOT treated as independent repetitions. Histogram percentiles are the collector's
approximate log2 bucket upper bounds. Disabled instrumentation yields None (unavailable), never 0.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path


def stat(vals):
    v = [x for x in vals if x is not None]
    if not v:
        return None
    return {"median": statistics.median(v), "min": min(v), "max": max(v), "n": len(v)}


def frac_sum(rows, key):
    return sum(r[key]["num"] for r in rows), sum(r[key]["den"] for r in rows)


def run_dir(exp: Path, out_root: str) -> Path:
    ds = list((exp / out_root).glob("phase3d2-native-concurrent-*"))
    if len(ds) != 1:
        raise SystemExit(f"{out_root}: expected exactly one harness directory, found {len(ds)}")
    return ds[0]


def dur(perf, name, field):
    if not perf or not perf.get("enabled"):
        return None
    h = perf["durations"].get(name)
    return None if h is None or not h.get("count") else h.get(field)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    exp = Path(a.exp)
    plan = json.loads((exp / "plan.json").read_text())
    per_run, cells, totals = [], {}, {}
    tot_keys = ("generated", "creation", "creation_exact", "creation_conditional", "exit", "full_metadata",
                "duplicate_creations", "duplicate_exits", "missing_creation", "missing_exit", "loss_events",
                "queue_dropped", "mode_executions")
    totals = dict.fromkeys(tot_keys, 0)
    for r in plan["runs"]:
        d = run_dir(exp, r["out_root"])
        cfg = json.loads((d / "config.json").read_text())
        summ = json.loads((d / "summary.json").read_text())
        diags = {x["mode"]: x["event_collector"] for x in json.loads((d / "diagnostics.json").read_text())}
        raws = {x["mode"]: x for x in json.loads((d / "raw_runs.json").read_text())}
        status = json.loads((d / "run_status.json").read_text())["state"]
        for mode in cfg["modes_requested"]:
            rows = [s for s in summ if s["mode"] == mode]
            e, raw = diags[mode], raws[mode]
            perf = e.get("perf")
            g = sum(s["generated"] for s in rows)
            c, _ = frac_sum(rows, "creation_captured")
            ce, _ = frac_sum(rows, "creation_captured_exact")
            cc, _ = frac_sum(rows, "creation_captured_conditional")
            ex, _ = frac_sum(rows, "exit_captured")
            fm, _ = frac_sum(rows, "full_metadata")
            rec = {"config": r["config"], "rep": r["rep"], "index": r["index"], "mode": mode, "state": status,
                   "architecture": cfg["collector_lock_architecture"],
                   "instrumentation": cfg["collector_perf_instrumentation"],
                   "workload": {k: cfg[k] for k in ("batches", "life", "interval", "gap", "seed")},
                   "rcvbuf_effective": e.get("rcvbuf"),
                   "generated": g, "creation": c, "creation_exact": ce, "creation_conditional": cc, "exit": ex,
                   "full_metadata": fm,
                   "exact_pct": 100 * ce / g, "full_metadata_pct": 100 * fm / g,
                   "duplicate_creations": sum(s["duplicate_creations"] for s in rows),
                   "duplicate_exits": sum(s["duplicate_exits"] for s in rows),
                   "missing_creation": sum(s["missing_creation"] for s in rows),
                   "missing_exit": sum(s["missing_exit"] for s in rows),
                   "loss_events": e["loss_events"], "queue_dropped": e["queue_dropped"],
                   "per_burst": {s["batch"]: {"generated": s["generated"],
                                              "exact_pct": 100 * s["creation_captured_exact"]["value"],
                                              "full_metadata_pct": 100 * s["full_metadata"]["value"],
                                              "creation_pct": 100 * s["creation_captured"]["value"]} for s in rows},
                   "harness_cpu_s": raw.get("harness_cpu_s"), "maxrss_kb_after": raw.get("maxrss_kb_after"),
                   "enrichment_attempts": e.get("enrichment_attempts"),
                   "perf": None}
            if perf and perf.get("enabled"):
                tp = perf["throughput"]
                rec["perf"] = {
                    "poll_total_p95_ms": dur(perf, "poll_total", "p95_ns") / 1e6,
                    "receipt_to_processing_p95_us": dur(perf, "receipt_to_processing_start", "p95_ns") / 1e3,
                    "procfs_child_mean_us": dur(perf, "procfs_child", "mean_ns") / 1e3,
                    "parent_lookup_listener_mean_us": (dur(perf, "parent_lookup_listener", "mean_ns") or 0) / 1e3
                    if dur(perf, "parent_lookup_listener", "mean_ns") is not None else None,
                    "handle_exec_mean_us": dur(perf, "handle_exec", "mean_ns") / 1e3,
                    "handle_exec_p95_us": dur(perf, "handle_exec", "p95_ns") / 1e3,
                    "queue_residence_p95_ms": dur(perf, "queue_residence", "p95_ns") / 1e6,
                    "per_busy_second": tp.get("per_busy_second"), "per_span_second": tp.get("per_span_second"),
                    "lifecycle_notifications_handled": tp.get("lifecycle_notifications_handled"),
                    "filtered_notifications_handled": tp.get("filtered_notifications_handled"),
                    "grace_deferred": perf.get("grace", {}).get("deferred", perf.get("grace_scans_deferred")),
                    "grace_forced_acquisitions": perf.get("grace", {}).get("forced_acquisitions"),
                    "queue_high_water": perf["queue"]["high_water"]}
            per_run.append(rec)
            for k in tot_keys[:-1]:
                totals[k] += rec[k]
            totals["mode_executions"] += 1
    for rec in per_run:
        cells.setdefault(rec["config"], {}).setdefault(rec["mode"], []).append(rec)
    summary = {}
    for cfg, modes in sorted(cells.items()):
        for mode, recs in modes.items():
            s = {"n_runs": len(recs), "reps": sorted(x["rep"] for x in recs),
                 "exact_pct": stat([x["exact_pct"] for x in recs]),
                 "full_metadata_pct": stat([x["full_metadata_pct"] for x in recs]),
                 "harness_cpu_s": stat([x["harness_cpu_s"] for x in recs]),
                 "maxrss_kb_after": stat([x["maxrss_kb_after"] for x in recs]),
                 "per_burst": {b: {k: stat([x["per_burst"][b][k] for x in recs])
                                   for k in ("exact_pct", "full_metadata_pct", "creation_pct")}
                               for b in recs[0]["per_burst"]},
                 "enrichment_attempts": {src: {k: stat([x["enrichment_attempts"][src][k] for x in recs])
                                               for k in ("total", "complete", "partial", "unavailable")}
                                         for src in recs[0]["enrichment_attempts"]},
                 "perf": None if recs[0]["perf"] is None else {
                     k: stat([x["perf"][k] for x in recs]) for k in recs[0]["perf"]}}
            summary.setdefault(cfg, {})[mode] = s
    out = {"experiment": exp.name, "source": "recomputed from per-run artifacts (not aggregate.json)",
           "totals": totals, "summary": summary, "per_run": [{k: v for k, v in x.items() if k != "per_burst"}
                                                              for x in per_run]}
    text = json.dumps(out, indent=1, default=str)
    if a.out:
        p = Path(a.out)
        if p.exists():
            raise SystemExit(f"refusing to overwrite {p}")
        p.write_text(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
