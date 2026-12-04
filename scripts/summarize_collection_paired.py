"""Markdown tables for the evaluation report, read only from a verified bench_collection_paired.py results directory
(aggregated.json, paired.json, raw_runs.json, calibration.json, flags.json, duplicates.json). Prints to stdout;
writes nothing.

    python scripts/summarize_collection_paired.py <results-dir>
"""
from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

APPROACHES = ("independent", "usef", "single-direct")
PAIRS = ("independent/usef", "independent/single-direct", "usef/single-direct")


def main(d: Path) -> None:
    ld = lambda n: json.loads((d / f"{n}.json").read_text())  # noqa: E731
    agg, paired, raw, cal, flags = ld("aggregated"), ld("paired"), ld("raw_runs"), ld("calibration"), ld("flags")
    meas = [r for r in raw if not r.get("warmup")]
    f = lambda x, s="{:.3f}": "–" if x is None else s.format(x)  # noqa: E731

    def cell(row, m, scale=1.0, fmt="{:.3f}"):
        x = row[m]
        return "–" if not x else f"{fmt.format(x['median'] * scale)} [{fmt.format(x['q1'] * scale)}–{fmt.format(x['q3'] * scale)}]"

    print("## Monitor CPU per run (s): median [IQR]\n")
    for title, m, sc, fm in (("monitor_cpu_s", "monitor_cpu_s", 1, "{:.3f}"),
                             ("user", "monitor_user_s", 1, "{:.3f}"), ("sys", "monitor_sys_s", 1, "{:.3f}"),
                             ("cpu_per_cycle_ms", "cpu_per_cycle_ms", 1, "{:.2f}"),
                             ("cpu_per_useful_event_ms", "cpu_per_useful_event_ms", 1, "{:.3f}"),
                             ("activity_cpu_s", "activity_cpu_s", 1, "{:.3f}"),
                             ("processing_latency_p95_ms", "processing_latency_p95_us", 1e-3, "{:.3f}"),
                             ("collection_latency_primary_p95_ms", "collection_latency_primary_p95_us", 1e-3, "{:.1f}"),
                             ("collection_latency_other_p95_ms", "collection_latency_other_pipelines_p95_us", 1e-3, "{:.1f}"),
                             ("intra_cycle_wait_p95_ms", "intra_cycle_wait_p95_us", 1e-3, "{:.2f}"),
                             ("rss_peak_delta_kb", "rss_peak_delta_kb", 1, "{:.0f}"),
                             ("overrun_fraction", "overrun_fraction", 1, "{:.3f}"),
                             ("collector_level_duplicates_per_set", "collector_level_duplicates_per_set", 1, "{:.2f}"),
                             ("consumer_delivered_duplicates", "consumer_delivered_duplicates", 1, "{:.1f}")):
        print(f"\n### {title}\n\n| k | " + " | ".join(APPROACHES) + " |\n|---|---|---|---|")
        for k in sorted({r["consumers"] for r in agg}):
            rows = {r["approach"]: r for r in agg if r["consumers"] == k}
            print(f"| {k} | " + " | ".join(cell(rows[a], m, sc, fm) for a in APPROACHES) + " |")
    print("\n### valid runs / saturated runs\n")
    for r in agg:
        print(f"k={r['consumers']} {r['approach']}: runs {r['runs']} valid {r['valid_runs']} saturated {r['saturated_runs']}")
    print("\n### recall (consumer 0), min over runs per (k, approach)\n")
    for r in agg:
        print(f"k={r['consumers']} {r['approach']}: " + ", ".join(
            f"{g} med {f(v['median'])} min {f(v['min'])}" for g, v in r["recall_consumer0"].items() if v))
    print("\n## Paired monitor-CPU (primary)\n\n| k | pair | n | median ratio | IQR | min–max | median diff (s) | "
          "ratio>1 | bootstrap 95% |\n|---|---|---|---|---|---|---|---|---|")
    for an in ("primary", "sensitivity_excluding_flagged"):
        if an != "primary":
            print(f"\n## {an}\n\n| k | pair | n | median ratio | IQR | min–max | median diff (s) | ratio>1 | bootstrap 95% |"
                  "\n|---|---|---|---|---|---|---|---|---|")
        for k, row in sorted(paired[an].items(), key=lambda x: int(x[0])):
            for p in PAIRS:
                x = row[p]
                b = x["bootstrap_95_median_ratio"]
                print(f"| {k} | {p} | {x['n']} | {x['median_ratio']:.3f} | {', '.join(f'{v:.3f}' for v in x['iqr_ratio']) if isinstance(x['iqr_ratio'], list) else f(x['iqr_ratio'])} | "
                      f"{x['min_ratio']:.3f}–{x['max_ratio']:.3f} | {x['median_difference']:+.4f} | "
                      f"{x['sign_count']['above_1']}/{x['n']} | " + (f"{b[0]:.3f}–{b[1]:.3f}" if b else x["bootstrap_status"]) + " |")
    print("\n## Calibration\n")
    mc = [c for c in cal if not c["warmup"]]
    cpus = [x["cpu_s"] for c in mc for x in (c["pre"], c["post"]) if x.get("ok")]
    walls = [x["wall_s"] for c in mc for x in (c["pre"], c["post"]) if x.get("ok")]
    print(f"calibrations ok {len(cpus)}/{2 * len(mc)}; cpu median {statistics.median(cpus):.3f} min {min(cpus):.3f} "
          f"max {max(cpus):.3f}; wall median {statistics.median(walls):.3f} max {max(walls):.3f}")
    print(f"flagged: {paired['flagged_blocks']} ; extension recommended {paired['extension_recommended']}")
    for b, v in flags["blocks"].items():
        if v.get("flagged"):
            print(f"  {b}: {v.get('reasons')}")
    print("\n## order effects\n")
    print(json.dumps(paired.get("order_effects"), indent=1)[:3000])
    print("\n## run-to-run variability: monitor CPU coefficient of variation per (k, approach)\n")
    for r in agg:
        v = r["monitor_cpu_s"]["values"]
        print(f"k={r['consumers']} {r['approach']}: CV {statistics.pstdev(v) / statistics.mean(v):.3f}")
    print("\n## delivery/equivalence\n")
    print("invalid", sum(not r["valid"] for r in meas), "; problems", sum(bool(r.get("problems")) for r in meas))
    print("digests equal (shared)", all(r["digests_equal_across_consumers"] for r in meas if r["approach"] != "independent"))
    dc = {}
    for r in meas:
        for kk, vv in (r.get("duplicate_classification") or {}).items():
            dc.setdefault(r["approach"], {}).setdefault(kk, 0)
            dc[r["approach"]][kk] += vv
    print("duplicate classification totals per approach:", json.dumps(dc))
    print("events_normalized per approach (median):", {a: statistics.median(r["events_normalized"] for r in meas
                                                                           if r["approach"] == a) for a in APPROACHES})


if __name__ == "__main__":
    main(Path(sys.argv[1]))
