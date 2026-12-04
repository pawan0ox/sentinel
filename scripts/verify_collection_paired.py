"""Independent verification of a bench_collection_paired.py results directory.

Recomputes, from raw_runs.json / calibration.json / plan.json only and with its own code (it does not call the
harness's aggregation functions), and compares against the harness's outputs:

  * every planned run present; block composition and planned order; warm-up separation
  * workload equivalence (ground truth == schedule), delivery invariants, shared-consumer content equality
  * identical measurement windows (cycle counts) within every block; generator completion margins
  * calibration flags from the predeclared thresholds
  * aggregate medians / quartiles per (approach, k) and paired ratios / differences / sign counts per block
  * bootstrap sample counts and statuses (n >= minimum) and interval reproduction with the recorded seed
  * invalid-block exclusion and flagged-block sensitivity analysis
  * Phase 2F: journal.jsonl integrity (own SHA-256 recomputation, contiguous sequence), raw_runs.json ==
    the journaled runs of each block's completed attempt, abandoned partial attempts excluded, no duplicate run
    identities, required repetitions per (approach, k)

Writes <dir>/verification.json (never overwrites an existing one) and exits non-zero on any mismatch.

    python scripts/verify_collection_paired.py <results-dir>
"""
from __future__ import annotations

import hashlib
import json
import random
import statistics
import sys
from pathlib import Path

APPROACHES = ("independent", "usef", "single-direct")
PAIRS = (("independent", "usef"), ("independent", "single-direct"), ("usef", "single-direct"))
TOL = 1e-9


def q(vals, p):
    s = sorted(vals)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def boot(vals, resamples, seed):
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(vals, k=len(vals))) for _ in range(resamples))
    return [meds[int(0.025 * resamples)], meds[min(resamples - 1, int(0.975 * resamples))]]


def journal_check(jp: Path, raw: list) -> tuple[bool, str]:
    """Re-parse the journal with independent code; rebuild the run list from completed attempts only."""
    canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"))  # noqa: E731
    text = jp.read_text()
    if not text.endswith("\n"):
        return False, "journal has an unterminated (torn) final line"
    recs = [json.loads(line) for line in text.splitlines()]
    for i, r in enumerate(recs):
        body = {k: r[k] for k in ("seq", "type", "ts", "body")}
        if r["seq"] != i or hashlib.sha256(canon(body).encode()).hexdigest() != r["sha256"]:
            return False, f"record {i}: bad sequence or checksum"
    done = {(r["body"]["block_id"], r["body"]["attempt"]) for r in recs if r["type"] == "block_done"}
    if len({b for b, _ in done}) != len(done):
        return False, "a block has more than one completed attempt"
    kept, abandoned = [], 0
    for r in recs:
        if r["type"] == "run":
            if (r["body"]["block_id"], r["body"]["attempt"]) in done:
                kept.append(r)
            else:
                abandoned += 1
    strip = lambda x: {k: v for k, v in x.items() if k not in ("attempt", "journal_seq", "completed_at")}  # noqa: E731
    by_raw = {(x["block_id"], x["position"]): x for x in raw}
    if len(kept) != len(raw):
        return False, f"{len(kept)} journaled completed-attempt runs vs {len(raw)} in raw_runs.json"
    for r in kept:
        x = by_raw.get((r["body"]["block_id"], r["body"]["result"]["position"]))
        if x is None or strip(x) != r["body"]["result"] or x.get("attempt") != r["body"]["attempt"]:
            return False, f"raw_runs.json differs from journal for {r['body']['block_id']}"
    fin = [r for r in recs if r["type"] == "finalized"]
    if len(fin) != 1 or fin[0]["body"]["raw_runs_sha256"] != hashlib.sha256(canon(raw).encode()).hexdigest():
        return False, "missing/duplicate finalized record or raw_runs checksum mismatch"
    resumes = sum(1 for r in recs if r["type"] == "session" and r["body"].get("event") == "resume")
    return True, f"{len(recs)} records, {len(kept)} runs kept, {abandoned} abandoned partial-attempt runs, {resumes} resume(s)"


def verify(d: Path) -> dict:
    load = lambda n: json.loads((d / f"{n}.json").read_text())  # noqa: E731
    meta, plan, raw, cal, flags, agg, paired = (load(n) for n in
                                                ("metadata", "plan", "raw_runs", "calibration", "flags", "aggregated", "paired"))
    checks: dict[str, dict] = {}

    def check(name, ok, detail=""):
        checks[name] = {"ok": bool(ok), "detail": detail}

    measured = [r for r in raw if not r.get("warmup")]
    warm = [r for r in raw if r.get("warmup")]
    blocks = plan["blocks"]
    exp_runs = len(blocks) * 3
    check("all planned runs present", len(measured) == exp_runs, f"{len(measured)}/{exp_runs} measured, {len(warm)} warm-up")
    order_ok = all([r["approach"] for r in sorted((x for x in measured if x["block_id"] == b["block_id"]),
                                                   key=lambda x: x["position"])] == b["order"] for b in blocks)
    check("blocks complete and in planned order", order_ok)
    ident = [(r.get("block_id"), r.get("position")) for r in raw]
    check("no duplicate run identities (block, position)", len(ident) == len(set(ident)), f"{len(ident)} runs")
    reps = meta["parameters"]["repetitions"]
    per = {}
    for r in measured:
        per[(r["approach"], r["consumers"])] = per.get((r["approach"], r["consumers"]), 0) + 1
    exp_cells = {(a, k) for a in APPROACHES for k in meta["parameters"]["consumers"]}
    check("required repetitions per (approach, k)", set(per) == exp_cells and all(v == reps for v in per.values()),
          f"{len(per)} cells, counts {sorted(set(per.values()))}, required {reps}")
    jp = d / "journal.jsonl"
    if jp.exists():
        check("journal integrity and raw_runs.json == journaled completed attempts", *journal_check(jp, raw))
    valid = [r for r in measured if r.get("valid")]
    invalid = [r for r in measured if not r.get("valid")]
    check("invalid runs listed", True, f"{len(invalid)} invalid: " + "; ".join(f"{r.get('block_id')}/{r['approach']}: "
                                                                               f"{r.get('problems')}" for r in invalid))
    exp_gt = None
    if valid:
        exp_gt = {c: meta["parameters"]["actions"] // 4 for c in valid[0]["ground_truth"]}
    check("workload equivalence (ground truth == schedule, all valid runs)",
          all(r["ground_truth"] == exp_gt and len(r["ground_truth"]) == 8 for r in valid))
    check("shared approaches: identical content to every consumer",
          all(r["digests_equal_across_consumers"] for r in valid if r["approach"] != "independent"))
    check("shared approaches: delivered == normalized x k",
          all(r["events_delivered"] == r["events_normalized"] * r["consumers"] for r in valid if r["approach"] != "independent"))
    check("no delivery problems in valid runs", all(not r["problems"] for r in valid))
    win_ok = all(len({r["cycles"] for r in measured if r["block_id"] == b["block_id"] and r.get("valid")}) <= 1
                 for b in blocks)
    planned = meta["measurement_window"]["cycles"]
    check("identical window cycles within every block and == planned",
          win_ok and all(r["cycles"] == planned for r in valid), f"planned {planned}")
    margins = [r.get("completion_margin_cycles") for r in valid]
    check("generator completion margin >= 0 for all valid runs", all(m is not None and m >= 0 for m in margins),
          f"min margin {min(margins) if margins else None}, distribution {sorted(set(margins))}")

    # calibration flags
    th = meta["thresholds"]
    mc = [c for c in cal if not c["warmup"]]
    good = [x for c in mc for x in (c["pre"], c["post"]) if x.get("ok")]
    med_cpu, med_wall = statistics.median(x["cpu_s"] for x in good), statistics.median(x["wall_s"] for x in good)
    flag_ok = True
    my_flagged = set()
    for c in mc:
        f = any(x.get("ok") and (x["cpu_s"] > th["calibration_cpu_over_median"] * med_cpu or
                                 x["wall_s"] > th["calibration_wall_over_median"] * med_wall) for x in (c["pre"], c["post"]))
        if c["pre"].get("ok") and c["post"].get("ok"):
            hi, lo = max(c["pre"]["cpu_s"], c["post"]["cpu_s"]), min(c["pre"]["cpu_s"], c["post"]["cpu_s"])
            f |= hi / lo > th["calibration_pre_post_cpu_disagreement"]
        if f:
            my_flagged.add(c["block_id"])
        flag_ok &= f == flags["blocks"][c["block_id"]]["flagged"]
    check("calibration flags reproduce from thresholds", flag_ok and sorted(my_flagged) == paired["flagged_blocks"],
          f"{len(my_flagged)} flagged of {len(mc)}")

    # aggregates
    agg_ok, n_cmp = True, 0
    for row in agg:
        rs = [r for r in valid if r["approach"] == row["approach"] and r["consumers"] == row["consumers"]]
        for metric in ("monitor_cpu_s", "activity_cpu_s", "cpu_per_cycle_ms", "rss_peak_delta_kb"):
            v = [r[metric] for r in rs if r[metric] is not None]
            a = row[metric]
            if v:
                n_cmp += 1
                agg_ok &= abs(statistics.median(v) - a["median"]) < TOL and abs(q(v, 25) - a["q1"]) < TOL and \
                    abs(q(v, 75) - a["q3"]) < TOL and sorted(v) == sorted(a["values"])
        agg_ok &= row["valid_runs"] == len(rs)
    check("aggregates recompute from raw", agg_ok, f"{n_cmp} metric distributions compared")

    # paired
    by = {}
    for r in measured:
        by.setdefault(r["block_id"], {})[r["approach"]] = r
    usable = {b: v for b, v in by.items() if all(a in v and v[a].get("valid") for a in APPROACHES)}
    excluded = sorted(set(by) - set(usable))
    check("invalid blocks excluded from paired analysis",
          excluded == sorted(e["block_id"] for e in paired["excluded_blocks"]), f"excluded {excluded}")
    min_n = th["minimum_bootstrap_n"]
    seed, res = paired["bootstrap"]["seed"], paired["bootstrap"]["resamples"]
    pair_ok, boot_ok, details = True, True, {}
    for analysis, drop in (("primary", set()), ("sensitivity_excluding_flagged", set(paired["flagged_blocks"]))):
        for k in sorted({v["usef"]["consumers"] for v in usable.values()}):
            ids = sorted(b for b, v in usable.items() if v["usef"]["consumers"] == k and b not in drop)
            row = paired[analysis].get(str(k))
            if not ids:
                pair_ok &= row is None
                continue
            pair_ok &= row["blocks"] == ids
            for a, b in PAIRS:
                ratios = [usable[i][a]["monitor_cpu_s"] / usable[i][b]["monitor_cpu_s"] for i in ids]
                diffs = [usable[i][a]["monitor_cpu_s"] - usable[i][b]["monitor_cpu_s"] for i in ids]
                p = row[f"{a}/{b}"]
                pair_ok &= all(abs(x - y) < TOL for x, y in zip(ratios, p["ratios"])) and \
                    all(abs(x - y) < TOL for x, y in zip(diffs, p["differences"])) and \
                    abs(statistics.median(ratios) - p["median_ratio"]) < TOL and \
                    p["sign_count"]["above_1"] == sum(x > 1 for x in ratios)
                if len(ratios) >= min_n:
                    boot_ok &= p["bootstrap_status"] == "computed" and \
                        all(abs(x - y) < TOL for x, y in zip(boot(ratios, res, seed), p["bootstrap_95_median_ratio"]))
                else:
                    boot_ok &= p["bootstrap_95_median_ratio"] is None and p["bootstrap_status"].startswith("not meaningful")
                if analysis == "primary":
                    details[f"k={k} {a}/{b}"] = {"n": len(ratios), "median_ratio": statistics.median(ratios),
                                                 "median_difference_s": statistics.median(diffs)}
    check("paired ratios / differences / signs recompute (primary + sensitivity)", pair_ok)
    check("bootstrap sample counts, statuses and intervals reproduce", boot_ok, f"minimum n {min_n}, seed {seed}")
    return {"directory": str(d), "all_ok": all(c["ok"] for c in checks.values()), "checks": checks,
            "recomputed_primary_medians": details}


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) != 1:
        print(__doc__)
        return 2
    d = Path(argv[0])
    out = d / "verification.json"
    if out.exists():
        print(f"error: {out} exists; refusing to overwrite", file=sys.stderr)
        return 2
    res = verify(d)
    out.write_text(json.dumps(res, indent=2))
    for name, c in res["checks"].items():
        print(f"{'PASS' if c['ok'] else 'FAIL'}  {name}  {c['detail']}")
    print("ALL CHECKS PASSED" if res["all_ok"] else "VERIFICATION FAILED")
    return 0 if res["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
