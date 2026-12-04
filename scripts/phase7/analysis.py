"""Independent aggregation of reserved run units and qualitative gates."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import math
from pathlib import Path

from .common import PROTOCOL, digest, paired_bounds, plan, read, summarize, write


def rate(n, d):
    return n / d if d else None


def finite(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def detection_metrics(rows):
    counts = Counter()
    for row in rows:
        positive = bool(row["rules"])
        if row["label"] == "ambiguous":
            counts["ambiguous_flagged" if positive else "ambiguous_unflagged"] += 1
        elif row["label"] == "suspicious":
            counts["tp" if positive else "fn"] += 1
        elif row["label"] == "benign":
            counts["fp" if positive else "tn"] += 1
        else:
            raise ValueError("unrecognized ground-truth label")
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
    complete = {key: counts[key] for key in ("tp", "tn", "fp", "fn", "ambiguous_flagged", "ambiguous_unflagged")}
    duplicate = sum(row["duplicate_exact_signature"] for row in rows)
    return {**complete, "precision": rate(tp, tp+fp), "recall": rate(tp, tp+fn), "f1": rate(2*tp, 2*tp+fp+fn),
            "fpr": rate(fp, fp+tn), "fnr": rate(fn, fn+tp), "duplicates": duplicate,
            "duplicate_rate": rate(duplicate, sum(len(row["rules"]) for row in rows)),
            "excess_alerts": sum(row["excess_alerts"] for row in rows),
            "input": sum(row["input_receipts"] for row in rows), "unique": sum(row["unique_receipts"] for row in rows),
            "persisted": sum(row["counts"]["events"] for row in rows), "alerts": sum(len(row["rules"]) for row in rows),
            "incidents": sum(row["counts"]["incidents"] for row in rows),
            "decisions": sum(row["counts"]["policy_decisions"] for row in rows),
            "successful_api_readbacks": sum(row["api_verified"] is True for row in rows)}


def policy_metrics(rows):
    tiers = ("observe", "review", "simulate_containment")
    matrix = {expected: dict.fromkeys(tiers, 0) for expected in tiers}
    for row in rows:
        matrix[row["expected"]][row["recommended"]] += 1
    unnecessary = sum(matrix[tier]["simulate_containment"] for tier in tiers[:2])
    denominator = sum(matrix[tier][prediction] for tier in tiers[:2] for prediction in tiers)
    missed = sum(matrix["simulate_containment"][tier] for tier in tiers[:2])
    return {"matrix": matrix, "correct": sum(matrix[tier][tier] for tier in tiers), "count": len(rows),
            "unjustified_strong": unnecessary, "weak_label_denominator": denominator, "strong_rate": rate(unnecessary, denominator),
            "missed_justified_strong": missed}


def analyze_controlled(data):
    hits, policies = data["detector"], data["policy"]
    for boxes, expected_rows, fields in ((hits, 144, ("scenario_id", "family", "label")),
                                          (policies, 80, ("scenario_id", "expected"))):
        signatures = [[tuple(row[field] for field in fields) for row in boxes[name]["rows"]]
                      for name in ("legacy", "contextual")]
        if signatures[0] != signatures[1] or len(signatures[0]) != expected_rows or len({r[0] for r in signatures[0]}) != expected_rows:
            raise ValueError("invalid controlled scenario inventory")
    gate = all(box["deterministic"] for name in (hits, policies) for box in name.values())
    gate &= all(all(row["checks"].values()) and row["api_verified"] is not False
                and row["counts"]["response_workflows"] == 0 for group in hits.values() for row in group["rows"])
    gate &= all(row["audit_safe"] for group in policies.values() for row in group["rows"])
    detectors = {name: detection_metrics(group["rows"]) for name, group in hits.items()}
    policy = {name: policy_metrics(group["rows"]) for name, group in policies.items()}
    threshold = read(PROTOCOL)["practical_thresholds"]
    if gate:
        fpr_better = (detectors["legacy"]["fpr"] - detectors["contextual"]["fpr"]) * 100 >= threshold["false_positive_reduction_pp"]
        recall_tradeoff = detectors["contextual"]["recall"] < detectors["legacy"]["recall"]
        h3 = "supported" if fpr_better and recall_tradeoff else "partially_supported" if fpr_better or recall_tradeoff else "unsupported"
        reduced = (policy["legacy"]["strong_rate"] - policy["contextual"]["strong_rate"]) * 100 >= threshold["strong_recommendation_reduction_pp"]
        misses = policy["contextual"]["missed_justified_strong"] <= policy["legacy"]["missed_justified_strong"]
        h4 = ("supported" if reduced and misses else "partially_supported"
              if reduced or policy["contextual"]["strong_rate"] < policy["legacy"]["strong_rate"] else "unsupported")
    else:
        h3 = h4 = "inconclusive"
    families = {}
    for name, group in hits.items():
        families[name] = {family: detection_metrics([r for r in group["rows"] if r["family"] == family])
                          for family in sorted({r["family"] for r in group["rows"]})}
    return {"engineering_pass": bool(gate), "detection": detectors, "policy": policy, "by_family": families,
            "ingest_batch_ms": {name: group["ingest_batch_ms"] for name, group in hits.items()},
            "H3": h3, "H4": h4}


def reduce_trial(row):
    fields = ("run_id", "level", "profile", "seed", "block", "status", "exit", "supervisor_condition")
    data = {key: row[key] for key in fields if key in row}
    sample = row["result"]
    if row["status"] != "complete":
        return data
    if not sample or sample["ok"] is not True or not all(finite(sample["active"][key]) for key in
                                                         ("elapsed_s", "worker_cpu_s", "workload_cpu_s", "workload_peak_rss_kib",
                                                          "sampling_thread_cpu_s")) or sample["active"]["elapsed_s"] == 0:
        raise ValueError("invalid completed numerical measurements")
    if any(row[key] != sample[key] for key in ("profile", "level", "seed")):
        raise ValueError("row and worker configuration disagree")
    for field in ("active", "shutdown_s", "samples", "summaries", "configuration", "workload", "readback", "api",
                  "initial_store_events", "worker_peak_rss_kib", "timeline_5s"):
        data[field] = sample[field]
    status = sample["status"]
    if status:
        data["status_counters"] = {key: status[key] for key in ("shutdown", "delivery", "fanout", "fabric_dropped",
                                                               "fabric_pending", "storage", "loop_errors")}
        connector = status["connector"]
        data["connector"] = {"namespace_compatible": connector["namespace_compatible"], "socket_drops": connector["socket_drops"],
                             "sequence_discontinuities": connector["sequence_discontinuities"],
                             "loss_categories": (connector["loss"] or {}).get("by_category")}
    return data


def summarize_pairs(rows, protocol):
    groups = defaultdict(list)
    for row in rows:
        if row["status"] == "complete":
            groups[row["level"], row["profile"]].append(row)
    result = {}
    for (level, profile), matches in groups.items():
        baseline = {r["block"]: r for r in groups.get((level, "alone"), [])}
        diffs_ms, diffs_percent = [], []
        for row in matches:
            other = baseline.get(row["block"])
            if other:
                if row["workload"]["checksums"] != other["workload"]["checksums"] or row["seed"] != other["seed"]:
                    raise ValueError("paired workload differs")
                gap = row["active"]["elapsed_s"] - other["active"]["elapsed_s"]
                diffs_ms.append(1000 * gap)
                diffs_percent.append(100 * gap / other["active"]["elapsed_s"])
        result.setdefault(level, {})[profile] = {
            "elapsed_s": summarize([r["active"]["elapsed_s"] for r in matches]),
            "worker_cpu_s": summarize([r["active"]["worker_cpu_s"] for r in matches]),
            "workload_cpu_s": summarize([r["active"]["workload_cpu_s"] for r in matches]),
            "sampled_rss_peak_kib": summarize([r["summaries"]["rss_kib"]["max"] for r in matches]),
            "paired_ms": diffs_ms, "paired_ms_median": summarize(diffs_ms), "paired_percent": summarize(diffs_percent),
            "paired_ms_bootstrap_exploratory": paired_bounds(diffs_ms, protocol["bootstrap_seed"]),
            "normalized_per_s": summarize([r["active"]["normalized_during_active"] / r["active"]["elapsed_s"]
                                            for r in matches if r["active"]["normalized_during_active"] is not None]),
            "sqlite_peak_bytes": summarize([r["summaries"]["sqlite_bytes"]["max"]
                                             for r in matches if r["summaries"]["sqlite_bytes"]]),
            "shutdown_s": summarize([r["shutdown_s"] for r in matches if r["shutdown_s"] is not None]),
            "per_trial_api_median_ms": summarize([r["api"]["latency_ms"]["median"] for r in matches
                                                  if r["api"] and r["api"]["latency_ms"]]),
        }
    return result


def capture(rows, threshold, mode, ready):
    views = defaultdict(dict)
    cohorts = defaultdict(list)
    for r in rows:
        if r.get("readback"):
            cohorts[r["level"], r["profile"]].append(r)
    for (level, profile), collection in cohorts.items():
        for kind in ("short", "long"):
            groups = [row["readback"]["owned_capture"]["classes"][kind] for row in collection]
            eligible = sum(g["eligible"] for g in groups)
            create, exit = (sum(g[key]["captured"] for g in groups) for key in ("process.created", "process.exited"))
            figures = {"eligible": eligible, "exact_created": create, "exact_exited": exit,
                       "created_fraction": rate(create, eligible), "exited_fraction": rate(exit, eligible),
                       "extra_exact_receipts": sum(g[key]["duplicates"] for g in groups for key in ("process.created", "process.exited"))}
            views[level].setdefault(profile, {})[kind] = figures
    if mode != "native" or not ready:
        return dict(views), "inconclusive"
    passes = {}
    for profile in ("events", "hybrid"):
        gains = []
        for level in ("moderate", "elevated"):
            base = {r["block"]: r for r in cohorts[level, "polling"]}
            gain = []
            for row in cohorts[level, profile]:
                current, prior = (record["readback"]["owned_capture"]["classes"]["short"] for record in (row, base[row["block"]]))
                gain.append(100 * (current["process.created"]["captured"] / current["eligible"]
                                   - prior["process.created"]["captured"] / prior["eligible"]))
            gains.append(summarize(gain)["median"] >= threshold)
        passes[profile] = all(gains)
    return dict(views), "supported" if all(passes.values()) else "partially_supported" if any(passes.values()) else "unsupported"


def analyze_campaign(raw):
    protocol = read(PROTOCOL)
    if raw["protocol_sha256"] != digest(PROTOCOL):
        raise ValueError("campaign protocol checksum differs")
    expected = {row["run_id"]: row for row in plan(raw["mode"], protocol)}
    rows = [reduce_trial(row) for row in raw["rows"]]
    seen = set()
    for row in rows:
        key = row["run_id"]
        if key in seen or key not in expected or any(row[k] != v for k, v in expected[key].items()):
            raise ValueError("unexpected or duplicate campaign run")
        seen.add(key)
    complete = seen == expected.keys() and all(row["status"] == "complete" for row in rows)
    sustained = [reduce_trial(row) for row in raw["sustained"]]
    sustained_seconds = protocol["sustained"][f"{raw['mode']}_seconds"]
    sustained_ok = (len(sustained) == 2 and all(r["status"] == "complete" and
                    r["active"]["elapsed_s"] >= sustained_seconds // 2 and
                    r["workload"]["rounds"] == sustained_seconds // 2 // protocol["sustained"]["cadence_seconds"]
                    for r in sustained) and sustained[1]["initial_store_events"] == sustained[0]["readback"]["counts"]["events"])
    fault = raw.get("fault") or {}
    faults_ok = fault.get("exit_code") == 0 and fault.get("status") == "pass" and fault.get("cases", 0) > 0 and fault.get("failed") == 0
    native_controls = raw["mode"] != "native" or (raw.get("native_controls") or {}).get("exit_code") == 0
    engineering = bool(complete and sustained_ok and faults_ok and native_controls and not raw["abort"]
                       and raw["source_intact"] and not raw["smoke_only"])
    stats = summarize_pairs(rows, protocol)
    telemetry, h2 = capture(rows, protocol["practical_thresholds"]["capture_gain_pp"], raw["mode"], engineering)
    h5 = "inconclusive"
    if complete:
        ms = [p for by_profile in (stats["moderate"], stats["elevated"]) for name, p in by_profile.items()
              if name.startswith("managed-")]
        if ms:
            limits = protocol["practical_thresholds"]
            positive = any(m["paired_percent"]["median"] > 0 for m in ms)
            wall_ok = all(m["paired_percent"]["median"] <= limits["median_wall_overhead_percent"] for m in ms)
            memory_ok = all(m["sampled_rss_peak_kib"]["max"] <= limits["profile_sampled_rss_kib"] for m in ms)
            h5 = ("supported" if positive and wall_ok and memory_ok else
                  "unsupported" if not wall_ok and not memory_ok else "partially_supported")
    return {"schema": "sentinel-phase7-summary-v1", "mode": raw["mode"], "environment": {k: v for k, v in raw["environment"].items() if k != "uid"},
            "protocol_sha256": raw["protocol_sha256"], "source_hashes": raw["source_hashes"], "rows": rows,
            "complete": sum(r["status"] == "complete" for r in rows), "coverage": len(expected), "inventory_complete": complete,
            "engineering_pass": engineering, "abort": raw["abort"], "sustained": sustained, "restart_continuity": sustained_ok,
            "fault": raw["fault"], "native_controls": raw["native_controls"], "statistics": stats, "capture": telemetry,
            "hypotheses": {"H2": h2, "H5": h5, "H6": "supported" if engineering and raw["mode"] == "native"
                           else "partially_supported" if engineering else "inconclusive"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("live", "controlled"))
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = (analyze_campaign if args.mode == "live" else analyze_controlled)(read(args.input))
    write(args.output, result)
    return 0 if result["engineering_pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
