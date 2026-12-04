"""Recompute scoped historical results without modifying the archived runs."""
from collections import defaultdict
import statistics
from pathlib import Path
import argparse

from scripts.verify_collection_paired import verify

from .common import ROOT, digest, read, write


def recompute():
    first = ROOT / "benchmark-results/reference-2026-11-16-batch100/raw_runs.json"
    second = ROOT / "benchmark-results/reference-2026-11-24-collection-paired/full-20261124T0648Z"
    groups = defaultdict(dict)
    for row in read(first):
        key = row["consumers"], row["repetition"]
        mode = row["approach"]
        if mode in groups[key] or not row["valid"] or row["deliveries"]["expected"] != row["deliveries"]["actual"]:
            raise ValueError("Phase 1 raw delivery mismatch")
        groups[key][mode] = row
    if any(set(group) != {"independent", "usef", "shared-direct"} or
           len({tuple(row["digests"]) for row in group.values()}) != 1 for group in groups.values()):
        raise ValueError("Phase 1 equivalent workload verification failed")
    ratios = {str(k): statistics.median(group["independent"]["cpu_s"] / group["usef"]["cpu_s"]
                                        for (count, _), group in groups.items() if count == k)
              for k in sorted({k for k, _ in groups})}
    phase2 = verify(second)
    if not phase2["all_ok"]:
        raise ValueError("Independent Phase 2 verifier rejected the archive")
    medians = phase2["recomputed_primary_medians"]
    useful = all(medians[f"k={k} {pair}"]["median_ratio"] > 1 for k in (4, 8)
                 for pair in ("independent/usef", "independent/single-direct"))
    p3 = ROOT / "benchmark-results/phase3-final-acceptance-20261202/quantitative-summary.json"
    p4 = ROOT / "benchmark-results/phase4-context-20261203/held-out-final/result.json"
    p5 = ROOT / "benchmark-results/phase5-policy-20261203/held-out-result.json"
    p6 = ROOT / "benchmark-results/phase6-final-acceptance-20261203/independent-acceptance.json"
    phase4 = {label: {key: val for key, val in profile["metrics"].items() if key in ("precision", "recall", "f1")}
              for label, profile in read(p4)["approaches"].items()}
    phase5 = {label: {"correct": profile["metrics"]["correct"], "total": len(profile["rows"])}
              for label, profile in read(p5)["profiles"].items()}
    prior_native = read(p6)["native"]
    return {"schema": "sentinel-phase7-historical-v1", "H1": "supported_in_historical_scope" if useful else "unsupported",
            "phase1_subset": {"runs": len(read(first)), "batch_size": 100, "cpu_independent_over_usef": ratios},
            "phase2": {"planned_and_recorded_attempts": len(read(second / "raw_runs.json")),
                       "independent_checks_passed": len(phase2["checks"]), "primary_recomputed": medians},
            "phase3": {"native_workload_counts": read(p3)["native_workload_counts"]},
            "phase4": phase4, "phase5": phase5,
            "phase6": {"native_archive": prior_native["archive"], "shutdown": prior_native["owner_sqlite_shutdown_summary"]},
            "input_sha256": {str(path.relative_to(ROOT)): digest(path) for path in
                             (first, second / "raw_runs.json", second / "journal.jsonl", p3, p4, p5, p6)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    write(parser.parse_args().output, recompute())
