"""Compare the actual backed-up Phase 3 detector and the Phase 4 profile offline."""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]


def quantile(samples, q):
    return sorted(samples)[max(0, min(len(samples) - 1, int(q * len(samples) + 0.999999) - 1))] if samples else None


def worker(root, dataset, contextual):
    sys.path.insert(0, str(root))
    from sentinel.config import SentinelConfig
    from sentinel.context import ContextEngine
    from sentinel.detection.engine import DetectionEngine
    from sentinel.incidents import IncidentEngine
    from sentinel.schema import SecurityEvent
    from sentinel.scoring import ThreatScorer

    setup = {"policy": {"enforcement": {"mode": "audit"}}}
    if contextual:
        setup["detection"] = {"behaviour": {"enabled": True}}
    cfg = SentinelConfig.model_validate(setup)
    rows = json.loads(dataset.read_text())["scenarios"]
    events = [[SecurityEvent.model_validate(e) for e in row["events"]] for row in rows]
    signature = []
    latencies, logical_delays = [], []
    peaks = Counter()
    zero = time.perf_counter_ns()
    cpu_zero = time.process_time_ns()
    for row, batch in zip(rows, events, strict=True):
        kwargs = {"max_graph_nodes": cfg.detection.behaviour.max_graph_nodes} if contextual else {}
        ctx = ContextEngine(**kwargs)
        det = DetectionEngine(cfg.detection, ctx)
        inc = IncidentEngine(cfg.incidents, ThreatScorer(cfg.scoring), ctx)
        det.add_listener(inc.on_detection)
        alerts = []
        origin = min(e.timestamp for e in batch)
        watermark = origin
        for event in batch:
            watermark = max(watermark, event.timestamp)
            start = time.perf_counter_ns()
            ctx.handle(event)
            new = det.handle(event)
            latencies.append((time.perf_counter_ns() - start) / 1e6)
            if new and not alerts:
                logical_delays.append((watermark - origin).total_seconds())
            for d in new:
                alerts.append(dict(rule=d.rule_id, ids=d.event_ids, confidence=d.confidence,
                                   context=d.to_dict().get("behavioural_context")))
            peaks["graph_nodes"] = max(peaks["graph_nodes"], len(ctx.graph.nodes))
            peaks["context_events"] = max(peaks["context_events"], len(ctx._events))
            if contextual:
                peaks["indexed_facts"] = max(peaks["indexed_facts"], len(det.behaviour.history.facts))
        if det.rule_errors or det.listener_errors or inc.listener_errors:
            raise RuntimeError(f"scenario {row['scenario_id']} experienced a pipeline error")
        signature.append(dict(scenario_id=row["scenario_id"], family=row["family"], label=row["label"],
                              alerts=alerts, incidents=len(inc.incidents),
                              scores=sorted(i.score.total for i in inc.incidents.values() if i.score)))
    cpu = (time.process_time_ns() - cpu_zero) / 1e9
    wall = (time.perf_counter_ns() - zero) / 1e9
    return dict(config=cfg.model_dump(mode="json"), rows=signature, cpu_s=cpu, wall_s=wall,
                event_count=len(latencies), events_per_s=len(latencies)/wall, rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                event_p50_ms=quantile(latencies, .5), event_p95_ms=quantile(latencies, .95),
                logical_delay_p50_s=quantile(logical_delays, .5), logical_delay_p95_s=quantile(logical_delays, .95),
                retained_peaks=dict(peaks))


def metrics(rows):
    counts = dict.fromkeys(("tp", "tn", "fp", "fn", "ambiguous_emitted", "ambiguous_withheld"), 0)
    for row in rows:
        positive = bool(row["alerts"])
        if row["label"] == "ambiguous":
            counts["ambiguous_emitted" if positive else "ambiguous_withheld"] += 1
        else:
            counts[("tp" if positive else "fn") if row["label"] == "suspicious" else ("fp" if positive else "tn")] += 1
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))

    def div(a, b):
        return a/b if b else None
    return dict(**counts, precision=div(tp, tp+fp), recall=div(tp, tp+fn), f1=div(2*tp, 2*tp+fp+fn),
                false_positive_rate=div(fp, fp+tn), false_negative_rate=div(fn, fn+tp),
                excess_incidents=sum(max(0, row["incidents"]-1) for row in rows))


def hash_bytes(data):
    return sha256(data).hexdigest()


def source(root, baseline=False):
    files = sorted((root/"sentinel").rglob("*.py"))
    out = {p.relative_to(root).as_posix(): hash_bytes(p.read_bytes()) for p in files}
    if baseline:
        expected = dict(line.split("  ", 1)[::-1] for line in (root/"BACKUP_SHA256SUMS.txt").read_text().splitlines())
        if not out or any(expected.get(p) != value for p, value in out.items()):
            raise ValueError("Phase 3 source differs from its verified pre-change inventory")
    return out


def compare(args):
    args.output.mkdir()
    results = {"schema": "sentinel-phase4-evaluation-v1", "dataset_sha256": hash_bytes(args.dataset.read_bytes()),
               "environment": {"system": platform.platform(), "python": platform.python_version(), "cpu_count": os.cpu_count()},
               "phase3_reference": "47020e0db92677eac4e42250c471d92d58ce6868 (owner-reported)",
               "sources": {"phase3": source(args.baseline, baseline=True), "phase4": source(ROOT)},
               "execution_order": [], "approaches": {}}
    signatures = {}
    for rep in range(args.repetitions):
        for name in (("phase3", "phase4") if rep % 2 == 0 else ("phase4", "phase3")):
            root = args.baseline if name == "phase3" else ROOT
            p = subprocess.run([sys.executable, "-B", __file__, "worker", str(root), str(args.dataset.resolve()), name],
                               check=True, text=True, capture_output=True, timeout=60)
            sample = json.loads(p.stdout)
            rows, cfg = sample.pop("rows"), sample.pop("config")
            if name in signatures and rows != signatures[name]:
                raise ValueError(f"{name} predictions or scores changed between repetitions")
            results["execution_order"].append([rep, name])
            if name not in signatures:
                signatures[name] = rows
                results["approaches"][name] = dict(
                    config=cfg, config_sha256=hash_bytes(json.dumps(cfg, sort_keys=True).encode()),
                    metrics=metrics(rows), by_family={f: metrics([r for r in rows if r["family"] == f])
                                                      for f in sorted({r["family"] for r in rows})},
                    by_template={t: metrics([r for r, scenario in zip(rows, json.loads(args.dataset.read_text())["scenarios"], strict=True)
                                              if scenario["template"] == t])
                                 for t in sorted({r["template"] for r in json.loads(args.dataset.read_text())["scenarios"]})},
                    rows=rows, samples=[])
            results["approaches"][name]["samples"].append(sample)
            (args.output/f"{rep:02}-{name}.json").write_text(json.dumps(sample, indent=2) + "\n")
    for approach in results["approaches"].values():
        approach["median_measurements"] = {
            field: statistics.median(s[field] for s in approach["samples"])
            for field in ("wall_s", "cpu_s", "rss_kib", "events_per_s", "event_p50_ms", "event_p95_ms",
                          "logical_delay_p50_s", "logical_delay_p95_s")
            if all(s[field] is not None for s in approach["samples"])}
    with (args.output/"result.json").open("x", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "worker":
        payload = worker(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4] == "phase4")
        print(json.dumps(payload))
    else:
        p = argparse.ArgumentParser(description=__doc__)
        p.add_argument("--baseline", type=Path, required=True)
        p.add_argument("--dataset", type=Path, required=True)
        p.add_argument("--output", type=Path, required=True)
        p.add_argument("--repetitions", type=int, choices=range(1, 11), default=5)
        compare(p.parse_args())
