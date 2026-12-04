"""Compare the original audit policy and the Phase 5 recommendation engine."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import logging
from pathlib import Path
import platform
import resource
import statistics
import subprocess
import sys
from time import perf_counter, process_time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = "scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256"
PREVIOUS_DIGEST = "0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_baseline(snapshot):
    manifest = snapshot / PREVIOUS
    if digest(manifest) != PREVIOUS_DIGEST:
        raise ValueError("Unexpected Phase 4 manifest")
    checked = {}
    for line in manifest.read_text().splitlines():
        expected, name = line.split(maxsplit=1)
        if name.startswith("sentinel/"):
            if digest(snapshot / name) != expected:
                raise ValueError(f"Phase 4 baseline mismatch: {name}")
            checked[name] = expected
    if "sentinel/policy.py" not in checked:
        raise ValueError("Missing Phase 4 policy")
    return checked


def worker(profile, base, dataset):
    sys.path.insert(0, str(base if profile == "phase4" else ROOT))
    from sentinel import policy
    from sentinel.config import PolicyConfig, ScoringConfig, load_config
    from sentinel.incidents import Incident
    from sentinel.schema import SecurityEvent
    from sentinel.scoring import ThreatScore, ThreatScorer

    logging.disable(logging.CRITICAL)
    data = json.loads(dataset.read_text())
    now = datetime.fromisoformat(data["assessment_time"])
    policy.utcnow = lambda: now
    cfg = PolicyConfig() if profile == "phase4" else load_config(ROOT / "config/phase5-lab.yaml").policy
    scorer = ThreatScorer(ScoringConfig())
    inert = SimpleNamespace(block=lambda *_: SimpleNamespace(executed=False, detail="inert audit comparison"))
    engine = policy.PolicyEngine(cfg, inert)
    prepared = []
    for row in data["rows"]:
        fields = row["incident"].copy()
        end = datetime.fromisoformat(fields.pop("end_time"))
        score = fields.pop("score")
        inc = Incident(title=row["template"], created_at=end, start_time=end, end_time=end,
                       score=ThreatScore(score, scorer.band_for(score), False), **fields)
        events = {ev.event_id: ev for ev in map(SecurityEvent.model_validate, row["events"])}
        prepared.append((inc, events, row))

    if profile == "phase5":
        from sentinel.policy_evidence import EvidenceView, assess_evidence

        def evaluate_evidence(inc, stamp):
            return assess_evidence(inc, cfg.evidence, view, stamp)

        engine.evidence_review = evaluate_evidence
    predictions, latency = [], []
    start, cpu = perf_counter(), process_time()
    for inc, events, row in prepared:
        if profile == "phase5":
            view = EvidenceView(events.get, frozenset(row["healthy_sources"]), row["generation"], "evaluation")
        mark = perf_counter()
        decision = engine.evaluate(inc)
        latency.append((perf_counter() - mark) * 1e6)
        if profile == "phase4":
            prediction = {"ALLOW": "observe", "LOG": "observe", "ALERT": "review",
                          "BLOCK": "simulate_containment"}[decision.action]
            restrictions = []
        else:
            prediction = decision.evidence_review["recommendation"]
            restrictions = decision.evidence_review["restrictions"]
        predictions.append(dict(scenario_id=inc.incident_id, expected=row["expected"], prediction=prediction,
                                restrictions=restrictions, legacy_action=decision.action))
    wall = perf_counter() - start
    return {"config": cfg.model_dump(mode="json"), "rows": predictions,
            "measurement": dict(wall_s=wall, cpu_s=process_time() - cpu, throughput_per_s=len(prepared) / wall,
                                median_decision_us=statistics.median(latency),
                                p95_decision_us=statistics.quantiles(latency, n=20)[18],
                                peak_worker_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)}


def counts(rows):
    labels = ("observe", "review", "simulate_containment")
    matrix = {truth: {prediction: 0 for prediction in labels} for truth in labels}
    for row in rows:
        matrix[row["expected"]][row["prediction"]] += 1
    correct = sum(matrix[label][label] for label in labels)
    escalations = matrix["observe"]["simulate_containment"] + matrix["review"]["simulate_containment"]
    return dict(matrix=matrix, correct=correct, incorrect=len(rows) - correct, unnecessary_intervention=escalations,
                unnecessary_review=matrix["observe"]["review"],
                missed_simulation=matrix["simulate_containment"]["observe"] + matrix["simulate_containment"]["review"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--worker", choices=("phase4", "phase5"))
    parser.add_argument("--repetitions", type=int, default=5, choices=range(1, 11))
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(worker(args.worker, args.baseline, args.dataset)))
        return
    if args.output is None or args.output.exists():
        parser.error("provide a new output path")
    runs = {"phase4": [], "phase5": []}
    provenance = verify_baseline(args.baseline)
    for i in range(args.repetitions):
        for profile in (tuple(runs) if i % 2 == 0 else tuple(reversed(runs))):
            output = subprocess.check_output([sys.executable, "-B", __file__, str(args.baseline.resolve()),
                                              str(args.dataset.resolve()), "--worker", profile], timeout=60)
            runs[profile].append(json.loads(output))
    report = dict(schema="sentinel-policy-evaluation-v1", dataset_sha256=digest(args.dataset),
                  phase4_manifest_sha256=PREVIOUS_DIGEST, phase4_source=provenance, phase5_source={
                      str(p.relative_to(ROOT)): digest(p) for p in
                      [ROOT / "config/phase5-lab.yaml", ROOT / "scripts/phase5/evaluate.py",
                       *(ROOT / "sentinel").rglob("*.py")]
                  }, environment=dict(python=platform.python_version(), kernel=platform.release(),
                                      system=platform.system(), machine=platform.machine()),
                  order="alternating independent processes", profiles={})
    for profile, observed in runs.items():
        first = observed[0]
        if any(r["rows"] != first["rows"] or r["config"] != first["config"] for r in observed):
            raise ValueError(f"Nondeterministic recommendations or config: {profile}")
        measurements = [r["measurement"] for r in observed]
        report["profiles"][profile] = dict(**first, metrics=counts(first["rows"]), repetitions=measurements,
                                           medians={k: statistics.median(r[k] for r in measurements)
                                                    for k in measurements[0]},
                                           config_sha256=hashlib.sha256(json.dumps(first["config"], sort_keys=True)
                                                                        .encode()).hexdigest())
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
