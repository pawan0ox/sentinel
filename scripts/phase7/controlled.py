"""Held-out modelled detection receipts and matched policy snapshots."""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta
import random
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace

from scripts.phase4.fixtures import FAMILIES, scenario as detection_fixture
from scripts.phase5.fixtures import NOW, scenario as policy_fixture

from .common import PROTOCOL, digest, read, summarize, write

DETECTION_CASES = (
    ("paired_precursor", "linked_varied", "suspicious"),
    ("delayed_with_replay", "late_arrival", "suspicious"),
    ("insufficient_sensor_stage", "missing_stage", "suspicious"),
    ("routine_authorized", "maintenance", "benign"),
    ("authorized_same_signals", "linked_varied", "benign"),
    ("unrelated_reused_identity", "different_identity", "benign"),
    ("conditional_attribution", "uncertain", "ambiguous"),
    ("continuity_cut", "linked_varied", "ambiguous"),
)
POLICY_CASES = (
    ("attested_maintenance", "review", (77, 96), "nominal"),
    ("supported_intervention_request", "simulate_containment", (76, 95), "nominal"),
    ("approved_with_no_current_link", "review", (75, 93), "one_rule"),
    ("ambiguous_reused_pid", "review", (57, 89), "other_identity"),
    ("historical_only", "review", (74, 95), "old"),
    ("limited_scope_development", "observe", (10, 23), "nominal"),
    ("weak_socket_owner", "review", (67, 90), "conditional"),
    ("missing_supporting_receipt", "review", (56, 81), "missing"),
    ("collector_cut", "review", (60, 90), "new_epoch"),
    ("same_observation_replayed", "review", (62, 85), "repeated"),
)


def inert_response():
    return SimpleNamespace(block=lambda *_: SimpleNamespace(executed=False, detail="controlled audit probe"))


def datasets(path):
    protocol = read(PROTOCOL)
    rng = random.Random(protocol["detection_seed"])
    corpus = []
    for family in FAMILIES:
        for name, previous, label in DETECTION_CASES:
            for i in range(3):
                # Keep the old event constructors, then assign new context, variants and author labels.
                base_label = "suspicious" if name == "authorized_same_signals" else label
                row = detection_fixture(family, previous, base_label, rng, i + 40)
                key = f"p7-{family}-{name}-{i}"
                raw = row["events"]
                unique_ids = {name: f"{key}:{index}" for index, name in enumerate(dict.fromkeys(e["event_id"] for e in raw))}
                for event in raw:
                    event["event_id"] = unique_ids[event["event_id"]]
                    event["source"] = "fixture-phase7"
                    event["metadata"]["synthetic"] = True
                root = min(raw, key=lambda e: e["timestamp"])
                precursor = deepcopy(root)
                precursor.update(event_id=f"{key}:unrelated", event_type="process.observed", pid=18800 + i,
                                 ppid=1, target="/usr/bin/editor", process_name="editor")
                precursor["metadata"] = {"starttime": 80100 + i, "synthetic": True,
                                         "exe": "/usr/bin/editor",
                                         "continuity_generation": root["metadata"]["continuity_generation"]}
                if name == "delayed_with_replay":
                    raw.append(deepcopy(raw[0]))
                if name == "continuity_cut":
                    raw[-1]["metadata"]["continuity_generation"] += 1
                    raw[-1]["metadata"]["collector_degraded"] = True
                corpus.append({"scenario_id": key, "family": family, "template": name, "label": label,
                               "events": [precursor, *raw]})
    rng.shuffle(corpus)
    rng = random.Random(protocol["policy_seed"])
    policies = [policy_fixture(*template, rng, i+50) for template in POLICY_CASES for i in range(8)]
    for row in policies:
        # An unrelated receipt is present at assessment time, but is not cited by the incident.
        distractor = deepcopy(row["events"][0])
        distractor["event_id"] = row["scenario_id"] + ":unrelated"
        distractor["pid"] = 19009
        row["events"] = [*row["events"], distractor]
    rng.shuffle(policies)
    path.mkdir()
    write(path / "detection-fixtures.json", {"seed": protocol["detection_seed"], "scenarios": corpus})
    write(path / "policy-fixtures.json", {"seed": protocol["policy_seed"], "assessment_time": NOW.isoformat(), "rows": policies})


def detection_run(rows, contextual, repeat):
    from fastapi.testclient import TestClient
    from sentinel.api.app import create_app
    from sentinel.config import SentinelConfig
    from sentinel.context.behaviour import exact_identity
    from sentinel.runtime import SentinelRuntime
    from sentinel.schema import SecurityEvent

    output, times = [], []
    for row in rows:
        cfg = SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": contextual}},
                                             "policy": {"enforcement": {"mode": "audit"}},
                                             "storage": {"store_baseline_events": True}})
        with TemporaryDirectory(prefix="sentinel-p7-replay-") as scope:
            cfg.storage.path = str(Path(scope) / "fixture.sqlite")
            runtime = SentinelRuntime(cfg, collectors=[])
            runtime.policy.responder = inert_response()
            source = [SecurityEvent.model_validate(e) for e in row["events"]]
            expected_ids = {e.event_id for e in source}
            mark = time.perf_counter_ns()
            admitted = runtime.ingest(source)
            times.append((time.perf_counter_ns() - mark) / 1e6)
            trace = runtime.storage.counts()
            trace["response_workflows"] = runtime.storage._conn().execute("SELECT count(*) FROM response_workflows").fetchone()[0]
            persisted = runtime.storage.events_by_ids(sorted(expected_ids))
            incidents = runtime.storage.incidents()
            decisions = runtime.storage.decisions()
            det = [entry for record in incidents for entry in record["detections"]]
            incident_ids = {record["incident_id"] for record in incidents}
            identities = {e.event_id: f"process:{key[0]}:{key[1]}" for e in source if (key := exact_identity(e)) is not None}
            checks = {
                "fully_admitted": admitted == len(source),
                "persisted_receipts": trace["events"] == len(expected_ids) and {e["event_id"] for e in persisted} == expected_ids,
                "valid_links": all(set(d["event_ids"]) <= expected_ids for d in det)
                                and all(d["incident_id"] in incident_ids for d in decisions)
                                and {d["incident_id"] for d in decisions} == incident_ids,
                "exact_context_anchor": all(not d.get("behavioural_context") or
                                            d["behavioural_context"]["identity"] in {identities.get(eid) for eid in d["event_ids"]}
                                            for d in det),
                "audit": all(d["mode"] == "audit" and not (d["action"] == "BLOCK" and d["executed"]) for d in decisions),
            }
            api = None
            if repeat == 0 and det:
                # One independently queried persisted incident per hit scenario; no API cost in ingest measurement.
                with TestClient(create_app(runtime.storage, token="", session="synthetic", serve_dashboard=False),
                                base_url="http://127.0.0.1") as client:
                    chosen = incidents[0]
                    record = client.get(f"/api/incidents/{chosen['incident_id']}")
                    body = record.json()
                    api = (record.status_code == 200
                           and {e["event_id"] for e in body["events"]} == set(chosen["event_ids"])
                           and all("cmdline" not in e["metadata"] for e in body["events"]))
            checks["integrity"] = runtime.storage._conn().execute("PRAGMA quick_check").fetchone()[0] == "ok"
            sampled = runtime.status()
            checks["no_errors"] = not (sampled["detection"]["rule_errors"] or sampled["incidents"]["listener_errors"]
                                       or sampled["policy"]["listener_errors"] or sampled["fabric"]["dropped"])
            checks["shutdown"] = runtime.stop() and all(runtime.shutdown_status[key] == 0 for key in (
                "collector_pending", "fabric_pending", "storage_pending"))
            runtime.storage.close()
        output.append({"scenario_id": row["scenario_id"], "family": row["family"], "template": row["template"],
                       "label": row["label"], "input_receipts": len(source), "unique_receipts": len(expected_ids),
                       "counts": trace, "rules": sorted(d["rule_id"] for d in det),
                       "excess_alerts": max(0, len(det)-1),
                       "duplicate_exact_signature": len(det) - len({(d["rule_id"], tuple(sorted(set(d["event_ids"])))) for d in det}),
                       "checks": checks, "api_verified": api})
    return output, summarize(times)


def policy_run(data, contextual):
    from sentinel.config import PolicyConfig, ScoringConfig
    from sentinel.incidents import Incident
    from sentinel.policy import PolicyEngine
    from sentinel.policy_evidence import EvidenceView, assess_evidence
    from sentinel.schema import SecurityEvent
    from sentinel.scoring import ThreatScore, ThreatScorer

    assessment = datetime.fromisoformat(data["assessment_time"])
    cfg = PolicyConfig(evidence={"enabled": contextual}, enforcement={"mode": "audit"})
    scorer = ThreatScorer(ScoringConfig())
    engine = PolicyEngine(cfg, inert_response())
    output = []
    for row in data["rows"]:
        fields = row["incident"].copy()
        end = datetime.fromisoformat(fields.pop("end_time"))
        score = fields.pop("score")
        incident = Incident(title=row["template"], created_at=end, start_time=end, end_time=end,
                            score=ThreatScore(score, scorer.band_for(score), False), **fields)
        events = {e.event_id: e for e in map(SecurityEvent.model_validate, row["events"])}
        view = EvidenceView(events.get, frozenset(row["healthy_sources"]), row["generation"], "phase7-modelled")
        engine.evidence_review = lambda inc, _: assess_evidence(inc, cfg.evidence, view, assessment)
        decision = engine.evaluate(incident)
        recommendation = (decision.evidence_review["recommendation"] if contextual else
                          {"LOG": "observe", "ALLOW": "observe", "ALERT": "review", "BLOCK": "simulate_containment"}[decision.action])
        output.append({"scenario_id": row["scenario_id"], "template": row["template"], "expected": row["expected"],
                       "recommended": recommendation, "audit_safe": decision.mode == "audit"
                       and not (decision.action == "BLOCK" and decision.executed),
                       "restrictions": decision.evidence_review["restrictions"] if contextual else None})
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("freeze", "evaluate"))
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.mode == "freeze":
        datasets(args.fixtures)
        return
    if args.output is None:
        parser.error("evaluate requires --output")
    det_path, policy_path = (args.fixtures / name for name in ("detection-fixtures.json", "policy-fixtures.json"))
    fixtures = {p.name: digest(p) for p in (det_path, policy_path)}
    det, pol = read(det_path)["scenarios"], read(policy_path)
    output = {"schema": "sentinel-p7-controlled-v1", "fixture_sha256": fixtures, "detector": {}, "policy": {}}
    for choice, contextual in (("legacy", False), ("contextual", True)):
        first, timing = detection_run(det, contextual, 0)
        second, repeat_timing = detection_run(det, contextual, 1)
        reproducible = all({k: v for k, v in a.items() if k != "api_verified"} ==
                           {k: v for k, v in b.items() if k != "api_verified"} for a, b in zip(first, second, strict=True))
        policy = policy_run(pol, contextual)
        output["detector"][choice] = {"rows": first, "ingest_batch_ms": [timing, repeat_timing], "deterministic": reproducible}
        output["policy"][choice] = {"rows": policy, "deterministic": policy == policy_run(pol, contextual)}
    write(args.output, output)
    if not all(box["deterministic"] for name in ("detector", "policy") for box in output[name].values()):
        raise ValueError("deterministic replay failed")


if __name__ == "__main__":
    main()
