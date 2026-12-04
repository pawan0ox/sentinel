"""Generate immutable policy input records from authored dispositions."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random

NOW = datetime(2026, 3, 2, tzinfo=timezone.utc)
SEEDS = {"development": 61000, "held_out": 51942}
DEVELOPMENT = (
    ("small_local_change", "observe", (12, 24), "nominal"),
    ("confirmed_exposed_job", "simulate_containment", (51, 90), "nominal"),
    ("single_linked_action", "review", (40, 77), "one_rule"),
    ("lost_collector", "review", (50, 86), "unhealthy"),
)
HELD_OUT = (
    ("legitimate_interactive_work", "observe", (10, 44), "one_rule"),
    ("approved_maintenance_with_strong_signals", "review", (54, 90), "nominal"),
    ("unrelated_same_pid_receipts", "review", (54, 90), "other_identity"),
    ("high_risk_two_verified_relationships", "simulate_containment", (50, 95), "nominal"),
    ("stale_suspicious_evidence", "review", (55, 95), "old"),
    ("suspicious_low_score", "observe", (12, 24), "nominal"),
    ("ambiguous_file_or_socket", "review", (52, 95), "conditional"),
    ("required_receipt_missing", "review", (52, 95), "missing"),
    ("different_telemetry_epoch", "review", (57, 92), "new_epoch"),
    ("same_activity_repeated", "review", (51, 91), "repeated"),
)


def scenario(template, expected, score_range, variation, rng, number):
    key = f"{template}:{number:02}"
    pid, start = rng.randrange(1000, 25_000), rng.randrange(10_000, 95_000)
    uid = rng.choice([1000, 1001, 1009])
    actor = rng.choice(["dash", "bash", "python3"])
    target = f"process:{pid}:{start}"
    now = NOW - timedelta(seconds=rng.randrange(75, 95) if variation == "old" else rng.randrange(4, 19))
    generation = rng.randrange(7)
    files = rng.sample(["/etc/cron.d/example", "/etc/systemd/system/test", "/etc/sudoers.d/lab"], 2)
    receipts = [
        ("process.created", "process_events", f"/tmp/study/{actor}"),
        ("file.modified", "file", files[0]),
        ("file.modified", "file", files[1]),
        ("network.connection", "network", f"192.0.2.{rng.randrange(1, 255)}:443"),
    ]
    events = []
    spacing = rng.uniform(.05, .6)
    for j, (kind, source, subject) in enumerate(receipts):
        t = now + timedelta(seconds=j * spacing)
        events.append(dict(event_id=f"{key}:{j}", event_type=kind, source=source, target=subject,
                           process_name=actor, timestamp=t.isoformat(), pid=pid, uid=uid,
                           metadata=dict(starttime=start, attribution="identity_verified", continuity_generation=generation)))
    if variation == "other_identity":
        events[3]["metadata"]["starttime"] += rng.randrange(1, 10)
    if variation == "conditional":
        events[rng.choice([1, 2, 3])]["metadata"]["attribution"] = "fd_inode"
    if variation == "repeated":
        events[2].update(timestamp=events[1]["timestamp"], target=files[0])
        events[3].update(timestamp=events[1]["timestamp"], target=files[0], event_type="file.modified", source="file")

    detections = []
    pairs = (("SEN-104", [0, 1, 2]), ("SEN-105", [0, 3]))
    for rule, indexes in (pairs[:1] if variation == "one_rule" else pairs):
        selected = [events[j] for j in indexes]
        if variation == "repeated":
            rule = "SEN-104"
        ids = [e["event_id"] for e in selected]
        detections.append({
            "rule_id": rule, "confidence": 1.0, "severity": "high", "event_ids": ids,
            "behavioural_context": {"identity": target, "continuity_generation": generation,
                                    "evidence_quality": "observed", "stages": [
                                        {"event_id": e["event_id"], "observed_at": e["timestamp"], "kind": e["event_type"]}
                                        for e in selected]},
        })
    incident = {"incident_id": key, "anchor_pid": pid, "anchor_key": target, "process_name": actor,
                "uid": uid, "end_time": events[-1]["timestamp"], "score": rng.randint(*score_range),
                "event_ids": [e["event_id"] for e in events], "detections": detections}
    return dict(template=template, scenario_id=key, expected=expected, variation=variation, incident=incident,
                events=events[:-1] if variation == "missing" else events,
                healthy_sources=["process_events", "file"] if variation == "unhealthy"
                else ["process_events", "file", "network"],
                generation=generation + (variation == "new_epoch"))


def dataset(split):
    rng = random.Random(SEEDS[split])
    group = DEVELOPMENT if split == "development" else HELD_OUT
    rows = [scenario(*template, rng, i) for template in group for i in range(12 if split == "development" else 24)]
    rng.shuffle(rows)
    return {"schema": "sentinel-policy-fixtures-v1", "split": split, "seed": SEEDS[split],
            "assessment_time": NOW.isoformat(), "rows": rows}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("split", choices=tuple(SEEDS))
    p.add_argument("output", type=Path)
    args = p.parse_args()
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(dataset(args.split), stream, separators=(",", ":"), sort_keys=True)
        stream.write("\n")
