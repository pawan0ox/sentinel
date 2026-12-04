"""Deterministic modeled receipts. No host workload or network traffic is generated."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random

FAMILIES = ("usb", "ancestry", "file_writes", "network", "file_execution", "elevation")
HELD_OUT = {
    "linked_varied": ("suspicious", 8),
    "late_arrival": ("suspicious", 5),
    "missing_stage": ("suspicious", 4),
    "maintenance": ("benign", 8),
    "different_identity": ("benign", 5),
    "uncertain": ("ambiguous", 5),
}
DEVELOPMENT = {"linked_compact": ("suspicious", 4), "ordinary": ("benign", 4),
               "ambiguous_pid": ("ambiguous", 4)}
SEEDS = {"development": 74030, "held_out": 48212}
T0 = datetime(2025, 2, 3, tzinfo=timezone.utc)


def scenario(family, template, label, rng, number):
    events = []
    key = f"{family}-{template}-{number:02}"
    pid = rng.randrange(220, 16_000)
    tick = rng.randrange(1_000, 60_000)
    uid = rng.choice((1000, 1002, 1103))
    generation = rng.randrange(5)
    shell = rng.choice(("sh", "bash", "dash", "python3"))
    writable = rng.choice(("/tmp/", "/dev/shm/", "/var/tmp/")) + rng.choice(("session", "report", "helper")) + "/" + shell
    token = f"object:{rng.randrange(10_000, 900_000)}"
    device = f"mount-receipt:{rng.randrange(100, 9000)}"
    spacing = rng.uniform(0.4, 2) if template == "linked_compact" else rng.uniform(1, 12)
    child_time = spacing * 2
    benign = label == "benign"
    uncertain = label == "ambiguous"
    mismatch = template == "different_identity"
    missing = template == "missing_stage"
    maintenance = template in ("ordinary", "maintenance")

    def emit(kind, when, actor=True, actor_pid=pid, actor_tick=tick, name=shell, source="fixture",
             target=None, ppid=None, **fields):
        event_id = f"{key}:{len(events):02}"
        metadata = {"continuity_generation": generation}
        if actor:
            metadata["starttime"] = actor_tick
        metadata.update(fields)
        events.append(dict(event_id=event_id, event_type=kind, timestamp=(T0 + timedelta(seconds=when)).isoformat(),
                           pid=actor_pid if actor else None, ppid=ppid, process_name=name if actor else None,
                           uid=uid if actor else None, source=source, target=target, metadata=metadata))
        return event_id

    exe = writable
    if family == "usb":
        exe = ("/usr/bin/" if maintenance else "/media/test-volume/") + shell
        if not missing:
            emit("device.usb.connected", spacing / 2, actor=False, target="usb:test", device_identity=device,
                 device_identity_verified=not uncertain)
    if family == "ancestry" and not missing:
        emit("process.observed", spacing / 2, actor_pid=pid - 1, actor_tick=tick - 1,
             name=rng.choice(("nginx", "redis-server", "postgres")), exe="/usr/bin/service")
    if family == "file_execution" and not missing:
        emit("file.created", spacing, actor=False, target=exe, file_identity=token,
             file_identity_verified=not (uncertain or maintenance))
    if family in ("network", "ancestry") and maintenance:
        exe = "/usr/bin/" + shell

    extras = {}
    if family == "file_execution":
        extras.update(file_identity=token + ":different" if mismatch else token, file_identity_verified=not uncertain)
    if family == "usb":
        extras.update(device_identity=device + ":different" if mismatch else device,
                      device_identity_verified=not uncertain)
    if family == "ancestry":
        extras.update(parent_starttime=None if uncertain else tick - (2 if mismatch else 1))
    if family == "elevation" and maintenance:
        exe = writable if number % 2 == 0 else "/usr/bin/sudo"
    if uncertain and family in ("elevation", "file_writes", "network"):
        extras.update(identity="pid_only")
    if not (missing and family in ("network", "elevation")):
        emit("process.created", child_time, target=exe, exe=exe,
             ppid=pid - 1 if family == "ancestry" else None, **extras)

    later = child_time + spacing
    if family == "network" or (family == "usb" and (benign or number % 3 == 0)):
        emit("network.connection", later, actor_tick=tick + 1 if mismatch else tick,
             target=f"192.0.2.{rng.randrange(1, 255)}:{rng.choice((443, 8080, 8443))}",
             direction="outbound", remote_scope="public", baseline=False,
             attribution="fd_inode" if uncertain else "identity_verified")
    if family == "file_writes":
        first, second = rng.sample(["/etc/cron.d/lab-a", "/etc/sudoers.d/lab-b",
                                    "/etc/systemd/system/lab-c", "/tmp/sentinel-lab/sensitive/lab-d"], 2)
        if maintenance:
            second = rng.choice(("/tmp/sentinel-notes", "/home/user/draft", "/var/cache/test"))
        emit("file.modified", later, actor=not uncertain, target=first, attribution="identity_verified")
        if not missing:
            emit("file.modified", later + spacing, actor_tick=tick + 1 if mismatch else tick,
                 target=second, attribution="identity_verified")
    if family == "elevation":
        emit("privilege.change", later, actor_tick=tick + 1 if mismatch else tick,
             from_uid=0 if maintenance else uid, to_uid=uid if maintenance else 0,
             mechanism="credential_change")

    if template == "late_arrival":
        events[:] = events[-1:] + events[:-1]
        # Only some cases contain duplicate receipts, under both the same and a different event ID.
        if number % 2 == 0:
            events.append({**events[0]})
        if number % 3 == 0:
            events.append({**events[0], "event_id": f"{key}:repeat"})
    if template == "uncertain" and number % 2 == 0 and len(events) >= 2:
        events[-1]["metadata"].update(continuity_generation=generation + 1, collector_degraded=True)

    narrative = {
        "linked_compact": "authored suspicious relationship with complete modeled evidence",
        "linked_varied": "authored suspicious sequence with complete modeled evidence and varied dwell time",
        "late_arrival": "authored suspicious sequence whose final receipt is delivered first",
        "missing_stage": "authored suspicious behaviour with one required sensing stage omitted",
        "maintenance": "authorized administration or ordinary activity with a coincident signal",
        "ordinary": "authorized development or maintenance",
        "different_identity": "unrelated activities with nearby receipt times and incompatible object or process identity",
        "uncertain": "intent cannot be classified from conditional identities or degraded observations",
        "ambiguous_pid": "intent cannot be classified from conditional identities",
    }[template]
    return dict(scenario_id=key, family=family, template=template, label=label, narrative=narrative, events=events)


def dataset(split):
    rng = random.Random(SEEDS[split])
    templates = DEVELOPMENT if split == "development" else HELD_OUT
    items = [scenario(family, template, label, rng, i)
             for family in FAMILIES for template, (label, count) in templates.items() for i in range(count)]
    rng.shuffle(items)
    return {"schema": "sentinel-phase4-fixtures-v1", "split": split, "seed": SEEDS[split], "scenarios": items}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("split", choices=tuple(SEEDS))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(dataset(args.split), f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
