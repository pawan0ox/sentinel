"""Predeclared final native matrix. Planning has no native side effects."""
from collections import Counter
import random

from phase3d8_resources import POLICY

FAMILIES = tuple(f"N{i}" for i in range(1, 11))
REPETITIONS = 5
SEED = 20261202
MAX_CHILDREN = POLICY["max_children"]
PREVIOUS_MANIFEST = "scripts/native_validation/phase3d8_final_candidate_manifest.sha256"
REGRESSION_V2_MANIFEST = "scripts/native_validation/phase3d8_regression_reliability_v2_candidate_manifest.sha256"
MANIFEST = "scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256"
SCHEMA = "phase3d8-native-plan-v1"


def plan(seed=SEED, selected=FAMILIES):
    selected = tuple(dict.fromkeys(selected))
    if not selected or not set(selected).issubset(FAMILIES):
        raise ValueError("select one or more N1–N10 families")
    needed = set(selected)
    if "N5" in needed:
        needed.update(("N3", "N4"))
    if "N7" in needed:
        needed.update(("N4", "N6"))
    native = []

    def add(family, repetition, command, process_count, peak, timeout):
        if family in needed:
            native.append({"family": family, "repetition": repetition, "command": command,
                           "process_count": process_count, "estimated_peak_children": peak,
                           "timeout_s": timeout})

    for rep in range(REPETITIONS):
        add("N3", rep, {"cmd": "lifetimes", "n": 3, "reps": 1, "spacing": 0.025, "interval": 0.1,
                        "modes": ["polling", "events", "hybrid"], "instrumentation": "off"}, 63, 21, 60)
        add("N4", rep, {"cmd": "concurrent", "batches": 1, "gap": 0.5, "life": 0.005, "interval": 0.1,
                        "modes": ["events", "hybrid"], "instrumentation": "off"}, 320, 100, 60)
        for buffer in (4096, 65536, 262144):
            add("N6", rep, {"cmd": "loss", "batches": 2, "burst": 16, "rcvbuf": buffer, "interval": 0.1,
                            "loss_anchors": 3, "instrumentation": "off"}, 67, 35, 65)
        for instrument in ("off", "on"):
            add("N10", rep, {"cmd": "lifetimes", "n": 3, "reps": 1, "spacing": 0.025, "interval": 0.1,
                             "modes": ["events", "hybrid"], "instrumentation": instrument}, 42, 21, 60)
    for rep in range(3):
        add("N8", rep, {"cmd": "downstream", "n": 4, "life": 0.25, "interval": 0.1,
                        "instrumentation": "off"}, 16, 12, 90)
    add("N9", 0, {"cmd": "stability", "duration": 90, "interval": 0.1,
                   "instrumentation": "off"}, 360, 8, 135)
    random.Random(seed).shuffle(native)
    for index, row in enumerate(native, 1):
        row.update(index=index, output=f"runs/native-{index:03}", seed=seed + index * 1009,
                   status="planned")
    synthetic = []
    if "N6" in needed:
        synthetic.append({"name": "collector-fault-campaign", "output": "synthetic/collector",
                          "timeout_s": 120, "status": "planned"})
    if "N8" in needed:
        synthetic.append({"name": "downstream-fault-tests", "output": "synthetic/downstream",
                          "timeout_s": 120, "status": "planned"})
    return {
        "schema": SCHEMA, "seed": seed, "selected_families": list(selected),
        "status": "planned", "native_verification_performed": False,
        "native": native, "synthetic": synthetic,
        "mandatory": list(FAMILIES),
        "resource_policy": dict(POLICY),
        "full_campaign_regression": "fresh_same_campaign",
        "conditional": ["Actual transport loss and identity-specific recovery require observed loss in N6."],
        "optional": ["Native PID reuse under normal PID limits", "Six-hour soak"],
        "invocations_by_family": dict(Counter(row["family"] for row in native)),
        "scheduled_workload_creations": sum(row["process_count"] for row in native),
        "estimated_peak_children": max((row["estimated_peak_children"] for row in native), default=0),
        "native_command_timeouts_s": sum(row["timeout_s"] for row in native),
        "synthetic_command_timeouts_s": sum(row["timeout_s"] for row in synthetic),
    }
