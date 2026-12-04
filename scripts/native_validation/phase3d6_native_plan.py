#!/usr/bin/env python3
"""Create the fixed, bounded Phase 3D.6 native experiment plan (planning only; executes no workload)."""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path

EXPERIMENTS = tuple(f"E{i}" for i in range(1, 9))
RCVBUFS = (4096, 65536, 262144)


def build_plan(out_dir: Path, experiments: tuple[str, ...] = EXPERIMENTS, repetitions: int = 5,
               seed: int = 20261130, max_children: int = 100) -> dict:
    if not 1 <= repetitions <= 20:
        raise ValueError("repetitions must be between 1 and 20")
    if not 1 <= max_children <= 200:
        raise ValueError("max_children must be between 1 and 200")
    selected = tuple(dict.fromkeys(experiments))
    if not selected or any(x not in EXPERIMENTS for x in selected):
        raise ValueError("select one or more experiment IDs E1 through E8")
    native: list[dict] = []
    synthetic: list[dict] = []

    def add_native(experiment: str, config: dict, rep: int, peak_children: int) -> None:
        i = len(native) + 1
        native.append({"index": i, "experiment": experiment, "repetition": rep,
                       "output": f"runs/native-{i:03d}", "command": config,
                       "estimated_peak_children": peak_children, "timeout_s": 600,
                       "status": "planned", "exit_code": None, "validity": "planned"})

    def add_synthetic(experiment: str, config: dict, rep: int = 0) -> None:
        i = len(synthetic) + 1
        synthetic.append({"index": i, "experiment": experiment, "repetition": rep,
                          "output": f"synthetic/{i:03d}", "command": config,
                          "estimated_peak_children": 0, "timeout_s": 900,
                          "status": "planned", "exit_code": None, "validity": "planned"})

    if "E1" in selected:
        add_native("E1", {"cmd": "lifetimes", "n": 5, "reps": repetitions, "spacing": 0.01,
                           "interval": 0.2, "modes": ["polling", "events", "hybrid"],
                           "instrumentation": "off"}, 0, 30)
    if "E2" in selected:
        for rep in range(repetitions):
            add_native("E2", {"cmd": "concurrent", "batches": 1, "gap": 0.25, "life": 0.005,
                               "modes": ["events", "hybrid"], "instrumentation": "off"}, rep, 100)
    if "E3" in selected:
        for rcvbuf in RCVBUFS:
            for rep in range(repetitions):
                add_native("E3", {"cmd": "loss", "burst": 16, "batches": 2, "rcvbuf": rcvbuf,
                                   "instrumentation": "off"}, rep, 32)
    if "E4" in selected:
        for rep in range(repetitions):
            add_synthetic("E4", {"scenario": "queue-overflow", "workload_size": 16,
                                  "queue_capacities": [1, 16, 256], "repetitions": 1}, rep)
    if "E5" in selected:
        add_synthetic("E5", {"scenario": "missing-lifecycle", "workload_size": 8,
                              "known_loss_and_silent_loss": True, "repetitions": repetitions})
    if "E6" in selected:
        for rep in range(repetitions):
            add_native("E6", {"cmd": "concurrent", "batches": 1, "gap": 0.25, "life": 0.005,
                               "modes": ["events", "hybrid"], "instrumentation": "off",
                               "pid_reuse": "observe only; no global pid limit changes"}, rep, 100)
            add_synthetic("E6", {"scenario": "pid-reuse", "orderings": ["event-first", "poller-first"],
                                  "repetitions": 1}, rep)
        add_synthetic("E6", {"scenario": "boundary-races", "synchronization": "event barriers",
                              "repetitions": repetitions})
    if "E7" in selected:
        for rep in range(repetitions):
            add_native("E7", {"cmd": "concurrent", "batches": 3, "gap": 0.1, "life": 0.01,
                               "modes": ["hybrid"], "instrumentation": "off",
                               "duration_limit_s": 600}, rep, 100)
        add_synthetic("E7", {"scenario": "resource-bounds", "resource_counts": [100, 400, 1000],
                              "repetitions": repetitions})
        add_synthetic("E7", {"scenario": "resource-bounds", "resource_counts": [5000, 10000],
                              "repetitions": 1, "ceiling_probe": True})
        for rep in range(repetitions):
            add_synthetic("E7", {"scenario": "repeated-loss", "loss_indications": 10000,
                                  "repetitions": 1}, rep)
    if "E8" in selected:
        for instrumentation in ("off", "on"):
            add_native("E8", {"cmd": "lifetimes", "n": 5, "reps": repetitions, "spacing": 0.01,
                               "interval": 0.2, "modes": ["events", "hybrid"],
                               "instrumentation": instrumentation}, 0, 20)

    # Counterbalance run order reproducibly within native and synthetic blocks. Keeping the blocks separate avoids
    # synthetic CPU/file pressure contaminating native workload measurements while still reducing simple time-order
    # effects within each block. The seed and exact randomized order are exported with every plan.
    rng = random.Random(seed)
    rng.shuffle(native)
    rng.shuffle(synthetic)
    for i, row in enumerate(native, 1):
        row["index"] = i
        row["output"] = f"runs/native-{i:03d}"
        row["execution_order"] = i
    for i, row in enumerate(synthetic, 1):
        row["index"] = i
        row["output"] = f"synthetic/{i:03d}"
        row["execution_order"] = len(native) + i

    peak = max((r["estimated_peak_children"] for r in native), default=0)
    if peak > max_children:
        raise ValueError(f"plan requires up to {peak} simultaneous children; limit is {max_children}")
    total_native_processes = 0
    for row in native:
        c = row["command"]
        if c["cmd"] == "lifetimes":
            total_native_processes += c["n"] * 7 * c["reps"] * len(c["modes"])
        elif c["cmd"] == "concurrent":
            total_native_processes += (10 + 50 + 100) * c["batches"] * len(c["modes"])
        elif c["cmd"] == "loss":
            total_native_processes += 2 * c["burst"] * c["batches"]
    return {"schema": "phase3d6-native-plan-v1", "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "execution_classification": "planned_only_until_runner_executes_on_native_kali",
            "selected_experiments": list(selected), "repetitions_per_comparative_cell": repetitions,
            "randomization_seed": seed, "max_children_limit": max_children,
            "estimated_peak_live_children": peak, "estimated_native_process_creations": total_native_processes,
            "planned_native_invocation_count": len(native), "planned_synthetic_campaign_count": len(synthetic),
            "planned_commands": len(native) + len(synthetic) + 3,
            "randomization": {"method": "seeded shuffle within separate native and synthetic blocks",
                              "seed": seed,
                              "block_reason": "synthetic pressure is kept outside native timing blocks",
                              "execution_order": [
                                  {"sequence": x["execution_order"], "block": "native", "experiment": x["experiment"],
                                   "repetition": x["repetition"], "configuration": x["command"]}
                                  for x in native] + [
                                  {"sequence": x["execution_order"], "block": "synthetic", "experiment": x["experiment"],
                                   "repetition": x["repetition"], "configuration": x["command"]}
                                  for x in synthetic]},
            "preflight_commands": ["phase3d6_native_preflight.py", "phase3d2_harness.py preflight"],
            "regression_command": "python -m pytest -q -rs", "source_integrity_status": "not_verified",
            "environment_comparability": "not_measured", "native_runs": native,
            "synthetic_campaigns": synthetic,
            "valid_run_criteria": ["native PID namespace and CN_PROC preflight pass",
                                   "source manifest verified before and after run",
                                   "exit code zero and required raw artifacts present",
                                   "no resource limit exceeded; invalid runs retained"],
            "notes": ["Sequence discontinuities are advisory and are not loss counts.",
                      "Native PID reuse is reported unobserved if no same-PID/different-starttime pair occurs.",
                      "Synthetic dry-run output is never native acceptance."]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--experiment", action="append", choices=EXPERIMENTS)
    ap.add_argument("--repetitions", type=int, default=5)
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--max-children", type=int, default=100)
    args = ap.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"refusing to overwrite {args.out}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    plan = build_plan(args.out.parent, tuple(args.experiment or EXPERIMENTS), args.repetitions,
                      args.seed, args.max_children)
    args.out.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(json.dumps({"status": "planned_not_executed", "native_invocations": plan["planned_native_invocation_count"],
                      "synthetic_campaigns": plan["planned_synthetic_campaign_count"],
                      "process_creations_estimate": plan["estimated_native_process_creations"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
