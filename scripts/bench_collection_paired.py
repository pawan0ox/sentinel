"""Paired, calibrated collection-inclusive evaluation: independent collectors vs shared USEF vs direct calls.

Phase 2B redesign of scripts/bench_collection.py (which is reused, never modified). Differences:
  * BLOCK design: for each (repetition, k) the three approaches run back-to-back in a pre-generated,
    seeded, balanced order; comparisons are paired within blocks.
  * Calibration subprocess before/after every block; predeclared anomaly thresholds FLAG blocks
    (never used to adjust measurements).
  * Cycle-indexed timestamp bookkeeping (no per-event harness map), a hand-off timestamp separating
    processing latency from waiting for other collectors, per-pipeline latency, saturation flags,
    collector-level duplicate accounting and ProcessCollector duplicate classification from existing
    normalized metadata (production code untouched).

Real OS activity comes from the ORIGINAL generator (`bench_collection.py --generator`), so the workload
is byte-for-byte the same schedule as the first Phase 2 experiment.

    python scripts/bench_collection_paired.py --pilot      # pilot only: 2 blocks at k=1 and k=16
    python scripts/bench_collection_paired.py              # full experiment (10 x 5 x 3 = 150 runs)
    python scripts/bench_collection_paired.py --out DIR --detach   # same, detached (setsid), log in DIR/stdout.log
    python scripts/bench_collection_paired.py --status DIR         # running / interrupted / completed + counts
    python scripts/bench_collection_paired.py --out DIR --resume   # continue an interrupted experiment (see
                                                                   # RECOVERY_POLICY: completed blocks never re-run)
"""
from __future__ import annotations

import argparse
import csv
import gc
import hashlib
import itertools
import json
import math
import os
import platform
import random
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(SCRIPTS))

import bench_collection as orig  # noqa: E402  (reused read-only: generator, Matcher, schedule, sleeper)
from sentinel.collectors import FileCollector, NetworkCollector, ProcessCollector  # noqa: E402
from sentinel.fabric import EventFabric  # noqa: E402
from sentinel.normalize import Normalizer  # noqa: E402
from sentinel.schema import EventType, SecurityEvent  # noqa: E402

APPROACHES = ("independent", "usef", "single-direct")
ORDERS = list(itertools.permutations(APPROACHES))
COLLECTOR_INDEX = {"process": 0, "file": 1, "network": 2}
CLASS_GROUPS = {"process_long": ("exec_long", "exit_long"), "process_short": ("exec_short", "exit_short"),
                "file": ("file_created", "file_modified", "file_deleted"), "network": ("conn",)}
DEFAULT_SEED = 20261116
ZOMBIE_SLACK_BEFORE_NS = 5_000_000  # 5 ms
ZOMBIE_SLACK_AFTER_NS = 1_000_000   # 1 ms

THRESHOLDS = {
    "calibration_cpu_over_median": 1.5,
    "calibration_pre_post_cpu_disagreement": 1.5,
    "calibration_wall_over_median": 1.5,
    "saturation_overrun_fraction": 0.05,
    "extension_flagged_block_fraction": 0.30,
    "minimum_bootstrap_n": 8,
}
# Phase 2D: calibration workload sized to ~0.5 s (Phase 2C used 400 iterations, ~41 ms total, which let single
# scheduler blips trip the 1.5x thresholds). The iteration count is FIXED (not time-targeted) so every calibration
# performs identical work; the resulting duration is recorded.
CALIBRATION_CPU_ITERATIONS = 10_000
CALIBRATION_SNAPSHOTS = 20
DRAIN_CYCLES = 3                 # full poll cycles required after the generator finishes
# Allowance for generator start-up, final reaping and environmental slowdowns. Phase 2D used 0.5 s, which left the
# generator finishing only ONE cycle before the invalidation boundary (done at cycle 37 of 42, limit 38). Phase 2
# final: 1.5 s -> the fixed window grows from 42 to 46 cycles (identical for every approach; workload unchanged).
GENERATOR_MARGIN_S = 1.5
PSI_DECISION = ("CPU pressure-stall (PSI) is recorded as DIAGNOSTIC ONLY and is not a flagging signal. Phase 2C "
                "showed 40 ms calibration-window PSI rates varying ~165x (0.0011-0.18) in a quiet period; "
                "whole-run PSI was steadier (~2.2x range) but still varied with no relation to benchmark CPU, and no "
                "slow period has ever been observed with PSI recorded, so there is no evidence it tracks the "
                "slowdowns of interest. It may be re-evaluated against data from a real slow period.")
BOOTSTRAP_METHOD = ("Percentile bootstrap of the median paired ratio, 10,000 resamples, recorded seed. Computed only "
                    "when n >= minimum_bootstrap_n (8): below that, resampled medians take very few distinct values "
                    "(for n=2 the 'interval' is just [min, max]) and coverage is unreliable, so the interval is "
                    "reported as not meaningful. Even at n=10 the interval is approximate and descriptive, not a "
                    "significance test.")

DEFINITIONS = {
    "monitor_cpu_s": "user+system CPU of the monitor process over the measurement window (getrusage RUSAGE_SELF, us "
                     "resolution). Includes collection, normalization, distribution, consumer work and harness "
                     "bookkeeping. Excludes kernel inotify fan-out charged to the writing (generator) process.",
    "activity_cpu_s": "user+system CPU of the generator and its children (getrusage RUSAGE_CHILDREN delta). Includes "
                      "kernel fsnotify fan-out, which legitimately grows with the number of inotify instances "
                      "(independent approach); therefore NOT an environment signal.",
    "window_s": "monotonic time from GO to end of drain; fixed by the schedule + drain; sanity check only.",
    "collection_latency_us": "generator action time (CLOCK_MONOTONIC, after the action) -> completion of the poll "
                             "of the collector that first observed it. Primary comparison uses independent "
                             "pipeline 0 (same position in the cycle as the shared approaches).",
    "intra_cycle_wait_us": "observing collector's poll completion -> hand-off of the collector set's events to "
                           "distribution (time spent waiting for the other collectors of the same set).",
    "processing_latency_us": "hand-off -> consumer receipt. Excludes other collectors' polling.",
    "cpu_per_useful_event_ms": "monitor CPU / unique ground-truth events observed by consumer 0. Not a throughput: "
                               "the event rate is fixed by the schedule.",
    "rss_peak_delta_kb": "VmHWM - VmRSS(before window). Coarse (page/arena granularity, allocator reuse); secondary.",
    "collector_level_duplicates": "re-emissions of a ground-truth key by one collector set (counted once per set, "
                                  "not once per consumer).",
    "consumer_delivered_duplicates": "duplicate deliveries summed over all consumers (fan-out included; not "
                                     "comparable across approaches without normalization).",
}

RSS_LIMITATIONS = ("RSS is process-level resident memory sampled via /proc/self/status. It is coarse (page and "
                   "arena granularity), affected by allocator reuse and by preallocated harness buffers, and does "
                   "not attribute memory to components. Treat as secondary.")


class BenchmarkError(RuntimeError):
    pass


# =========================================================================== plan
def make_plan(consumers: list[int], repetitions: int, seed: int, balanced: bool = True) -> list[dict[str, Any]]:
    """Seeded block plan. Balanced: per k, all 6 approach orders appear >= once (each approach in each position
    >= twice) - requires repetitions >= 6. k order is shuffled within every repetition."""
    if repetitions < 1:
        raise BenchmarkError("repetitions must be >= 1")
    if balanced and repetitions < len(ORDERS):
        raise BenchmarkError(f"balanced plan needs >= {len(ORDERS)} repetitions, got {repetitions}")
    rng = random.Random(seed)
    orders_by_k: dict[int, list[tuple[str, ...]]] = {}
    for k in consumers:
        if balanced:
            seq = list(ORDERS) + [rng.choice(ORDERS) for _ in range(repetitions - len(ORDERS))]
        else:
            seq = [rng.choice(ORDERS) for _ in range(repetitions)]
        rng.shuffle(seq)
        orders_by_k[k] = seq
    plan, seq_no = [], 0
    for r in range(repetitions):
        ks = list(consumers)
        rng.shuffle(ks)
        for k in ks:
            plan.append({"block_id": f"r{r:02d}-k{k:02d}", "repetition": r, "consumers": k,
                         "order": list(orders_by_k[k][r]), "sequence": seq_no})
            seq_no += 1
    return plan


def check_plan_balance(plan: list[dict[str, Any]], repetitions: int) -> list[str]:
    problems = []
    for k in sorted({b["consumers"] for b in plan}):
        blocks = [b for b in plan if b["consumers"] == k]
        if len(blocks) != repetitions:
            problems.append(f"k={k}: {len(blocks)} blocks, expected {repetitions}")
        if any(sorted(b["order"]) != sorted(APPROACHES) for b in blocks):
            problems.append(f"k={k}: a block does not contain all three approaches exactly once")
        seen = {tuple(b["order"]) for b in blocks}
        if seen != set(ORDERS):
            problems.append(f"k={k}: missing orders {set(ORDERS) - seen}")
        for a in APPROACHES:
            for pos in range(3):
                n = sum(1 for b in blocks if b["order"][pos] == a)
                if n < 2:
                    problems.append(f"k={k}: {a} in position {pos + 1} only {n} times")
    return problems


# =========================================================================== calibration
def read_psi_cpu_total_us() -> int | None:
    try:
        for line in Path("/proc/pressure/cpu").read_text().splitlines():
            if line.startswith("some"):
                return int(line.split("total=")[1])
    except (OSError, IndexError, ValueError):
        pass
    return None


def run_calibration_workload(cpu_iterations: int = CALIBRATION_CPU_ITERATIONS,
                             snapshots: int = CALIBRATION_SNAPSHOTS) -> dict[str, Any]:
    """Fixed work: deterministic CRC32 over a fixed 256 KiB buffer + procfs snapshots (ProcessCollector.snapshot).
    Segment timings are recorded so CPU-bound and kernel/procfs-bound slowdowns can be told apart."""
    buf = bytes(range(256)) * 1024  # 256 KiB, deterministic
    psi0 = read_psi_cpu_total_us()
    ru0 = resource.getrusage(resource.RUSAGE_SELF)
    w0 = time.monotonic()
    acc = 0
    for _ in range(cpu_iterations):
        acc = zlib.crc32(buf, acc)
    w_mid = time.monotonic()
    ru_mid = resource.getrusage(resource.RUSAGE_SELF)
    pc = ProcessCollector()
    procs = 0
    for _ in range(snapshots):
        procs = len(pc.snapshot())
    wall = time.monotonic() - w0
    ru1 = resource.getrusage(resource.RUSAGE_SELF)
    psi1 = read_psi_cpu_total_us()
    user, sys_ = ru1.ru_utime - ru0.ru_utime, ru1.ru_stime - ru0.ru_stime
    psi_delta = (psi1 - psi0) if psi0 is not None and psi1 is not None else None
    cpu_cpu = (ru_mid.ru_utime - ru0.ru_utime) + (ru_mid.ru_stime - ru0.ru_stime)
    return {"user_s": user, "sys_s": sys_, "cpu_s": user + sys_, "wall_s": wall, "checksum": acc,
            "cpu_iterations": cpu_iterations, "snapshots": snapshots,
            "segment_crc": {"cpu_s": cpu_cpu, "wall_s": w_mid - w0},
            "segment_procfs": {"cpu_s": user + sys_ - cpu_cpu, "wall_s": wall - (w_mid - w0)},
            "procs_in_snapshot": procs, "psi_available": psi_delta is not None,
            "psi_cpu_some_delta_us": psi_delta, "psi_rate": (psi_delta / 1e6 / wall) if psi_delta is not None and wall else None}


def calibrate_subprocess(timeout: float = 60) -> dict[str, Any]:
    p = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--calibrate"], capture_output=True, text=True,
                       timeout=timeout)
    if p.returncode != 0:
        return {"ok": False, "error": (p.stderr or p.stdout).strip()[-300:]}
    try:
        return {"ok": True, **json.loads(p.stdout.strip().splitlines()[-1])}
    except (json.JSONDecodeError, IndexError) as exc:
        return {"ok": False, "error": f"unparseable calibration output: {exc}"}


def flag_blocks(blocks: list[dict[str, Any]], thresholds: dict[str, float] = THRESHOLDS) -> dict[str, Any]:
    """Apply predeclared thresholds (CPU, wall, pre/post disagreement). blocks: [{block_id, pre, post, psi_block?}].
    Missing signals are recorded as unavailable, never imputed. PSI is reported as a diagnostic only (PSI_DECISION).
    Returns {'medians': ..., 'blocks': {id: {flagged, reasons, unavailable, diagnostics}}}."""
    cals = [c for b in blocks for c in (b.get("pre"), b.get("post")) if c and c.get("ok")]
    med_cpu = statistics.median(c["cpu_s"] for c in cals) if cals else None
    med_wall = statistics.median(c["wall_s"] for c in cals) if cals else None
    psi = [c["psi_rate"] for c in cals if c.get("psi_rate") is not None]
    med_psi = statistics.median(psi) if psi else None
    out: dict[str, Any] = {"medians": {"calibration_cpu_s": med_cpu, "calibration_wall_s": med_wall,
                                       "calibration_psi_rate_diagnostic": med_psi},
                           "psi_policy": PSI_DECISION, "blocks": {}}
    for b in blocks:
        reasons, unavailable = [], []
        pair = [c for c in (b.get("pre"), b.get("post"))]
        for name, c in zip(("pre", "post"), pair):
            if not c or not c.get("ok"):
                unavailable.append(f"{name} calibration unavailable")
                continue
            if med_cpu and c["cpu_s"] > thresholds["calibration_cpu_over_median"] * med_cpu:
                reasons.append(f"{name} calibration CPU {c['cpu_s']:.3f}s > {thresholds['calibration_cpu_over_median']}x median {med_cpu:.3f}s")
            if med_wall and c["wall_s"] > thresholds["calibration_wall_over_median"] * med_wall:
                reasons.append(f"{name} calibration wall {c['wall_s']:.3f}s > {thresholds['calibration_wall_over_median']}x median {med_wall:.3f}s")
            if c.get("psi_rate") is None:
                unavailable.append(f"{name} PSI unavailable (diagnostic)")
        if all(c and c.get("ok") for c in pair):
            hi, lo = max(pair[0]["cpu_s"], pair[1]["cpu_s"]), min(pair[0]["cpu_s"], pair[1]["cpu_s"])
            if lo > 0 and hi / lo > thresholds["calibration_pre_post_cpu_disagreement"]:
                reasons.append(f"pre/post calibration CPU disagree {hi / lo:.2f}x > {thresholds['calibration_pre_post_cpu_disagreement']}x")
        diagnostics = {"calibration_psi_rate": [c.get("psi_rate") if c and c.get("ok") else None for c in pair],
                       "block_psi_rate": b.get("psi_block")}
        out["blocks"][b["block_id"]] = {"flagged": bool(reasons), "reasons": reasons, "unavailable": unavailable,
                                        "diagnostics": diagnostics}
    return out


# =========================================================================== consumers & pipelines
class CycleClock:
    """Cycle-indexed timestamps: one entry per (collector set, collector, cycle) - independent of event count."""

    def __init__(self, sets: int, collectors: int = 3) -> None:
        self.cycle = -1
        self.poll_done: list[list[list[int]]] = [[[] for _ in range(collectors)] for _ in range(sets)]
        self.handoff: list[list[int]] = [[] for _ in range(sets)]

    def entries(self) -> int:
        return sum(len(c) for s in self.poll_done for c in s) + sum(len(h) for h in self.handoff)


class Consumer:
    """Identical consumer work in every approach. Bookkeeping is bounded by ground-truth size (first hit per key +
    duplicate counter + process-event classification records), not by total event or noise count."""
    __slots__ = ("name", "set_idx", "matcher", "clock", "first", "hits", "events", "noise", "digest", "proc_events")

    def __init__(self, name: str, set_idx: int, matcher, clock: CycleClock) -> None:
        self.name, self.set_idx, self.matcher, self.clock = name, set_idx, matcher, clock
        self.first: dict[tuple, tuple[int, int, int]] = {}  # key -> (cycle, collector idx, t_recv ns)
        self.hits: dict[tuple, int] = {}
        self.events = self.noise = self.digest = 0
        self.proc_events: list[dict[str, Any]] = []  # matched process.created events (for duplicate classification)

    def handle(self, ev: SecurityEvent) -> None:
        t = time.monotonic_ns()
        self.events += 1
        self.digest = (self.digest + zlib.crc32(f"{ev.event_type.value}|{ev.pid}|{ev.target}".encode())) & 0xFFFFFFFFFFFFFFFF
        key = self.matcher.key(ev)
        if key is None:
            self.noise += 1
            return
        cyc, cidx = self.clock.cycle, COLLECTOR_INDEX.get(ev.source, -1)
        self.hits[key] = self.hits.get(key, 0) + 1
        if key not in self.first:
            self.first[key] = (cyc, cidx, t)
        if ev.event_type is EventType.PROCESS_CREATED:
            m = ev.metadata
            self.proc_events.append({"pid": ev.pid, "starttime": m.get("starttime"), "name": ev.process_name,
                                     "exec_transition": bool(m.get("exec_transition")),
                                     "previous_name": m.get("previous_name"), "has_exe": "exe" in m,
                                     "state": m.get("state"), "cycle": cyc, "collector": cidx})


class Pipelines:
    def __init__(self, approach: str, k: int, matcher, files_dir: str) -> None:
        self.approach = approach
        n_sets = k if approach == "independent" else 1
        self.clock = CycleClock(n_sets)
        if approach == "independent":
            self.consumers = [Consumer(f"c{i}", i, matcher, self.clock) for i in range(k)]
        else:
            self.consumers = [Consumer(f"c{i}", 0, matcher, self.clock) for i in range(k)]
        self.sets = [(orig.make_collectors(files_dir), Normalizer()) for _ in range(n_sets)]
        self.normalized_per_set = [0] * n_sets
        self.observations = self.translation_failures = self.failed = 0
        self.fabric = None
        if approach == "usef":
            self.fabric = EventFabric(max_buffer=100_000, quarantine_after=0)
            for c in self.consumers:
                self.fabric.subscribe(c.name, c.handle)

    def start(self) -> None:
        for cols, _ in self.sets:
            for c in cols:
                c.start()
                if c.health.status.value not in ("running", "degraded"):
                    raise BenchmarkError(f"collector {c.name} unavailable: {c.health.detail}")

    def baseline(self) -> None:
        for cols, _ in self.sets:
            for c in cols:
                c.poll()

    def stop(self) -> None:
        for cols, _ in self.sets:
            for c in cols:
                c.stop()

    def reset_counters(self) -> None:
        n = len(self.sets)
        self.clock.__init__(n)
        for c in self.consumers:
            c.first.clear(); c.hits.clear(); c.proc_events.clear()
            c.events = c.noise = c.digest = 0
        self.normalized_per_set = [0] * n
        self.observations = 0
        if self.fabric is not None:
            self.fabric.stats.published = self.fabric.stats.dispatched = 0
            for s in self.fabric.subscriptions():
                s.delivered = 0

    def cycle(self) -> None:
        clock = self.clock
        clock.cycle += 1
        for s, (cols, norm) in enumerate(self.sets):
            events = []
            for ci, col in enumerate(cols):
                obs = col.poll()
                clock.poll_done[s][ci].append(time.monotonic_ns())
                self.observations += len(obs)
                for o in obs:
                    ev = norm.translate(o)
                    if ev is None:
                        self.translation_failures += 1
                    else:
                        events.append(ev)
            self.normalized_per_set[s] += len(events)
            clock.handoff[s].append(time.monotonic_ns())  # set finished polling; events handed to distribution
            if self.approach == "independent":
                consumer = self.consumers[s]
                for ev in events:
                    try:
                        consumer.handle(ev)
                    except Exception:
                        self.failed += 1
            elif self.approach == "usef":
                self.fabric.publish_many(events)
                self.fabric.dispatch()
            else:
                for consumer in self.consumers:
                    for ev in events:
                        try:
                            consumer.handle(ev)
                        except Exception:
                            self.failed += 1
        if self.fabric is not None:
            self.failed = sum(x["errors"] for x in self.fabric.snapshot()["subscribers"])

    def delivery_problems(self) -> list[str]:
        problems = []
        for c in self.consumers:
            expected = self.normalized_per_set[c.set_idx]
            if c.events != expected:
                problems.append(f"{c.name}: delivered {c.events} != normalized {expected}")
        if self.fabric is not None:
            st = self.fabric.stats
            if st.dropped or st.published != self.normalized_per_set[0] or \
                    any(s.delivered != st.dispatched for s in self.fabric.subscriptions()):
                problems.append(f"fabric accounting mismatch (published {st.published}, dispatched {st.dispatched}, "
                                f"dropped {st.dropped})")
        return problems


# =========================================================================== analysis helpers (pure)
def pct(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def summary(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0}
    return {"n": len(vals), "mean": statistics.fmean(vals), "p50": pct(vals, 50), "p95": pct(vals, 95),
            "p99": pct(vals, 99), "min": min(vals), "max": max(vals)}


def account_consumer(c: Consumer, gt_events: list[dict], clock: CycleClock) -> dict[str, Any]:
    gt = {tuple(e["key"]): e for e in gt_events}
    coll_lat, wait, proc_lat = [], [], []
    by_class = {cls: {"expected": 0, "observed": 0} for cls in orig.GT_CLASSES}
    for key, e in gt.items():
        by_class[e["cls"]]["expected"] += 1
        hit = c.first.get(key)
        if hit is None:
            continue
        by_class[e["cls"]]["observed"] += 1
        cyc, cidx, t_recv = hit
        if 0 <= cidx < 3 and 0 <= cyc < len(clock.handoff[c.set_idx]):
            t_poll = clock.poll_done[c.set_idx][cidx][cyc]
            t_hand = clock.handoff[c.set_idx][cyc]
            coll_lat.append((t_poll - e["t_ns"]) / 1000)
            wait.append((t_hand - t_poll) / 1000)
            proc_lat.append((t_recv - t_hand) / 1000)
    unknown = sum(n for k_, n in c.hits.items() if k_ not in gt)
    dups = sum(n - 1 for k_, n in c.hits.items() if k_ in gt and n > 1)
    observed = sum(1 for k_ in c.first if k_ in gt)
    return {"expected": len(gt), "observed": observed, "missing": len(gt) - observed, "duplicates": dups,
            "unknown_matches": unknown, "by_class": by_class,
            "collection_latency_us": coll_lat, "intra_cycle_wait_us": wait, "processing_latency_us": proc_lat}


def classify_process_events(proc_events: list[dict], gt_events: list[dict], clock: CycleClock, set_idx: int,
                            lifetime_s: float) -> dict[str, Any]:
    """Classify matched process.created events of ONE collector set from existing normalized metadata.

    first sighting                                   -> genuine_creation (observed)
    exec_transition & exe present & name/prev differ -> genuine_exec_transition (observed)
    exec_transition & no exe key                     -> spurious_unreadable_exe (observed metadata)
        ... and state == 'Z'                         -> zombie_confirmed (procfs state observed at that poll)
        ... and poll time within [exit expected, reap] -> zombie_window_consistent (inferred from timing)
    anything else                                    -> unclassified
    """
    gt_exec = {e["key"][1]: e for e in gt_events if e["key"][0] == "exec"}
    gt_exit = {e["key"][1]: e for e in gt_events if e["key"][0] == "exit"}
    counts = {"genuine_creation": 0, "genuine_exec_transition": 0, "spurious_unreadable_exe": 0,
              "zombie_confirmed": 0, "zombie_window_consistent": 0, "unclassified": 0}
    seen: set[int] = set()
    details = []
    for ev in proc_events:
        pid = ev["pid"]
        if pid not in seen and not ev["exec_transition"]:
            seen.add(pid)
            counts["genuine_creation"] += 1
            continue
        seen.add(pid)
        if ev["exec_transition"] and ev["has_exe"] and ev["previous_name"] != ev["name"]:
            counts["genuine_exec_transition"] += 1
            continue
        if ev["exec_transition"] and not ev["has_exe"]:
            counts["spurious_unreadable_exe"] += 1
            zombie = ev["state"] == "Z"
            counts["zombie_confirmed"] += int(zombie)
            in_window = None
            cyc, cidx = ev["cycle"], ev["collector"]
            if pid in gt_exec and 0 <= cidx < 3 and 0 <= cyc < len(clock.poll_done[set_idx][cidx]):
                t_poll = clock.poll_done[set_idx][cidx][cyc]
                lifetime = lifetime_s if gt_exec[pid]["cls"] == "exec_long" else 0.0
                exit_expected = gt_exec[pid]["t_ns"] + int(lifetime * 1e9)
                reap = gt_exit[pid]["t_ns"] if pid in gt_exit else None
                # slack: GT exec stamp is taken after Popen returns (sleeper may exit up to a few ms earlier than
                # stamp + lifetime); reap stamp is taken right after reaping
                in_window = reap is not None and exit_expected - ZOMBIE_SLACK_BEFORE_NS <= t_poll <= reap + ZOMBIE_SLACK_AFTER_NS
                counts["zombie_window_consistent"] += int(bool(in_window))
            details.append({"pid": pid, "state": ev["state"], "zombie_confirmed": zombie, "in_zombie_window": in_window})
            continue
        counts["unclassified"] += 1
        details.append({"pid": pid, "unclassified": ev})
    return {"counts": counts, "details": details}


def is_saturated(overruns: int, cycles: int, threshold: float = THRESHOLDS["saturation_overrun_fraction"]) -> bool | None:
    """Saturated when MORE than `threshold` of poll cycles overran the interval; ratios then are lower bounds."""
    return (overruns / cycles) > threshold if cycles else None


def bootstrap_status(n: int, min_n: int = THRESHOLDS["minimum_bootstrap_n"]) -> str:
    return "computed" if n >= min_n else f"not meaningful: n={n} < minimum {min_n}"


def bootstrap_median_ci(values: list[float], resamples: int = 10_000, seed: int = DEFAULT_SEED + 1,
                        level: float = 0.95, min_n: int = THRESHOLDS["minimum_bootstrap_n"]) -> list[float] | None:
    """Percentile bootstrap of the median. Returns None when n < min_n (see BOOTSTRAP_METHOD)."""
    if len(values) < max(2, min_n):
        return None
    rng = random.Random(seed)
    n = len(values)
    meds = sorted(statistics.median(rng.choices(values, k=n)) for _ in range(resamples))
    lo = meds[int((1 - level) / 2 * resamples)]
    hi = meds[min(resamples - 1, int((1 + level) / 2 * resamples))]
    return [lo, hi]


PAIRS = (("independent", "usef"), ("independent", "single-direct"), ("usef", "single-direct"))


def paired_analysis(runs: list[dict], flags: dict[str, Any], metric: str = "monitor_cpu_s",
                    boot_seed: int = DEFAULT_SEED + 1, resamples: int = 10_000) -> dict[str, Any]:
    """Pair runs within blocks. A block with any invalid/missing run is excluded (and listed). Primary analysis
    keeps flagged blocks; sensitivity analysis excludes them."""
    measured = [r for r in runs if not r.get("warmup")]
    by_block: dict[str, dict[str, dict]] = {}
    for r in measured:
        by_block.setdefault(r["block_id"], {})[r["approach"]] = r
    excluded, usable = [], {}
    for bid, rs in by_block.items():
        bad = [a for a in APPROACHES if a not in rs or not rs[a].get("valid")]
        if bad:
            excluded.append({"block_id": bid, "reason": f"invalid or missing run(s): {bad}"})
        else:
            usable[bid] = rs

    def analyse(block_ids: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k in sorted({usable[b]["usef"]["consumers"] for b in block_ids}):
            ids = sorted(b for b in block_ids if usable[b]["usef"]["consumers"] == k)
            row: dict[str, Any] = {"blocks": ids}
            for num, den in PAIRS:
                ratios = [usable[b][num][metric] / usable[b][den][metric] for b in ids if usable[b][den][metric]]
                diffs = [usable[b][num][metric] - usable[b][den][metric] for b in ids]
                row[f"{num}/{den}"] = {
                    "ratios": ratios, "differences": diffs, "n": len(ratios),
                    "median_ratio": statistics.median(ratios) if ratios else None,
                    "iqr_ratio": [pct(ratios, 25), pct(ratios, 75)] if ratios else None,
                    "min_ratio": min(ratios) if ratios else None, "max_ratio": max(ratios) if ratios else None,
                    "median_difference": statistics.median(diffs) if diffs else None,
                    "iqr_difference": [pct(diffs, 25), pct(diffs, 75)] if diffs else None,
                    "sign_count": {"above_1": sum(x > 1 for x in ratios), "below_1": sum(x < 1 for x in ratios),
                                   "equal_1": sum(x == 1 for x in ratios)},
                    "bootstrap_95_median_ratio": bootstrap_median_ci(ratios, resamples, boot_seed),
                    "bootstrap_status": bootstrap_status(len(ratios)),
                }
            out[str(k)] = row
        return out

    flagged = {b for b, f in flags.get("blocks", {}).items() if f["flagged"]}
    all_ids = list(usable)
    total_blocks = len(by_block)
    frac = (len(flagged & set(by_block)) / total_blocks) if total_blocks else 0.0
    return {"metric": metric, "bootstrap": {"resamples": resamples, "seed": boot_seed, "method": BOOTSTRAP_METHOD,
                                            "minimum_n": THRESHOLDS["minimum_bootstrap_n"]},
            "excluded_blocks": excluded, "flagged_blocks": sorted(flagged & set(by_block)),
            "flagged_fraction": frac,
            "extension_recommended": frac > THRESHOLDS["extension_flagged_block_fraction"],
            "primary": analyse(all_ids),
            "sensitivity_excluding_flagged": analyse([b for b in all_ids if b not in flagged])}


def order_effects(runs: list[dict]) -> dict[str, Any]:
    """Per approach and block position: median of run CPU / median CPU of the same (approach, k)."""
    measured = [r for r in runs if not r.get("warmup") and r.get("valid")]
    meds = {}
    for r in measured:
        meds.setdefault((r["approach"], r["consumers"]), []).append(r["monitor_cpu_s"])
    meds = {key: statistics.median(v) for key, v in meds.items()}
    out: dict[str, Any] = {}
    for a in APPROACHES:
        for pos in (1, 2, 3):
            rel = [r["monitor_cpu_s"] / meds[(a, r["consumers"])] for r in measured
                   if r["approach"] == a and r["position"] == pos and meds[(a, r["consumers"])]]
            out[f"{a}@{pos}"] = {"n": len(rel), "median_relative_cpu": statistics.median(rel) if rel else None}
    return out


# =========================================================================== one measured run
def _status_kb(field: str) -> int | None:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith(field + ":"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


def planned_window_cycles(actions: int, action_dt: float, lifetime: float, interval: float,
                          drain_cycles: int = DRAIN_CYCLES, margin_s: float = GENERATOR_MARGIN_S) -> int:
    """Fixed number of poll cycles per run, derived only from the schedule (never from runtime observations):
    expected generator duration = actions*action_dt (schedule) + 2*lifetime (last file is deleted 2 lifetimes
    after its creation; long processes/connections end within that) + start-up/reap margin, then DRAIN_CYCLES."""
    gen_s = actions * action_dt + 2 * lifetime + margin_s
    return math.ceil(gen_s / interval) + drain_cycles


def window_validity(gen_done_cycle: int | None, n_cycles: int, drain_required: int = DRAIN_CYCLES,
                    *, executed_cycles: int | None = None) -> dict[str, Any]:
    """Explicit, reproducible window rule. gen_done_cycle = index of the first cycle after which the generator was
    seen finished (None = never). Drain = full cycles remaining after that one. Valid iff drain >= drain_required."""
    if executed_cycles is not None and executed_cycles != n_cycles:
        return {"valid": False, "drain_cycles": None, "completion_margin_cycles": None,
                "problem": f"executed {executed_cycles} cycles, expected {n_cycles}"}
    if gen_done_cycle is None:
        return {"valid": False, "drain_cycles": None, "completion_margin_cycles": None,
                "problem": f"generator still running after the fixed window of {n_cycles} cycles (killed)"}
    drain = n_cycles - 1 - gen_done_cycle
    margin = drain - drain_required
    if drain < drain_required:
        return {"valid": False, "drain_cycles": drain, "completion_margin_cycles": margin,
                "problem": f"only {drain} drain cycles after generator finished (< {drain_required})"}
    return {"valid": True, "drain_cycles": drain, "completion_margin_cycles": margin, "problem": None}


def poll_window(cycle, generator_poll, n_cycles: int, interval: float, *, clock=time.monotonic,
                sleep=time.sleep) -> tuple[float, list[tuple[float, float, float]], int | None, int]:
    """Run the existing fixed-cycle schedule. A missed deadline rebases the next slot to now."""
    start = target = clock()
    samples = []
    generator_done = None
    rebases = 0
    for i in range(n_cycles):
        begin = clock()
        cycle()
        finish = clock()
        samples.append((target - start, begin - start, finish - start))
        if generator_done is None and generator_poll() is not None:
            generator_done = i
        if i == n_cycles - 1:
            break
        target += interval
        remaining = target - clock()
        if remaining > 0:
            sleep(remaining)
        else:
            target = clock()
            rebases += 1
    return clock() - start, samples, generator_done, rebases


def window_timing(elapsed: float, samples: list[tuple[float, float, float]], interval: float,
                  rebases: int) -> dict:
    nominal_min = max(0, len(samples) - 1) * interval
    valid = bool(samples) and math.isfinite(elapsed) and elapsed > 0
    previous_end = 0.0
    for target, start, finish in samples:
        valid &= (all(math.isfinite(t) for t in (target, start, finish))
                  and 0 <= target <= start and previous_end <= start <= finish <= elapsed)
        previous_end = finish
    # Workload validity and fixed-wall comparability are separate. One full slot of accumulated
    # slip makes the sample unsuitable for claims about a shared wall-time exposure.
    if not valid or elapsed < nominal_min - 1e-6:
        status = "invalid_timeline"
    elif elapsed >= nominal_min + interval:
        status = "not_comparable_as_fixed_wall"
    else:
        status = "within_one_slot_of_nominal_minimum"
    return {"schema": "fixed-cycle-timing-v1", "status": status, "nominal_min_s": nominal_min,
            "elapsed_s": elapsed, "deadline_rebases": rebases,
            "max_start_lateness_s": max((start - target for target, start, _ in samples), default=None),
            "cycle_times": [{"planned_start_s": target, "start_s": start, "finish_s": finish}
                            for target, start, finish in samples]}


def measure(approach: str, k: int, sleeper: str, actions: int = 160, interval: float = 0.25, action_dt: float = 0.05,
            lifetime: float = 0.6, warmup_s: float = 0.5, window_cycles: int | None = None) -> dict[str, Any]:
    orig.validate_params(k, actions, interval, action_dt, approach=approach if approach in orig.APPROACHES else None,
                         lifetime=lifetime)
    if approach not in APPROACHES:
        raise BenchmarkError(f"unknown approach {approach!r}")
    lab = Path(tempfile.mkdtemp(prefix="sentinel-paired-bench-"))
    try:
        (lab / "bin").mkdir(); (lab / "files").mkdir()
        shutil.copy2(sleeper, lab / "bin" / orig.PROC_NAME)  # built once per experiment
        files_dir = str(lab / "files")
        matcher = orig.Matcher(files_dir)
        pipes = Pipelines(approach, k, matcher, files_dir)
        pipes.start(); pipes.baseline()
        spec = {"lab": str(lab), "gt_path": str(lab / "gt.json"), "actions": actions, "action_dt": action_dt,
                "lifetime": lifetime}
        gen = subprocess.Popen([sys.executable, str(SCRIPTS / "bench_collection.py"), "--generator", json.dumps(spec)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        line = gen.stdout.readline().split()
        if len(line) != 2 or line[0] != "READY":
            gen.kill()
            raise BenchmarkError(f"generator did not start (got {line!r}, exit {gen.wait()})")
        matcher.port = int(line[1])
        t_end = time.monotonic() + warmup_s
        while time.monotonic() < t_end:
            pipes.cycle(); time.sleep(interval)
        pipes.reset_counters()
        gc.collect()
        rss0 = _status_kb("VmRSS")
        psi0 = read_psi_cpu_total_us()
        ruc0 = resource.getrusage(resource.RUSAGE_CHILDREN)
        ru0 = resource.getrusage(resource.RUSAGE_SELF)
        gen.stdin.write("GO\n"); gen.stdin.flush()
        # Phase 2D: FIXED cycle count, identical for every approach (Phase 2C ended on "generator done + drain
        # seconds", which made the window vary by one poll interval: 43 vs 44 cycles).
        n_cycles = window_cycles if window_cycles is not None else planned_window_cycles(actions, action_dt, lifetime,
                                                                                          interval)
        window, samples, gen_done_cycle, rebases = poll_window(pipes.cycle, gen.poll, n_cycles, interval)
        wv = window_validity(gen_done_cycle, n_cycles, executed_cycles=len(samples))
        drain_cycles_actual = wv["drain_cycles"]
        if gen_done_cycle is None:
            gen.kill()
            gen.wait()
        ru1 = resource.getrusage(resource.RUSAGE_SELF)
        ruc1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        psi1 = read_psi_cpu_total_us()
        rss_peak = _status_kb("VmHWM")
        pipes.stop()
        problems = []
        if not wv["valid"]:
            problems.append(wv["problem"])
        timing = window_timing(window, samples, interval, rebases)
        if timing["status"] == "invalid_timeline":
            problems.append("invalid monotonic measurement timeline")
        cycle_ms = [(finish - begin) * 1000 for _, begin, finish in samples]
        overruns = sum(finish - begin > interval for _, begin, finish in samples)
        if gen.returncode != 0 and gen_done_cycle is not None:
            problems.append(f"generator exited {gen.returncode}")
        gt = json.loads((lab / "gt.json").read_text()) if (lab / "gt.json").exists() else {"events": []}
        counts: dict[str, int] = {}
        for e in gt["events"]:
            counts[e["cls"]] = counts.get(e["cls"], 0) + 1
        if counts != orig.expected_ground_truth(actions):
            problems.append(f"ground truth {counts} != schedule")
        problems += pipes.delivery_problems()
        if pipes.failed:
            problems.append(f"{pipes.failed} consumer delivery failures")
        if pipes.translation_failures:
            problems.append(f"{pipes.translation_failures} translation failures")
        per = [account_consumer(c, gt["events"], pipes.clock) for c in pipes.consumers]
        set_leads = [c for c in pipes.consumers if c.set_idx == 0][:1] if approach != "independent" else pipes.consumers
        collector_dups = [account_consumer(c, gt["events"], pipes.clock)["duplicates"] for c in set_leads]
        classification = [classify_process_events(c.proc_events, gt["events"], pipes.clock, c.set_idx, lifetime)
                          for c in set_leads]
        user, sys_ = ru1.ru_utime - ru0.ru_utime, ru1.ru_stime - ru0.ru_stime
        cpu = user + sys_
        cycles = len(cycle_ms)

        def recall(p, group):
            exp = sum(p["by_class"][c]["expected"] for c in CLASS_GROUPS[group])
            obs = sum(p["by_class"][c]["observed"] for c in CLASS_GROUPS[group])
            return {"expected": exp, "observed": obs, "missing": exp - obs, "recall": obs / exp if exp else None}
        useful0 = per[0]["observed"]
        if approach == "independent":
            primary_coll = per[0]["collection_latency_us"]
            other_coll = [x for p in per[1:] for x in p["collection_latency_us"]]
        else:
            primary_coll, other_coll = per[0]["collection_latency_us"], []
        cls_counts: dict[str, int] = {}
        for cl in classification:
            for kk, v in cl["counts"].items():
                cls_counts[kk] = cls_counts.get(kk, 0) + v
        return {
            "approach": approach, "consumers": k, "valid": not problems, "problems": problems,
            "actions": actions, "interval": interval, "action_dt": action_dt, "lifetime": lifetime,
            "window_s": window, "window_cycles_planned": n_cycles, "generator_done_cycle": gen_done_cycle,
            "window_timing": timing, "generator_returncode": gen.returncode,
            "drain_cycles": drain_cycles_actual, "completion_margin_cycles": wv["completion_margin_cycles"],
            "monitor_user_s": user, "monitor_sys_s": sys_, "monitor_cpu_s": cpu,
            "activity_cpu_s": (ruc1.ru_utime - ruc0.ru_utime) + (ruc1.ru_stime - ruc0.ru_stime),
            "psi_window_delta_us": (psi1 - psi0) if psi0 is not None and psi1 is not None else None,
            "cycles": cycles, "overruns": overruns, "overrun_fraction": overruns / cycles if cycles else None,
            "saturated": is_saturated(overruns, cycles),
            "achieved_poll_rate_hz": cycles / window if window else None,
            "cpu_per_cycle_ms": cpu / cycles * 1000 if cycles else None,
            "cycle_ms": summary(cycle_ms),
            "rss_baseline_kb": rss0, "rss_peak_kb": rss_peak,
            "rss_peak_delta_kb": (rss_peak - rss0) if rss_peak is not None and rss0 is not None else None,
            "bookkeeping_timestamp_entries": pipes.clock.entries(),
            "raw_observations": pipes.observations, "events_normalized": sum(pipes.normalized_per_set),
            "events_delivered": sum(c.events for c in pipes.consumers), "noise_events": sum(c.noise for c in pipes.consumers),
            "ground_truth": counts,
            "useful_events_consumer0": useful0,
            "cpu_per_useful_event_ms": cpu / useful0 * 1000 if useful0 else None,
            "recall_consumer0": {g: recall(per[0], g) for g in CLASS_GROUPS},
            "recall_min_over_consumers": {g: min(recall(p, g)["recall"] for p in per) for g in CLASS_GROUPS},
            "missing_consumer0": per[0]["missing"],
            "collector_sets": len(set_leads),
            "collector_level_duplicates": sum(collector_dups),
            "collector_level_duplicates_per_set": sum(collector_dups) / len(set_leads),
            "consumer_delivered_duplicates": sum(p["duplicates"] for p in per),
            "duplicate_classification": cls_counts,
            "duplicate_classification_details": [d for cl in classification for d in cl["details"]],
            "collection_latency_primary_us": summary(primary_coll),
            "collection_latency_other_pipelines_us": summary(other_coll),
            "intra_cycle_wait_us": summary([x for p in per for x in p["intra_cycle_wait_us"]]),
            "processing_latency_us": summary([x for p in per for x in p["processing_latency_us"]]),
            "digests_equal_across_consumers": len({c.digest for c in pipes.consumers}) == 1,
        }
    finally:
        shutil.rmtree(lab, ignore_errors=True)


# =========================================================================== orchestration
class Logger:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(path, "a", encoding="utf-8")

    def __call__(self, msg: str) -> None:
        line = f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {msg}"
        print(line, flush=True)
        self.fh.write(line + "\n"); self.fh.flush()


def run_worker(spec: dict[str, Any], timeout: float) -> dict[str, Any]:
    cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", json.dumps(spec)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {**spec, "valid": False, "problems": [f"worker timed out after {timeout}s"]}
    if p.returncode != 0:
        tail = (p.stderr or p.stdout).strip().splitlines()[-3:]
        return {**spec, "valid": False, "problems": [f"worker exited {p.returncode}: {' | '.join(tail)}"]}
    try:
        res = json.loads(p.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        return {**spec, "valid": False, "problems": [f"unparseable worker output: {exc}"]}
    return {**res, **{k: v for k, v in spec.items() if k in ("block_id", "position", "repetition", "sequence", "warmup")}}


def environment() -> dict[str, Any]:
    cpu_model = None
    try:
        cpu_model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                          if l.startswith("model name")), None)
    except OSError:
        pass
    return {"python": sys.version, "platform": platform.platform(), "kernel": platform.release(),
            "wsl": "microsoft" in platform.release().lower(), "cpu_model": cpu_model, "cpu_count": os.cpu_count(),
            "psi_cpu_available": read_psi_cpu_total_us() is not None}


def aggregate(runs: list[dict]) -> list[dict]:
    rows = []
    measured = [r for r in runs if not r.get("warmup")]
    for k in sorted({r["consumers"] for r in measured}):
        for a in APPROACHES:
            rs = [r for r in measured if r["consumers"] == k and r["approach"] == a]
            ok = [r for r in rs if r.get("valid")]

            def vals(f):
                return [v for v in (f(r) for r in ok) if v is not None]

            def dist(f):
                v = vals(f)
                return {"median": statistics.median(v), "q1": pct(v, 25), "q3": pct(v, 75), "min": min(v),
                        "max": max(v), "values": v} if v else None
            rows.append({
                "consumers": k, "approach": a, "runs": len(rs), "valid_runs": len(ok),
                "monitor_cpu_s": dist(lambda r: r["monitor_cpu_s"]), "monitor_user_s": dist(lambda r: r["monitor_user_s"]),
                "monitor_sys_s": dist(lambda r: r["monitor_sys_s"]), "activity_cpu_s": dist(lambda r: r["activity_cpu_s"]),
                "window_s": dist(lambda r: r["window_s"]), "cycles": dist(lambda r: r["cycles"]),
                "overrun_fraction": dist(lambda r: r["overrun_fraction"]),
                "saturated_runs": sum(1 for r in ok if r["saturated"]),
                "cpu_per_cycle_ms": dist(lambda r: r["cpu_per_cycle_ms"]),
                "cpu_per_useful_event_ms": dist(lambda r: r["cpu_per_useful_event_ms"]),
                "rss_peak_delta_kb": dist(lambda r: r["rss_peak_delta_kb"]),
                "collection_latency_primary_p95_us": dist(lambda r: r["collection_latency_primary_us"].get("p95")),
                "collection_latency_other_pipelines_p95_us": dist(lambda r: r["collection_latency_other_pipelines_us"].get("p95")),
                "intra_cycle_wait_p95_us": dist(lambda r: r["intra_cycle_wait_us"].get("p95")),
                "processing_latency_p95_us": dist(lambda r: r["processing_latency_us"].get("p95")),
                "recall_consumer0": {g: dist(lambda r, g=g: r["recall_consumer0"][g]["recall"]) for g in CLASS_GROUPS},
                "collector_level_duplicates_per_set": dist(lambda r: r["collector_level_duplicates_per_set"]),
                "consumer_delivered_duplicates": dist(lambda r: r["consumer_delivered_duplicates"]),
                "invalid": [{"block_id": r.get("block_id"), "problems": r.get("problems")} for r in rs if not r.get("valid")],
            })
    return rows


def csv_text(rows: list[dict]) -> str:
    import io
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in r.items()})
    return buf.getvalue()


def write_csv(path: Path, rows: list[dict]) -> None:
    if rows:
        atomic_write_text(path, csv_text(rows))


def paired_rows(paired: dict) -> list[dict]:
    rows = []
    for analysis in ("primary", "sensitivity_excluding_flagged"):
        for k, row in paired[analysis].items():
            for pair in (f"{a}/{b}" for a, b in PAIRS):
                p = row[pair]
                rows.append({"analysis": analysis, "consumers": int(k), "pair": pair, "n": p["n"],
                             "median_ratio": p["median_ratio"], "iqr_ratio": p["iqr_ratio"],
                             "min_ratio": p["min_ratio"], "max_ratio": p["max_ratio"],
                             "median_difference_s": p["median_difference"], "sign_above_1": p["sign_count"]["above_1"],
                             "sign_below_1": p["sign_count"]["below_1"], "bootstrap_95": p["bootstrap_95_median_ratio"],
                             "bootstrap_status": p["bootstrap_status"],
                             "ratios": p["ratios"], "differences_s": p["differences"]})
    return rows


# =========================================================================== crash-safe persistence (Phase 2F)
JOURNAL = "journal.jsonl"
STATUS = "status.json"
STDOUT_LOG = "stdout.log"
RECOVERY_POLICY = (
    "Phase 2F recovery policy. Every calibration and every run is appended to journal.jsonl (fsync'd, SHA-256 per "
    "record) the moment it completes. The BLOCK is the unit of completion: a block is complete only when its "
    "pre-calibration, all three runs (in planned order) and its post-calibration are journaled. On --resume: "
    "(1) the stored plan, seed, parameters, thresholds, window and calibration constants must reproduce exactly "
    "(config fingerprint) and the harness file must be unchanged (unless --allow-code-change, which is recorded), "
    "otherwise the resume is rejected; (2) a torn final journal line (crash during an append) is truncated and "
    "recorded; any other damage (bad checksum, sequence gap, duplicate identity, out-of-order run) rejects the "
    "resume; (3) completed blocks are skipped and never re-run; (4) an incomplete block is re-run IN FULL as a new "
    "attempt (fresh pre-calibration, all three approaches), because paired comparison requires all three runs under "
    "the same bracketing calibrations; the earlier partial runs are retained in the journal and in "
    "abandoned_runs.json and are excluded from analysis. Every resume is recorded in metadata.json['resumes'] and "
    "in the journal. Final outputs are derived only from the journal and written atomically; an interruption during "
    "aggregation is recovered by --resume, which re-derives them.")


class StateError(BenchmarkError):
    """Persisted experiment state is incompatible with the request or corrupted: never continue silently."""


class SimulatedCrash(BaseException):
    """Raised by test crash hooks (BaseException so no harness code can swallow it)."""


CRASH_HOOK = None  # tests: callable(stage: str, **ctx); raising SimulatedCrash simulates a process interruption


def _hook(stage: str, **ctx) -> None:
    if CRASH_HOOK is not None:
        CRASH_HOOK(stage, **ctx)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sha(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode()).hexdigest()


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_text(path: Path, text: str) -> None:
    """Write to a temp file in the same directory, fsync, then rename over the target: readers see the old or the
    new content, never a partial file."""
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def harness_sha256() -> str:
    return hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest()


class Journal:
    """Append-only JSON-lines journal; one fsync'd line per record: {seq, type, ts, body, sha256}, where sha256 covers
    the other four fields. Each record is written with ONE write() of `line + "\\n"`, so a crash mid-append leaves at
    most an unterminated final fragment ("torn tail"), which is recoverable. A newline-terminated line that fails
    parsing or its checksum, or a sequence gap, is corruption and raises StateError."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.records: list[dict[str, Any]] = []
        self.torn_tail: dict[str, int] | None = None

    @staticmethod
    def _parse(raw: bytes) -> dict[str, Any] | None:
        try:
            rec = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(rec, dict) or set(rec) != {"seq", "type", "ts", "body", "sha256"}:
            return None
        if _sha({k: rec[k] for k in ("seq", "type", "ts", "body")}) != rec["sha256"]:
            return None
        return rec

    @classmethod
    def load(cls, path: Path) -> "Journal":
        j = cls(path)
        if not path.exists():
            return j
        data = path.read_bytes()
        lines = data.split(b"\n")
        tail = lines.pop()  # bytes after the last newline
        for i, raw in enumerate(lines, start=1):
            rec = cls._parse(raw)
            if rec is None:
                raise StateError(f"journal line {i} is corrupted (parse or checksum failure)")
            if rec["seq"] != len(j.records):
                raise StateError(f"journal line {i}: sequence {rec['seq']} != expected {len(j.records)}")
            j.records.append(rec)
        if tail:
            j.torn_tail = {"offset": len(data) - len(tail), "bytes": len(tail)}
        return j

    def repair_torn_tail(self) -> dict[str, int] | None:
        info = self.torn_tail
        if info:
            with open(self.path, "r+b") as fh:
                fh.truncate(info["offset"])
                fh.flush()
                os.fsync(fh.fileno())
            self.torn_tail = None
        return info

    def append(self, type_: str, body: dict[str, Any]) -> dict[str, Any]:
        if self.torn_tail:
            raise StateError("journal has an unrepaired torn tail")
        rec = {"seq": len(self.records), "type": type_, "ts": _now(), "body": body}
        rec["sha256"] = _sha(rec)
        line = (_canon(rec) + "\n").encode()
        new = not self.path.exists()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            _hook("journal_write", record=rec, fd=fd, line=line)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        if new:
            _fsync_dir(self.path.parent)
        self.records.append(rec)
        return rec


def journal_state(j: Journal, blocks: dict[str, dict]) -> dict[str, Any]:
    """Replay the journal against the expected blocks (block_id -> block incl. order). Validates identities, order and
    completeness; returns complete attempts, partial attempts and the finalized flag. Raises StateError on anything
    inconsistent."""
    if not j.records or j.records[0]["type"] != "experiment":
        raise StateError("journal does not start with an experiment header")
    pre: dict[tuple, dict] = {}
    runs: dict[tuple, dict[int, dict]] = {}
    done: dict[tuple, dict] = {}
    complete: dict[str, int] = {}
    finalized = False
    for rec in j.records[1:]:
        t, b = rec["type"], rec["body"]
        if t in ("session",):
            continue
        if t == "finalized":
            finalized = True
            continue
        if finalized:
            raise StateError(f"journal record {rec['seq']} after 'finalized'")
        bid, att = b.get("block_id"), b.get("attempt")
        if bid not in blocks:
            raise StateError(f"journal record {rec['seq']}: unknown block {bid!r}")
        key = (bid, att)
        if bid in complete:
            raise StateError(f"journal record {rec['seq']}: block {bid} already complete (duplicate work)")
        if t == "cal_pre":
            if key in pre:
                raise StateError(f"duplicate pre-calibration for {bid} attempt {att}")
            if any(k[0] == bid and k[1] >= att for k in pre):
                raise StateError(f"non-increasing attempt number for {bid}")
            pre[key] = b
        elif t == "run":
            r = b["result"]
            pos = r.get("position")
            if key not in pre:
                raise StateError(f"run {bid}/{pos} attempt {att} without pre-calibration")
            got = runs.setdefault(key, {})
            if pos in got:
                raise StateError(f"duplicate run record {bid} attempt {att} position {pos}")
            if pos != len(got) + 1 or blocks[bid]["order"][pos - 1] != r.get("approach"):
                raise StateError(f"run {bid}/{pos} ({r.get('approach')}) out of planned order")
            got[pos] = {**r, "attempt": att, "journal_seq": rec["seq"], "completed_at": rec["ts"]}
        elif t == "block_done":
            if key not in pre or len(runs.get(key, {})) != len(blocks[bid]["order"]):
                raise StateError(f"block_done for {bid} attempt {att} without pre-calibration and all runs")
            done[key] = b
            complete[bid] = att
        else:
            raise StateError(f"unknown journal record type {t!r}")
    partial = {k: v for k, v in runs.items() if k[0] not in complete}
    partial_pre_only = [k for k in pre if k[0] not in complete and k not in runs]
    return {"pre": pre, "runs": runs, "done": done, "complete": complete, "partial": partial,
            "partial_pre_only": partial_pre_only, "finalized": finalized,
            "next_attempt": {bid: max(a for (b2, a) in pre if b2 == bid) + 1 for (bid, _) in pre}}


def _pid_start_ticks(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat.rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def process_alive(pid: int | None, start_ticks: int | None) -> bool:
    """True only if the pid exists AND has the recorded start time (guards against pid reuse)."""
    return bool(pid) and _pid_start_ticks(pid) is not None and _pid_start_ticks(pid) == start_ticks


def experiment_status(out: Path) -> dict[str, Any]:
    """Independent status probe: status.json + process liveness + journal replay (read-only)."""
    st = json.loads((out / STATUS).read_text()) if (out / STATUS).exists() else {}
    res: dict[str, Any] = {"directory": str(out), "status_file": st or None}
    alive = process_alive(st.get("pid"), st.get("pid_start_ticks")) if st else False
    res["process_alive"] = alive
    try:
        j = Journal.load(out / JOURNAL)
        plan = json.loads((out / "plan.json").read_text())
        blocks = {b["block_id"]: b for b in plan.get("warmup_blocks", []) + plan["blocks"]}
        s = journal_state(j, blocks)
        res.update(journal_records=len(j.records), torn_tail=j.torn_tail, finalized=s["finalized"],
                   blocks_complete=len(s["complete"]), blocks_total=len(blocks),
                   measured_runs_complete=sum(len(plan_b["order"]) for bid, plan_b in blocks.items()
                                              if bid in s["complete"] and not bid.startswith("warmup")),
                   warmup_runs_complete=sum(3 for bid in s["complete"] if bid.startswith("warmup")),
                   partial_blocks=sorted({k[0] for k in s["partial"]}))
    except (OSError, StateError, KeyError, json.JSONDecodeError) as exc:
        res["journal_error"] = str(exc)
    if res.get("finalized"):
        res["state"] = "completed"
    elif alive:
        res["state"] = "running"
    elif st.get("state") == "failed":
        res["state"] = "failed"
    elif st or (out / JOURNAL).exists():
        res["state"] = "interrupted (process not alive, experiment not finalized: use --resume)"
    else:
        res["state"] = "not started"
    return res


class StatusWriter:
    def __init__(self, out: Path, total_blocks: int) -> None:
        self.out, self.total = out, total_blocks
        self.pid, self.ticks = os.getpid(), _pid_start_ticks(os.getpid())
        self.started = _now()

    def __call__(self, state: str, **kw) -> None:
        atomic_write_text(self.out / STATUS, json.dumps({
            "pid": self.pid, "pid_start_ticks": self.ticks, "host": platform.node(), "session_started_at": self.started,
            "updated_at": _now(), "state": state, "blocks_total": self.total, **kw}, indent=1))


# =========================================================================== orchestration
def warmup_blocks(warmup_ks: list[int], seed: int) -> list[dict[str, Any]]:
    return [{"block_id": f"warmup-{i}-k{k:02d}", "repetition": -1, "consumers": k,
             "order": list(random.Random(seed - 1 - i).choice(ORDERS)), "sequence": -1 - i}
            for i, k in enumerate(warmup_ks)]


def build_meta(params: dict, args) -> dict[str, Any]:
    return {"environment": environment(), "parameters": params, "thresholds": THRESHOLDS,
            "definitions": DEFINITIONS, "rss_limitations": RSS_LIMITATIONS,
            "calibration_workload": {"description": "fresh subprocess: CRC32 over a fixed 256 KiB buffer + ProcessCollector "
                                                    "procfs snapshots; user/sys/wall/segment timings/PSI recorded",
                                     "cpu_iterations": CALIBRATION_CPU_ITERATIONS, "snapshots": CALIBRATION_SNAPSHOTS,
                                     "target_duration_s": 0.5},
            "psi_policy": PSI_DECISION,
            "bootstrap_policy": BOOTSTRAP_METHOD,
            "measurement_window": {"policy": "fixed number of poll cycles per run, identical for all approaches, derived "
                                             "from the schedule only",
                                   "cycles": planned_window_cycles(args.actions, args.action_dt, args.lifetime, args.interval),
                                   "drain_cycles_required": DRAIN_CYCLES, "generator_margin_s": GENERATOR_MARGIN_S,
                                   "invalid_if": "generator not finished with >= DRAIN_CYCLES cycles remaining"},
            "changes_from_phase_2c": [
                "calibration workload 400 -> 10,000 CRC iterations (~41 ms -> ~0.5 s); segment timings added",
                "PSI removed as a flagging signal (diagnostic only); whole-block PSI recorded per block",
                "bootstrap interval reported only when n >= 8; otherwise 'not meaningful'",
                "measurement window: fixed cycle count instead of 'generator done + drain seconds'",
                "pilot outputs written to a new timestamped directory",
                "Phase 2 final: generator margin 0.5 s -> 1.5 s (window 42 -> 46 cycles at default parameters; "
                "identical across approaches; workload unchanged); completion margin recorded per run",
                "Phase 2F: crash-safe journal (journal.jsonl), atomic output writes, --resume with block-level "
                "recovery policy, detached execution (--detach) and status probe (--status); measurement unchanged",
            ],
            "flag_policy": "flags identify environmental anomalies only; no measurement is adjusted; flagged blocks stay "
                           "in the primary analysis; a sensitivity analysis excludes them",
            "invalid_policy": "a block with any invalid run is excluded from paired analysis and listed; no retries",
            "extension_rule": f"recommend +10 repetitions if > {THRESHOLDS['extension_flagged_block_fraction']:.0%} of "
                              "blocks are flagged (decision on environment quality only, never on outcomes)",
            "workload": "original bench_collection.py generator (deterministic schedule), unmodified",
            "processcollector_duplicate_classification": classify_process_events.__doc__,
            "zombie_window_slack_ms": {"before_expected_exit": ZOMBIE_SLACK_BEFORE_NS / 1e6,
                                       "after_reap": ZOMBIE_SLACK_AFTER_NS / 1e6},
            "recovery_policy": RECOVERY_POLICY}


def finalize(out: Path, j: Journal, state: dict, warm: list[dict], plan: list[dict], meta: dict, seed: int,
             log) -> int:
    """Derive every analysis output from the journal (complete attempts only) and write each atomically."""
    runs: list[dict] = []
    cal_records: list[dict] = []
    for block in warm + plan:
        bid = block["block_id"]
        att = state["complete"][bid]
        key = (bid, att)
        runs.extend(state["runs"][key][p] for p in sorted(state["runs"][key]))
        d = state["done"][key]
        cal_records.append({"block_id": bid, "warmup": bid.startswith("warmup"), "attempt": att,
                            "pre": state["pre"][key]["pre"], "post": d["post"], "psi_block": d["psi_block"]})
    abandoned = [{**r, "abandoned": True} for key, rs in sorted(state["runs"].items())
                 if state["complete"].get(key[0]) != key[1] for r in rs.values()]
    measured_cal = [c for c in cal_records if not c["warmup"]]
    flags = flag_blocks(measured_cal)
    flags["warmup_blocks_not_flagged"] = [c["block_id"] for c in cal_records if c["warmup"]]
    paired = paired_analysis(runs, flags, boot_seed=seed + 1)
    paired["order_effects"] = order_effects(runs)
    paired["absolute_differences_emphasis"] = ("At low k absolute CPU differences are small; read differences "
                                               "alongside ratios.")
    agg = aggregate(runs)
    dups = {"per_run": [{"block_id": r.get("block_id"), "approach": r["approach"], "consumers": r["consumers"],
                         "warmup": r.get("warmup"), "collector_sets": r.get("collector_sets"),
                         "collector_level_duplicates": r.get("collector_level_duplicates"),
                         "collector_level_duplicates_per_set": r.get("collector_level_duplicates_per_set"),
                         "consumer_delivered_duplicates": r.get("consumer_delivered_duplicates"),
                         "classification": r.get("duplicate_classification"),
                         "details": r.get("duplicate_classification_details")} for r in runs if r.get("valid")],
            "note": "zombie_confirmed = procfs state 'Z' observed in the same poll (observation); "
                    "zombie_window_consistent = poll time between expected exit and reap (inference from timing)."}
    outputs = [("raw_runs.json", json.dumps(runs, indent=1)), ("calibration.json", json.dumps(cal_records, indent=1)),
               ("flags.json", json.dumps(flags, indent=2)), ("aggregated.json", json.dumps(agg, indent=1)),
               ("aggregated.csv", csv_text(agg)), ("paired.json", json.dumps(paired, indent=1)),
               ("paired.csv", csv_text(paired_rows(paired))), ("duplicates.json", json.dumps(dups, indent=1)),
               ("abandoned_runs.json", json.dumps({"policy": RECOVERY_POLICY, "runs": abandoned}, indent=1))]
    for name, text in outputs:
        _hook("aggregation_write", name=name)
        atomic_write_text(out / name, text)
    meta["finished_at"] = _now()
    meta["invalid_runs"] = sum(1 for r in runs if not r.get("valid"))
    meta["abandoned_runs"] = len(abandoned)
    atomic_write_text(out / "metadata.json", json.dumps(meta, indent=2))
    j.append("finalized", {"raw_runs_sha256": _sha(runs), "runs": len(runs), "abandoned_runs": len(abandoned)})
    log(f"done: {len(runs)} runs ({sum(1 for r in runs if r.get('warmup'))} warm-up), invalid {meta['invalid_runs']}, "
        f"abandoned (partial-block) runs {len(abandoned)}, flagged blocks {len(paired['flagged_blocks'])}/{len(plan)}, "
        f"extension recommended: {paired['extension_recommended']}")
    return 1 if meta["invalid_runs"] else 0


def run_experiment(out: Path, consumers: list[int], repetitions: int, seed: int, balanced: bool, args, log: Logger,
                   warmup_ks: list[int], resume: bool = False, allow_code_change: bool = False) -> int:
    plan = make_plan(consumers, repetitions, seed, balanced)
    if balanced:
        problems = check_plan_balance(plan, repetitions)
        if problems:
            raise BenchmarkError(f"plan not balanced: {problems}")
    warm = warmup_blocks(warmup_ks, seed)
    params = {"consumers": consumers, "repetitions": repetitions, "seed": seed, "balanced_orders": balanced,
              "actions": args.actions, "action_dt": args.action_dt, "lifetime": args.lifetime,
              "interval": args.interval, "in_run_warmup_s": args.warmup, "warmup_blocks_k": warmup_ks,
              "bootstrap": {"resamples": 10_000, "seed": seed + 1}}
    meta = build_meta(params, args)
    fingerprint = _sha({"parameters": params, "thresholds": THRESHOLDS, "window": meta["measurement_window"],
                        "calibration": meta["calibration_workload"], "plan": plan, "warmup_blocks": warm})
    code_sha = harness_sha256()
    jpath = out / JOURNAL
    blocks = {b["block_id"]: b for b in warm + plan}
    status = StatusWriter(out, len(blocks))
    if not resume:
        if jpath.exists() or (out / "metadata.json").exists():
            raise StateError(f"{out} already holds an experiment; use --resume (never overwritten)")
        meta.update(started_at=_now(), config_fingerprint=fingerprint, harness_sha256=code_sha, resumes=[])
        atomic_write_text(out / "metadata.json", json.dumps(meta, indent=2))
        atomic_write_text(out / "plan.json", json.dumps({"seed": seed, "warmup_blocks_k": warmup_ks,
                                                         "warmup_blocks": warm, "blocks": plan}, indent=2))
        j = Journal(jpath)
        j.append("experiment", {"config_fingerprint": fingerprint, "harness_sha256": code_sha, "seed": seed,
                                "blocks": [b["block_id"] for b in warm + plan]})
        j.append("session", {"event": "start", "pid": os.getpid(), "host": platform.node()})
        log(f"plan written: {len(plan)} blocks, seed {seed}, balanced={balanced}")
    else:
        if not jpath.exists():
            raise StateError(f"{out} has no {JOURNAL}; nothing to resume")
        j = Journal.load(jpath)
        old_meta = json.loads((out / "metadata.json").read_text())
        old_plan = json.loads((out / "plan.json").read_text())
        hdr = j.records[0]["body"] if j.records and j.records[0]["type"] == "experiment" else None
        if hdr is None:
            raise StateError("journal does not start with an experiment header")
        if not (hdr["config_fingerprint"] == old_meta.get("config_fingerprint") == fingerprint):
            raise StateError("experiment configuration/plan mismatch: stored fingerprint "
                             f"{hdr['config_fingerprint'][:16]} vs current {fingerprint[:16]}; refusing to resume")
        if old_plan.get("blocks") != plan or old_plan.get("warmup_blocks") != warm or old_plan.get("seed") != seed:
            raise StateError("plan.json does not match the regenerated plan; refusing to resume")
        code_changed = hdr["harness_sha256"] != code_sha
        if code_changed and not allow_code_change:
            raise StateError("harness code changed since the experiment started; refusing to resume "
                             "(--allow-code-change overrides and is recorded)")
        st0 = journal_state(j, blocks)
        if st0["finalized"]:
            raise StateError("experiment already finalized; nothing to resume")
        torn = j.repair_torn_tail()
        abandoned = sorted({f"{k[0]}#attempt{k[1]}" for k in st0["partial"]} |
                           {f"{k[0]}#attempt{k[1]} (pre-calibration only)" for k in st0["partial_pre_only"]})
        entry = {"resumed_at": _now(), "pid": os.getpid(), "host": platform.node(),
                 "blocks_complete_before": len(st0["complete"]), "blocks_total": len(blocks),
                 "incomplete_attempts_abandoned": abandoned, "torn_journal_tail_truncated": torn,
                 "harness_code_changed": code_changed, "harness_sha256": code_sha}
        meta = old_meta
        meta.setdefault("resumes", []).append(entry)
        meta.pop("finished_at", None)
        atomic_write_text(out / "metadata.json", json.dumps(meta, indent=2))
        j.append("session", {"event": "resume", **entry})
        log(f"RESUME: {len(st0['complete'])}/{len(blocks)} blocks complete; abandoned incomplete attempts: "
            f"{abandoned or 'none'}; torn tail: {torn or 'none'}; code changed: {code_changed}")

    state = journal_state(j, blocks)

    def counts(s):
        return {"blocks_complete": len(s["complete"]),
                "measured_runs_complete": sum(3 for b in s["complete"] if not b.startswith("warmup")),
                "warmup_runs_complete": sum(3 for b in s["complete"] if b.startswith("warmup"))}
    status("running", phase="starting", **counts(state))
    sleeper = out / "snb_proc"
    orig.build_sleeper(sleeper)

    def run_block(block: dict, attempt: int) -> None:
        bid, warmup = block["block_id"], block["block_id"].startswith("warmup")
        _hook("calibration_pre", block_id=bid)
        pre = calibrate_subprocess()
        j.append("cal_pre", {"block_id": bid, "attempt": attempt, "pre": pre})
        block_runs = []
        for pos, approach in enumerate(block["order"], start=1):
            _hook("before_run", block_id=bid, position=pos)
            spec = {"approach": approach, "consumers": block["consumers"], "sleeper": str(sleeper),
                    "actions": args.actions, "interval": args.interval, "action_dt": args.action_dt,
                    "lifetime": args.lifetime, "warmup_s": args.warmup, "block_id": bid,
                    "position": pos, "repetition": block["repetition"], "sequence": block["sequence"], "warmup": warmup}
            res = run_worker(spec, args.timeout)
            _hook("after_run_before_persist", block_id=bid, position=pos)
            j.append("run", {"block_id": bid, "attempt": attempt, "result": res})
            _hook("after_persist", block_id=bid, position=pos)
            block_runs.append(res)
            log(f"{'WARMUP ' if warmup else ''}{bid} pos{pos} {approach:<13} "
                + (f"ok  cpu {res['monitor_cpu_s']:.3f}s (u {res['monitor_user_s']:.3f} s {res['monitor_sys_s']:.3f}) "
                   f"act {res['activity_cpu_s']:.3f}s cycles {res['cycles']} overruns {res['overruns']}"
                   if res.get("valid") else "INVALID " + "; ".join(res.get("problems", []))))
            status("running", phase=f"{bid} pos{pos} done", **counts(state))
            _hook("between_approaches", block_id=bid, position=pos)
        _hook("calibration_post", block_id=bid)
        post = calibrate_subprocess()
        ok_runs = [r for r in block_runs if r.get("valid")]
        psi_us = [r.get("psi_window_delta_us") for r in ok_runs]
        psi_block = (sum(psi_us) / 1e6 / sum(r["window_s"] for r in ok_runs)) \
            if ok_runs and all(v is not None for v in psi_us) else None
        j.append("block_done", {"block_id": bid, "attempt": attempt, "post": post, "psi_block": psi_block})
        fmt = lambda c: f"cpu {c['cpu_s']:.3f} wall {c['wall_s']:.3f}" if c.get("ok") else "FAILED"  # noqa: E731
        log(f"  calibration pre [{fmt(pre)}] post [{fmt(post)}]")

    try:
        for block in warm + plan:
            if block["block_id"] in state["complete"]:
                continue
            run_block(block, state["next_attempt"].get(block["block_id"], 0))
            state = journal_state(j, blocks)
            status("running", phase=f"{block['block_id']} complete", **counts(state))
        status("running", phase="aggregating", **counts(state))
        rc = finalize(out, j, state, warm, plan, meta, seed, log)
    except BenchmarkError as exc:
        status("failed", phase="error", error=str(exc), **counts(state))
        raise
    sleeper.unlink(missing_ok=True)
    sleeper.with_suffix(".c").unlink(missing_ok=True)
    status("completed", phase="finalized", exit_code=rc, **counts(state))
    return rc


def detach(argv: list[str], out: Path) -> int:
    """Re-launch this command as a new session leader (setsid), stdin from /dev/null, stdout/stderr appended to
    <out>/stdout.log, not waited for. Survival of the WSL VM itself is a separate concern (see TESTING notes)."""
    out.mkdir(parents=True, exist_ok=True)
    child = [a for a in argv if a != "--detach"]
    if "--out" in child:
        i = child.index("--out")
        del child[i:i + 2]
    child += ["--out", str(out), "--exact-out"]
    with open(out / STDOUT_LOG, "ab") as fh:
        p = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), *child], stdin=subprocess.DEVNULL,
                             stdout=fh, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
                             cwd=str(ROOT))
    print(json.dumps({"detached_pid": p.pid, "out": str(out), "monitor": f"--status {out}"}))
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--consumers", type=int, nargs="+", default=[1, 2, 4, 8, 16])
    p.add_argument("--repetitions", type=int, default=10)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--actions", type=int, default=160)
    p.add_argument("--action-dt", type=float, default=0.05)
    p.add_argument("--lifetime", type=float, default=0.6)
    p.add_argument("--interval", type=float, default=0.25)
    p.add_argument("--warmup", type=float, default=0.5, help="in-run warm-up seconds")
    p.add_argument("--warmup-blocks", type=int, nargs="*", default=[1, 16], help="k values of unmeasured warm-up blocks")
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument("--out", default=None)
    p.add_argument("--pilot", action="store_true", help="pilot: 2 blocks at k=1 and 2 at k=16 into <out>/pilot-<ts>/")
    p.add_argument("--resume", action="store_true", help="resume the interrupted experiment in --out (parameters "
                                                         "are taken from its metadata.json)")
    p.add_argument("--allow-code-change", action="store_true", help="with --resume: accept a changed harness file "
                                                                    "(recorded in metadata)")
    p.add_argument("--detach", action="store_true", help="run as a detached session leader; output to stdout.log")
    p.add_argument("--status", metavar="DIR", help="print the status of an experiment directory and exit "
                                                   "(exit 0 completed, 3 running, 4 interrupted/failed, 5 not started)")
    p.add_argument("--exact-out", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--worker", help=argparse.SUPPRESS)
    p.add_argument("--calibrate", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args(raw_argv)

    if args.calibrate:
        print(json.dumps(run_calibration_workload()))
        return 0
    if args.worker:
        spec = json.loads(args.worker)
        try:
            res = measure(spec["approach"], spec["consumers"], spec["sleeper"], spec["actions"], spec["interval"],
                          spec["action_dt"], spec["lifetime"], spec["warmup_s"])
        except (BenchmarkError, orig.BenchmarkError) as exc:
            res = {**spec, "valid": False, "problems": [str(exc)]}
        print(json.dumps(res))
        return 0
    if args.status:
        st = experiment_status(Path(args.status))
        print(json.dumps(st, indent=1))
        return {"completed": 0, "running": 3, "not started": 5}.get(st["state"], 4)
    if not sys.platform.startswith("linux"):
        print("error: requires Linux (run inside WSL)", file=sys.stderr)
        return 2
    if args.resume:
        if not args.out:
            print("error: --resume requires --out <experiment dir>", file=sys.stderr)
            return 2
        out = Path(args.out)
        try:
            prm = json.loads((out / "metadata.json").read_text())["parameters"]
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            print(f"error: cannot read {out / 'metadata.json'}: {exc}", file=sys.stderr)
            return 2
        if args.detach:
            return detach(raw_argv, out)
        for name in ("actions", "action_dt", "lifetime", "interval"):
            setattr(args, name, prm[name])
        args.warmup = prm["in_run_warmup_s"]
        log = Logger(out / "run.log")
        try:
            return run_experiment(out, prm["consumers"], prm["repetitions"], prm["seed"], prm["balanced_orders"], args,
                                  log, prm["warmup_blocks_k"], resume=True, allow_code_change=args.allow_code_change)
        except BenchmarkError as exc:
            log(f"ERROR: {exc}")
            return 1
    try:
        for k in args.consumers:
            orig.validate_params(k, args.actions, args.interval, args.action_dt, lifetime=args.lifetime)
        if args.repetitions < 1:
            raise BenchmarkError("repetitions must be >= 1")
    except (BenchmarkError, orig.BenchmarkError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    base = Path(args.out) if args.out else ROOT / "benchmark-results" / (
        f"reference-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}-collection-paired")
    if args.pilot:
        # Phase 2D: every pilot gets its own timestamped directory; earlier pilots (e.g. pilot/) are never touched
        out = base if args.exact_out else base / ("pilot-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        consumers, reps, balanced = [1, 16], 2, False
    else:
        out, consumers, reps, balanced = base, args.consumers, args.repetitions, True
    if out.exists() and any(f.is_file() and f.name != STDOUT_LOG for f in out.iterdir()):
        print(f"error: {out} already contains results; refusing to overwrite (use --resume to continue an "
              "interrupted experiment)", file=sys.stderr)
        return 2
    if args.detach:
        return detach(raw_argv, out)
    out.mkdir(parents=True, exist_ok=True)
    log = Logger(out / "run.log")
    try:
        return run_experiment(out, consumers, reps, args.seed, balanced, args, log, args.warmup_blocks)
    except BenchmarkError as exc:
        log(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
