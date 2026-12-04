"""Comparative evaluation: independent event pipelines vs Sentinel's shared USEF.

Research question: does a shared event-processing architecture reduce resource consumption and
processing overhead compared with multiple independent event-processing pipelines handling the
same endpoint-security events?  See docs/USEF_PERFORMANCE_EVALUATION.md for the full design.

Approaches (identical input, identical consumer work, identical consumer counts):
  independent   A: each of k pipelines owns a Normalizer, builds its OWN SecurityEvent per raw
                   observation and calls its consumer directly (k constructions per logical event).
  usef          B: one Normalizer builds each event once; the real sentinel.fabric.EventFabric
                   distributes it to k subscribers (1 construction per logical event).
  shared-direct C: reference only - build once, call the k consumers in a plain loop (no fabric).
                   Isolates effects: A - C ~ duplicated construction, B - C ~ fabric distribution.

Scope: this measures the event-processing architecture (translation + validation + distribution +
consumer work). Collection cost (procfs/inotify polling) is excluded from every approach; independent
real-world agents would additionally duplicate collection, which is NOT measured here.

Each run executes in its own subprocess (clean CPU time and peak RSS per run).

    python scripts/bench_comparative.py                      # full experiment (see defaults)
    python scripts/bench_comparative.py --events 10000 --consumers 1 4 --repetitions 3 --out /tmp/x
"""
from __future__ import annotations

import argparse
import csv
import gc
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
import zlib
from array import array
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinel.collectors.base import RawObservation  # noqa: E402
from sentinel.fabric import EventFabric  # noqa: E402
from sentinel.normalize import Normalizer  # noqa: E402
from sentinel.schema import SecurityEvent  # noqa: E402

APPROACHES = ("independent", "usef", "shared-direct")
PRIMARY = ("independent", "usef")
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
ONE_US = timedelta(microseconds=1)
MAX_CONSUMERS = 256
MAX_EVENTS = 5_000_000
WATCHED_NAMES = frozenset({"sh", "bash", "python3", "nc", "curl", "nginx"})


class BenchmarkError(RuntimeError):
    """Raised when a run is invalid (bad parameters, delivery invariant violated, worker failure)."""


# --------------------------------------------------------------------------- input
def generate_observations(n: int, seed: int = 1337) -> list[RawObservation]:
    """Deterministic synthetic collector output (same shape the real collectors emit).

    Logical event index i is encoded in the timestamp (T0 + i microseconds) so every approach can
    identify the logical event independently of the per-construction random event_id.
    """
    rng = random.Random(seed)
    names = ["bash", "python3", "curl", "ls", "git", "sshd", "nginx", "sh", "cron", "vim"]
    out: list[RawObservation] = []
    for i in range(n):
        ts = T0 + i * ONE_US
        r = rng.random()
        if r < 0.5:
            pid = 1000 + rng.randrange(30_000)
            name = rng.choice(names)
            data = {"pid": pid, "ppid": rng.randrange(1, 999), "name": name, "starttime": rng.randrange(10**7),
                    "start_time": None, "ruid": 1000, "euid": 1000, "rgid": 1000, "egid": 1000,
                    "cmdline": f"{name} --opt {rng.randrange(100)}", "exe": f"/usr/bin/{name}", "state": "S",
                    "self": False}
            out.append(RawObservation("proc.exec", data, ts, "process"))
        elif r < 0.8:
            kind = rng.choice(["created", "modified", "deleted", "renamed_to", "attrib"])
            data = {"path": f"/data/dir{rng.randrange(20)}/file{rng.randrange(5000)}.txt", "kind": kind,
                    "is_dir": False, "mask": 2, "watch_root": "/data", "attribution": "none"}
            out.append(RawObservation("fs.event", data, ts, "file"))
        else:
            data = {"proto": "tcp", "local_ip": "10.0.0.5", "local_port": 30_000 + rng.randrange(30_000),
                    "remote_ip": f"203.0.113.{rng.randrange(1, 255)}", "remote_port": rng.choice([80, 443, 4444]),
                    "state": "ESTABLISHED", "uid": 1000, "inode": rng.randrange(10**7),
                    "pid": 1000 + rng.randrange(30_000), "process_name": rng.choice(names), "direction": "outbound",
                    "remote_scope": "public", "attribution": "fd_inode", "baseline": False}
            out.append(RawObservation("sock.connect", data, ts, "network"))
    return out


# --------------------------------------------------------------------------- consumer work
class Consumer:
    """Identical, deterministic consumer work used by every approach.

    Per delivery: logical-index decode, delivery accounting, per-type counting, a CRC over the
    event content folded into an order-independent digest, a name-watch check, and (for every
    sample_every-th logical event) a latency sample. All buffers are preallocated before measurement.
    """
    __slots__ = ("name", "counts", "by_type", "digest", "hits", "arrival", "lat", "sample_every")

    def __init__(self, name: str, n: int, arrival: array, sample_every: int) -> None:
        self.name = name
        self.counts = bytearray(n)
        self.by_type: dict[str, int] = {}
        self.digest = 0
        self.hits = 0
        self.arrival = arrival
        self.sample_every = sample_every
        self.lat = array("q", [-1]) * ((n + sample_every - 1) // sample_every)

    def handle(self, ev: SecurityEvent) -> None:
        idx = (ev.timestamp - T0) // ONE_US
        c = self.counts[idx]
        if c < 255:
            self.counts[idx] = c + 1
        key = ev.event_type.value
        self.by_type[key] = self.by_type.get(key, 0) + 1
        crc = zlib.crc32(f"{key}|{ev.pid}|{ev.uid}|{ev.process_name}|{ev.target}".encode())
        self.digest = (self.digest + crc) & 0xFFFFFFFFFFFFFFFF
        if ev.process_name in WATCHED_NAMES:
            self.hits += 1
        if idx % self.sample_every == 0:
            self.lat[idx // self.sample_every] = time.perf_counter_ns() - self.arrival[idx]


def delivery_report(consumers: list[Consumer], n: int, failed: int) -> dict[str, int]:
    """Exact accounting: expected = n * k; per (event, consumer) a delivery count of 0 is missing,
    >1 is duplicate (extra deliveries counted)."""
    expected = n * len(consumers)
    actual = missing = duplicate = 0
    for c in consumers:
        counts = c.counts
        zeros = counts.count(0)
        missing += zeros
        total = sum(counts)
        actual += total
        duplicate += total - (n - zeros)
    return {"expected": expected, "actual": actual, "missing": missing, "duplicate": duplicate, "failed": failed}


# --------------------------------------------------------------------------- approaches
def _batches(obs: list[RawObservation], size: int):
    for start in range(0, len(obs), size):
        yield start, obs[start : start + size]


def run_independent(obs, consumers, arrival, batch_size, clock=time.perf_counter_ns) -> dict[str, int]:
    pipelines = [(Normalizer(), c) for c in consumers]
    failed = 0
    for start, batch in _batches(obs, batch_size):
        t = clock()
        for i in range(start, start + len(batch)):
            arrival[i] = t
        for norm, consumer in pipelines:  # each pipeline handles the batch with its own translation
            for o in batch:
                ev = norm.translate(o)
                if ev is None:
                    failed += 1
                    continue
                try:
                    consumer.handle(ev)
                except Exception:
                    failed += 1
    return {"failed": failed, "translation_failures": sum(n.failed + n.unknown for n, _ in pipelines),
            "constructions": sum(n.translated for n, _ in pipelines), "dropped": 0}


def run_usef(obs, consumers, arrival, batch_size, clock=time.perf_counter_ns) -> dict[str, int]:
    fabric = EventFabric(max_buffer=batch_size + 1, quarantine_after=0)  # sized so nothing is shed
    for c in consumers:
        fabric.subscribe(c.name, c.handle)
    norm = Normalizer()
    for start, batch in _batches(obs, batch_size):
        t = clock()
        for i in range(start, start + len(batch)):
            arrival[i] = t
        fabric.publish_many(norm.translate_many(batch))
        fabric.dispatch()
    subs = fabric.snapshot()["subscribers"]
    failed = sum(s["errors"] for s in subs)
    return {"failed": failed, "translation_failures": norm.failed + norm.unknown, "constructions": norm.translated,
            "dropped": fabric.stats.dropped, "fabric_pending": fabric.pending,
            "fabric_published": fabric.stats.published, "fabric_dispatched": fabric.stats.dispatched}


def run_shared_direct(obs, consumers, arrival, batch_size, clock=time.perf_counter_ns) -> dict[str, int]:
    norm = Normalizer()
    failed = 0
    for start, batch in _batches(obs, batch_size):
        t = clock()
        for i in range(start, start + len(batch)):
            arrival[i] = t
        events = norm.translate_many(batch)
        for consumer in consumers:
            for ev in events:
                try:
                    consumer.handle(ev)
                except Exception:
                    failed += 1
    return {"failed": failed, "translation_failures": norm.failed + norm.unknown, "constructions": norm.translated,
            "dropped": 0}


RUNNERS: dict[str, Callable[..., dict[str, int]]] = {
    "independent": run_independent, "usef": run_usef, "shared-direct": run_shared_direct}


# --------------------------------------------------------------------------- measurement helpers
def _proc_status_kb(field: str) -> int | None:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith(field + ":"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return float("nan")
    k = (len(sorted_vals) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def latency_stats(consumers: list[Consumer]) -> dict[str, float]:
    vals = sorted(v / 1000 for c in consumers for v in c.lat if v >= 0)  # ns -> microseconds
    if not vals:
        return {"samples": 0}
    return {"samples": len(vals), "mean_us": statistics.fmean(vals), "p50_us": percentile(vals, 50),
            "p95_us": percentile(vals, 95), "p99_us": percentile(vals, 99), "max_us": vals[-1]}


def validate_params(events: int, consumers: int, batch_size: int, repetitions: int = 1,
                    approach: str | None = None, sample_every: int = 10) -> None:
    if not isinstance(events, int) or not 1 <= events <= MAX_EVENTS:
        raise BenchmarkError(f"events must be an integer in [1, {MAX_EVENTS}], got {events!r}")
    if not isinstance(consumers, int) or not 1 <= consumers <= MAX_CONSUMERS:
        raise BenchmarkError(f"consumers must be an integer in [1, {MAX_CONSUMERS}], got {consumers!r}")
    if not isinstance(batch_size, int) or not 1 <= batch_size <= events:
        raise BenchmarkError(f"batch_size must be an integer in [1, events], got {batch_size!r}")
    if not isinstance(repetitions, int) or repetitions < 1:
        raise BenchmarkError(f"repetitions must be >= 1, got {repetitions!r}")
    if not isinstance(sample_every, int) or sample_every < 1:
        raise BenchmarkError(f"sample_every must be >= 1, got {sample_every!r}")
    if approach is not None and approach not in APPROACHES:
        raise BenchmarkError(f"unknown approach {approach!r}; expected one of {APPROACHES}")


# --------------------------------------------------------------------------- single measured run
def measure(approach: str, events: int, consumers: int, batch_size: int = 1, seed: int = 1337,
            sample_every: int = 10, warmup_events: int = 2000,
            consumer_factory: Callable[[str, int, array, int], Consumer] = Consumer) -> dict[str, Any]:
    """One measured run in the current process. Returns metrics; raises BenchmarkError on invalid runs."""
    validate_params(events, consumers, batch_size, approach=approach, sample_every=sample_every)
    runner = RUNNERS[approach]
    # warm-up (same approach, separate buffers): imports, pydantic validators, code paths
    w = min(warmup_events, events)
    if w:
        w_obs = generate_observations(w, seed + 1)
        w_arr = array("q", [0]) * w
        runner(w_obs, [Consumer(f"w{i}", w, w_arr, sample_every) for i in range(consumers)], w_arr, min(batch_size, w))
    # setup (not measured): input, preallocated accounting and latency buffers
    obs = generate_observations(events, seed)
    arrival = array("q", [0]) * events
    cons = [consumer_factory(f"c{i}", events, arrival, sample_every) for i in range(consumers)]
    gc.collect()
    rss_base = _proc_status_kb("VmRSS")
    cpu0, wall0 = time.process_time(), time.perf_counter()
    info = runner(obs, cons, arrival, batch_size)
    wall, cpu = time.perf_counter() - wall0, time.process_time() - cpu0
    rss_peak = _proc_status_kb("VmHWM")
    deliveries = delivery_report(cons, events, info["failed"])
    result = {
        "approach": approach, "events": events, "consumers": consumers, "batch_size": batch_size, "seed": seed,
        "wall_s": wall, "cpu_s": cpu, "cpu_utilization": cpu / wall if wall else None,
        "throughput_logical_eps": events / wall, "throughput_deliveries_ps": deliveries["actual"] / wall,
        "constructions": info["constructions"], "translation_failures": info["translation_failures"],
        "dropped": info["dropped"], "deliveries": deliveries, "latency": latency_stats(cons),
        "rss_baseline_kb": rss_base, "rss_peak_kb": rss_peak,
        "rss_peak_delta_kb": (rss_peak - rss_base) if (rss_peak is not None and rss_base is not None) else None,
        "digests": [c.digest for c in cons], "hits": [c.hits for c in cons],
        "fabric": {k: v for k, v in info.items() if k.startswith("fabric_")},
    }
    d = deliveries
    problems = []
    if d["missing"] or d["duplicate"] or d["failed"] or d["actual"] != d["expected"]:
        problems.append(f"delivery invariant violated: {d}")
    if info["dropped"]:
        problems.append(f"{info['dropped']} events dropped by the fabric")
    if info["translation_failures"]:
        problems.append(f"{info['translation_failures']} translation failures")
    result["valid"] = not problems
    result["problems"] = problems
    return result


# --------------------------------------------------------------------------- orchestration
def metadata(args: argparse.Namespace) -> dict[str, Any]:
    cpu_model = None
    try:
        cpu_model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                          if l.startswith("model name")), None)
    except OSError:
        pass
    kernel = platform.release()
    return {
        "started_at": datetime.now(timezone.utc).isoformat(), "python": sys.version, "implementation":
        platform.python_implementation(), "platform": platform.platform(), "kernel": kernel,
        "wsl": "microsoft" in kernel.lower(), "cpu_model": cpu_model, "cpu_count": os.cpu_count(),
        "parameters": {"events": args.events, "consumers": args.consumers, "repetitions": args.repetitions,
                       "batch_sizes": args.batch_sizes, "approaches": args.approaches, "seed": args.seed,
                       "sample_every": args.sample_every, "warmup_events": args.warmup_events},
        "methodology": "each run in a fresh subprocess; warm-up then gc.collect() before the measured section; "
                       "approaches interleaved (rotated) within each repetition; medians across repetitions",
    }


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
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        return {**spec, "valid": False, "problems": [f"unparseable worker output: {exc}"]}


def aggregate(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple, list[dict]] = {}
    for r in runs:
        groups.setdefault((r["approach"], r["events"], r["consumers"], r["batch_size"]), []).append(r)
    rows = []
    for (approach, events, consumers, batch), rs in sorted(groups.items(), key=lambda kv: (kv[0][3], kv[0][1], kv[0][2], kv[0][0])):
        ok = [r for r in rs if r.get("valid")]
        def med(f):
            vals = [f(r) for r in ok if f(r) is not None]
            return statistics.median(vals) if vals else None
        def rng(f):
            vals = [f(r) for r in ok if f(r) is not None]
            return [min(vals), max(vals)] if vals else None
        rows.append({
            "approach": approach, "events": events, "consumers": consumers, "batch_size": batch,
            "runs": len(rs), "valid_runs": len(ok),
            "wall_s": med(lambda r: r["wall_s"]), "wall_s_range": rng(lambda r: r["wall_s"]),
            "cpu_s": med(lambda r: r["cpu_s"]), "cpu_s_range": rng(lambda r: r["cpu_s"]),
            "throughput_logical_eps": med(lambda r: r["throughput_logical_eps"]),
            "throughput_logical_eps_range": rng(lambda r: r["throughput_logical_eps"]),
            "throughput_deliveries_ps": med(lambda r: r["throughput_deliveries_ps"]),
            "constructions": med(lambda r: r["constructions"]),
            "latency_p50_us": med(lambda r: r["latency"].get("p50_us")),
            "latency_mean_us": med(lambda r: r["latency"].get("mean_us")),
            "latency_p95_us": med(lambda r: r["latency"].get("p95_us")),
            "latency_p95_us_range": rng(lambda r: r["latency"].get("p95_us")),
            "latency_p99_us": med(lambda r: r["latency"].get("p99_us")),
            "latency_max_us": med(lambda r: r["latency"].get("max_us")),
            "rss_peak_delta_kb": med(lambda r: r["rss_peak_delta_kb"]),
            "rss_peak_delta_kb_range": rng(lambda r: r["rss_peak_delta_kb"]),
            "rss_peak_kb": med(lambda r: r["rss_peak_kb"]),
            "deliveries_expected": sum(r["deliveries"]["expected"] for r in ok),
            "deliveries_actual": sum(r["deliveries"]["actual"] for r in ok),
            "deliveries_missing": sum(r["deliveries"]["missing"] for r in ok),
            "deliveries_duplicate": sum(r["deliveries"]["duplicate"] for r in ok),
            "deliveries_failed": sum(r["deliveries"]["failed"] for r in ok),
            "invalid_runs": [p for r in rs if not r.get("valid") for p in r.get("problems", [])],
        })
    return rows


def comparisons(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ratios independent/usef (>1 means USEF used less / was faster) and the C-referenced decomposition."""
    idx = {(r["approach"], r["events"], r["consumers"], r["batch_size"]): r for r in rows}
    out = []
    for (approach, events, consumers, batch), a in idx.items():
        if approach != "independent":
            continue
        b, c = idx.get(("usef", events, consumers, batch)), idx.get(("shared-direct", events, consumers, batch))
        if not b or a["wall_s"] is None or b["wall_s"] is None:
            continue
        def ratio(x, y):
            return (x / y) if (x is not None and y) else None
        row = {"events": events, "consumers": consumers, "batch_size": batch,
               "wall_ratio_independent_over_usef": ratio(a["wall_s"], b["wall_s"]),
               "cpu_ratio_independent_over_usef": ratio(a["cpu_s"], b["cpu_s"]),
               "throughput_ratio_usef_over_independent": ratio(b["throughput_logical_eps"], a["throughput_logical_eps"]),
               "p95_ratio_independent_over_usef": ratio(a["latency_p95_us"], b["latency_p95_us"]),
               "rss_delta_kb_independent": a["rss_peak_delta_kb"], "rss_delta_kb_usef": b["rss_peak_delta_kb"]}
        if c and c["wall_s"] is not None:
            row["duplicated_construction_s"] = a["wall_s"] - c["wall_s"]   # A - C
            row["fabric_distribution_overhead_s"] = b["wall_s"] - c["wall_s"]  # B - C
        out.append(row)
    return sorted(out, key=lambda r: (r["batch_size"], r["events"], r["consumers"]))


def write_outputs(out_dir: Path, meta: dict, runs: list[dict], rows: list[dict], comps: list[dict]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2))
    (out_dir / "raw_runs.json").write_text(json.dumps(runs, indent=1))
    (out_dir / "aggregated.json").write_text(json.dumps(rows, indent=2))
    (out_dir / "comparisons.json").write_text(json.dumps(comps, indent=2))
    flat = [{k: v for k, v in r.items() if not isinstance(v, list)} for r in rows]
    with open(out_dir / "aggregated.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(flat[0].keys()))
        w.writeheader()
        w.writerows(flat)
    with open(out_dir / "comparisons.csv", "w", newline="") as fh:
        if comps:
            keys = sorted({k for c in comps for k in c})
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(comps)


def print_summary(rows: list[dict], comps: list[dict]) -> None:
    def f(x, fmt="{:,.0f}"):
        return "-" if x is None else fmt.format(x)
    print("\n== Medians per configuration (valid runs only)")
    print(f"{'batch':>5} {'events':>7} {'k':>3} {'approach':<14} {'logical ev/s':>13} {'wall s':>8} {'cpu s':>8} "
          f"{'p50 us':>9} {'p95 us':>9} {'p99 us':>10} {'rssΔ KB':>9} {'valid':>6}")
    for r in rows:
        print(f"{r['batch_size']:>5} {r['events']:>7} {r['consumers']:>3} {r['approach']:<14} "
              f"{f(r['throughput_logical_eps']):>13} {f(r['wall_s'], '{:.3f}'):>8} {f(r['cpu_s'], '{:.3f}'):>8} "
              f"{f(r['latency_p50_us'], '{:.1f}'):>9} {f(r['latency_p95_us'], '{:.1f}'):>9} "
              f"{f(r['latency_p99_us'], '{:.1f}'):>10} {f(r['rss_peak_delta_kb']):>9} {r['valid_runs']}/{r['runs']:<4}")
    print("\n== independent vs usef (ratios > 1.0 favour USEF)")
    print(f"{'batch':>5} {'events':>7} {'k':>3} {'wall A/B':>9} {'cpu A/B':>8} {'p95 A/B':>8} {'A-C s':>8} {'B-C s':>8}")
    for c in comps:
        print(f"{c['batch_size']:>5} {c['events']:>7} {c['consumers']:>3} "
              f"{f(c['wall_ratio_independent_over_usef'], '{:.2f}'):>9} {f(c['cpu_ratio_independent_over_usef'], '{:.2f}'):>8} "
              f"{f(c['p95_ratio_independent_over_usef'], '{:.2f}'):>8} {f(c.get('duplicated_construction_s'), '{:+.3f}'):>8} "
              f"{f(c.get('fabric_distribution_overhead_s'), '{:+.3f}'):>8}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--events", type=int, nargs="+", default=[10_000, 50_000, 100_000])
    p.add_argument("--consumers", type=int, nargs="+", default=[1, 2, 4, 8, 16])
    p.add_argument("--repetitions", type=int, default=5)
    p.add_argument("--batch-sizes", type=int, nargs="+", default=[1], help="1 = event-at-a-time streaming")
    p.add_argument("--approaches", nargs="+", default=list(APPROACHES), choices=APPROACHES)
    p.add_argument("--seed", type=int, default=1337)
    p.add_argument("--sample-every", type=int, default=10, help="latency sample stride (logical events)")
    p.add_argument("--warmup-events", type=int, default=2000)
    p.add_argument("--timeout", type=float, default=900, help="per-run timeout (s)")
    p.add_argument("--out", default=None, help="output directory (default benchmark-results/run-<utc timestamp>)")
    p.add_argument("--charts", action="store_true", help="also render SVG charts (scripts/bench_charts.py)")
    p.add_argument("--worker", help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    if args.worker:  # child process: one measured run, JSON on stdout
        spec = json.loads(args.worker)
        try:
            res = measure(spec["approach"], spec["events"], spec["consumers"], spec["batch_size"], spec["seed"],
                          spec["sample_every"], spec["warmup_events"])
        except BenchmarkError as exc:
            res = {**spec, "valid": False, "problems": [str(exc)]}
        res["repetition"] = spec.get("repetition")
        print(json.dumps(res))
        return 0

    try:
        for e in args.events:
            for k in args.consumers:
                for b in args.batch_sizes:
                    validate_params(e, k, b, args.repetitions, sample_every=args.sample_every)
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out) if args.out else ROOT / "benchmark-results" / ("run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    meta = metadata(args)
    runs: list[dict] = []
    total = len(args.events) * len(args.consumers) * len(args.batch_sizes) * args.repetitions * len(args.approaches)
    done = 0
    t_start = time.perf_counter()
    for rep in range(args.repetitions):
        for b in args.batch_sizes:
            for e in args.events:
                for k in args.consumers:
                    order = args.approaches[rep % len(args.approaches):] + args.approaches[:rep % len(args.approaches)]
                    for approach in order:  # rotated so no approach always runs first
                        spec = {"approach": approach, "events": e, "consumers": k, "batch_size": b, "seed": args.seed,
                                "sample_every": args.sample_every, "warmup_events": args.warmup_events,
                                "repetition": rep}
                        res = run_worker(spec, args.timeout)
                        runs.append(res)
                        done += 1
                        flag = "ok " if res.get("valid") else "BAD"
                        tp = res.get("throughput_logical_eps")
                        print(f"[{done:>4}/{total}] {flag} rep={rep} b={b} n={e} k={k:<2} {approach:<14} "
                              + (f"{tp:>10,.0f} logical ev/s" if tp else "; ".join(res.get("problems", []))), flush=True)
    meta["elapsed_s"] = time.perf_counter() - t_start
    rows = aggregate(runs)
    comps = comparisons(rows)
    bad = [r for r in runs if not r.get("valid")]
    meta["invalid_runs"] = len(bad)
    write_outputs(out_dir, meta, runs, rows, comps)
    print_summary(rows, comps)
    print(f"\nresults: {out_dir}  ({len(runs)} runs, {len(bad)} invalid, {meta['elapsed_s']:.0f}s)")
    if args.charts:
        from bench_charts import render_charts  # noqa: PLC0415 - optional
        for path in render_charts(out_dir):
            print(f"chart: {path}")
    if bad:
        print("ERROR: invalid runs present - see raw_runs.json 'problems'", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
