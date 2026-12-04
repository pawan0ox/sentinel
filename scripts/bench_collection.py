"""Collection-inclusive comparative evaluation: independent collectors vs shared collection (USEF).

Research question: does collecting operating-system events once and distributing them through a
shared architecture reduce resource consumption compared with multiple independent collectors
observing the same operating-system activity?

Approaches (same real OS activity, same consumer work, same consumer count k):
  independent    A: k independent pipelines, each with its OWN ProcessCollector, FileCollector and
                    NetworkCollector instances (own procfs scans, own inotify fd + watches, own
                    /proc/net + fd scans), own Normalizer, delivering to one consumer each.
  usef           B: ONE collector set; events normalized once; Sentinel's real EventFabric delivers
                    each poll cycle's events to k subscribers (mirrors SentinelRuntime.run_once).
  single-direct  C: ONE collector set; normalized once; plain loop to k consumers (no fabric).
                    Reference only: A - C ~ duplicated collection+normalization, B - C ~ fabric overhead.

Real activity comes from a separate generator process with a deterministic schedule (harmless:
copies of /bin/sleep in an isolated temp dir, file create/modify/delete in that temp dir, loopback
TCP connections). The generator records ground truth with CLOCK_MONOTONIC timestamps; an event
counts as observed only if a consumer actually received a matching event.

Scope limits: k independent "agents" run serially inside ONE monitor process (total work, not
multi-core parallelism). Kernel-side inotify fan-out is charged to the *writing* process, so it shows
up in the generator's CPU ("activity CPU"), not the monitor's. Linux only.

    python scripts/bench_collection.py                         # full experiment (defaults)
    python scripts/bench_collection.py --consumers 1 4 --repetitions 2 --actions 40 --out /tmp/x
"""
from __future__ import annotations

import argparse
import csv
import gc
import json
import os
import platform
import resource
import shutil
import socket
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
sys.path.insert(0, str(ROOT))

from sentinel.collectors import FileCollector, NetworkCollector, ProcessCollector  # noqa: E402
from sentinel.fabric import EventFabric  # noqa: E402
from sentinel.normalize import Normalizer  # noqa: E402
from sentinel.schema import EventType, SecurityEvent  # noqa: E402

APPROACHES = ("independent", "usef", "single-direct")
PROC_NAME = "snb_proc"  # copy of /bin/sleep; comm identifies benchmark processes unambiguously
ACTION_KINDS = ("long_proc", "short_proc", "file", "conn")
GT_CLASSES = ("exec_long", "exit_long", "exec_short", "exit_short", "file_created", "file_modified",
              "file_deleted", "conn")
MAX_CONSUMERS = 64


class BenchmarkError(RuntimeError):
    pass


# --------------------------------------------------------------------------- parameters
def validate_params(consumers: int, actions: int, interval: float, action_dt: float, repetitions: int = 1,
                    approach: str | None = None, lifetime: float = 0.6) -> None:
    if not isinstance(consumers, int) or not 1 <= consumers <= MAX_CONSUMERS:
        raise BenchmarkError(f"consumers must be an integer in [1, {MAX_CONSUMERS}], got {consumers!r}")
    if not isinstance(actions, int) or not 4 <= actions <= 10_000 or actions % 4:
        raise BenchmarkError(f"actions must be a multiple of 4 in [4, 10000], got {actions!r}")
    if not 0.01 <= interval <= 5:
        raise BenchmarkError(f"interval must be in [0.01, 5] s, got {interval!r}")
    if not 0.001 <= action_dt <= 5:
        raise BenchmarkError(f"action_dt must be in [0.001, 5] s, got {action_dt!r}")
    if not 0.05 <= lifetime <= 30:
        raise BenchmarkError(f"lifetime must be in [0.05, 30] s, got {lifetime!r}")
    if not isinstance(repetitions, int) or repetitions < 1:
        raise BenchmarkError(f"repetitions must be >= 1, got {repetitions!r}")
    if approach is not None and approach not in APPROACHES:
        raise BenchmarkError(f"unknown approach {approach!r}; expected one of {APPROACHES}")


def expected_ground_truth(actions: int) -> dict[str, int]:
    """Ground-truth event counts implied by the deterministic schedule (actions cycle through ACTION_KINDS)."""
    per = actions // 4
    return {"exec_long": per, "exit_long": per, "exec_short": per, "exit_short": per, "file_created": per,
            "file_modified": per, "file_deleted": per, "conn": per}


def schedule(actions: int) -> list[str]:
    return [ACTION_KINDS[i % 4] for i in range(actions)]


# --------------------------------------------------------------------------- generator (separate process)
def run_generator(spec: dict[str, Any]) -> int:
    """Perform the deterministic activity schedule and write ground truth. Prints 'READY <port>' first."""
    lab = Path(spec["lab"])
    exe = str(lab / "bin" / PROC_NAME)
    files = lab / "files"
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1024)  # never accepted: client sockets complete the handshake in the kernel backlog
    port = listener.getsockname()[1]
    print(f"READY {port}", flush=True)
    sys.stdin.readline()  # wait for the monitor's GO
    gt: list[dict[str, Any]] = []
    procs: list[tuple[subprocess.Popen, str]] = []
    sockets: list[tuple[socket.socket, int]] = []
    file_ops: list[tuple[int, str, Path]] = []
    dt_ns, life_ns, gap_ns = int(spec["action_dt"] * 1e9), int(spec["lifetime"] * 1e9), int(spec["lifetime"] * 1e9)
    mono = time.monotonic_ns

    def service() -> None:
        now = mono()
        for p, cls in procs[:]:
            if p.poll() is not None:
                gt.append({"cls": "exit_" + cls, "key": ["exit", p.pid], "t_ns": mono()})
                procs.remove((p, cls))
        for item in file_ops[:]:
            due, op, path = item
            if due <= now:
                if op == "modify":
                    with open(path, "a") as fh:
                        fh.write("x")
                    gt.append({"cls": "file_modified", "key": ["modified", str(path)], "t_ns": mono()})
                else:
                    os.remove(path)
                    gt.append({"cls": "file_deleted", "key": ["deleted", str(path)], "t_ns": mono()})
                file_ops.remove(item)
        for item in sockets[:]:
            if item[1] <= now:
                item[0].close()
                sockets.remove(item)

    t0 = mono()
    for i, kind in enumerate(schedule(spec["actions"])):
        due = t0 + i * dt_ns
        while mono() < due:
            service()
            time.sleep(0.001)
        if kind in ("long_proc", "short_proc"):
            cls = "long" if kind == "long_proc" else "short"
            p = subprocess.Popen([exe, str(spec["lifetime"]) if cls == "long" else "0"])
            gt.append({"cls": "exec_" + cls, "key": ["exec", p.pid], "t_ns": mono()})
            procs.append((p, cls))
        elif kind == "file":
            path = files / f"f{i:05d}"
            os.close(os.open(path, os.O_RDONLY | os.O_CREAT, 0o644))  # IN_CREATE without IN_CLOSE_WRITE
            gt.append({"cls": "file_created", "key": ["created", str(path)], "t_ns": mono()})
            file_ops.append((mono() + gap_ns, "modify", path))
            file_ops.append((mono() + 2 * gap_ns, "delete", path))
        else:
            c = socket.create_connection(("127.0.0.1", port))
            gt.append({"cls": "conn", "key": ["conn", c.getsockname()[1]], "t_ns": mono()})
            sockets.append((c, mono() + life_ns))
    while procs or file_ops or sockets:
        service()
        time.sleep(0.001)
    listener.close()
    Path(spec["gt_path"]).write_text(json.dumps({"port": port, "events": gt, "t_start_ns": t0, "t_end_ns": mono()}))
    return 0


# --------------------------------------------------------------------------- consumers & matching
class Matcher:
    """Maps a SecurityEvent to a ground-truth key, or None for unrelated (noise) events."""

    def __init__(self, files_dir: str, port: int | None = None) -> None:
        self.files_prefix = files_dir.rstrip("/") + "/"
        self.port = port

    def key(self, ev: SecurityEvent) -> tuple | None:
        et = ev.event_type
        if et is EventType.PROCESS_CREATED and ev.process_name == PROC_NAME:
            return ("exec", ev.pid)
        if et is EventType.PROCESS_EXITED and ev.process_name == PROC_NAME:
            return ("exit", ev.pid)
        if et in (EventType.FILE_CREATED, EventType.FILE_MODIFIED, EventType.FILE_DELETED) and \
                ev.target and ev.target.startswith(self.files_prefix):
            return ({EventType.FILE_CREATED: "created", EventType.FILE_MODIFIED: "modified",
                     EventType.FILE_DELETED: "deleted"}[et], ev.target)
        if et is EventType.NETWORK_CONNECTION and self.port is not None and \
                ev.metadata.get("remote_port") == self.port and ev.metadata.get("direction") == "outbound":
            return ("conn", ev.metadata.get("local_port"))
        return None


class Consumer:
    """Identical consumer work in every approach: classify, record the receipt, light content work."""
    __slots__ = ("name", "matcher", "received", "events", "noise", "digest", "fail_every")

    def __init__(self, name: str, matcher: Matcher, fail_every: int = 0) -> None:
        self.name = name
        self.matcher = matcher
        self.received: list[tuple[tuple, str, int]] = []  # (key, event_id, t_ns)
        self.events = 0
        self.noise = 0
        self.digest = 0
        self.fail_every = fail_every  # tests only: inject failures

    def handle(self, ev: SecurityEvent) -> None:
        t = time.monotonic_ns()
        self.events += 1
        if self.fail_every and self.events % self.fail_every == 0:
            raise RuntimeError("injected consumer failure")
        self.digest = (self.digest + zlib.crc32(f"{ev.event_type.value}|{ev.pid}|{ev.target}".encode())) & 0xFFFFFFFFFFFFFFFF
        k = self.matcher.key(ev)
        if k is None:
            self.noise += 1
        else:
            self.received.append((k, ev.event_id, t))


def account(gt_events: list[dict], received: list[tuple[tuple, str, int]], poll_t: dict[str, int]) -> dict[str, Any]:
    """Per-consumer accounting against ground truth. Duplicates never count as useful events."""
    gt = {tuple(e["key"]): e for e in gt_events}
    hits: dict[tuple, int] = {}
    first: dict[tuple, tuple[str, int]] = {}
    unknown = 0
    for key, eid, t in received:
        key = tuple(key)
        if key not in gt:
            unknown += 1  # matches the benchmark's patterns but no ground-truth action (e.g. stale pid)
            continue
        hits[key] = hits.get(key, 0) + 1
        first.setdefault(key, (eid, t))
    by_class: dict[str, dict[str, int]] = {c: {"expected": 0, "observed": 0} for c in GT_CLASSES}
    coll_lat, proc_lat = [], []
    for key, e in gt.items():
        by_class[e["cls"]]["expected"] += 1
        if key in first:
            by_class[e["cls"]]["observed"] += 1
            eid, t_cons = first[key]
            tp = poll_t.get(eid)
            if tp is not None:
                coll_lat.append((tp - e["t_ns"]) / 1000)   # µs: generator action -> collector poll completed
                proc_lat.append((t_cons - tp) / 1000)      # µs: poll completed -> consumer received
    dup_by_class: dict[str, int] = {}
    for key, h in hits.items():
        if h > 1:
            dup_by_class[gt[key]["cls"]] = dup_by_class.get(gt[key]["cls"], 0) + h - 1
    return {"expected": len(gt), "observed": len(first), "missing": len(gt) - len(first),
            "duplicates": sum(h - 1 for h in hits.values()), "duplicates_by_class": dup_by_class,
            "unknown_matches": unknown,
            "by_class": by_class, "collection_latency_us": coll_lat, "processing_latency_us": proc_lat}


# --------------------------------------------------------------------------- pipelines
def make_collectors(files_dir: str) -> list:
    return [ProcessCollector(), FileCollector([files_dir], recursive=False), NetworkCollector(protocols=("tcp", "tcp6"))]


class Pipelines:
    """Builds the approach's collection/distribution topology and runs one poll cycle at a time."""

    def __init__(self, approach: str, consumers: list[Consumer], files_dir: str) -> None:
        self.approach = approach
        self.consumers = consumers
        self.poll_t: dict[str, int] = {}
        self.observations = 0
        self.translated = 0
        self.translation_failures = 0
        self.failed = 0
        if approach == "independent":
            self.sets = [(make_collectors(files_dir), Normalizer(), c) for c in consumers]
        else:
            self.sets = [(make_collectors(files_dir), Normalizer(), None)]
        self.fabric = None
        if approach == "usef":
            self.fabric = EventFabric(max_buffer=100_000, quarantine_after=0)
            for c in consumers:
                self.fabric.subscribe(c.name, c.handle)

    def start(self) -> None:
        for cols, _, _ in self.sets:
            for c in cols:
                c.start()
                if c.health.status.value not in ("running", "degraded"):
                    raise BenchmarkError(f"collector {c.name} not available: {c.health.detail}")

    def baseline(self) -> None:
        for cols, _, _ in self.sets:  # first poll establishes snapshots; output discarded
            for c in cols:
                c.poll()

    def stop(self) -> None:
        for cols, _, _ in self.sets:
            for c in cols:
                c.stop()

    def cycle(self) -> None:
        for cols, norm, own_consumer in self.sets:
            events = []
            for col in cols:
                obs = col.poll()
                t = time.monotonic_ns()
                self.observations += len(obs)
                for o in obs:
                    ev = norm.translate(o)
                    if ev is None:
                        self.translation_failures += 1
                        continue
                    self.poll_t[ev.event_id] = t
                    events.append(ev)
            self.translated += len(events)
            if self.approach == "independent":
                for ev in events:
                    try:
                        own_consumer.handle(ev)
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
            self.failed = sum(s["errors"] for s in self.fabric.snapshot()["subscribers"])


# --------------------------------------------------------------------------- activity executable
SLEEPER_C = r"""
#include <stdlib.h>
#include <time.h>
int main(int argc, char **argv) {
    double s = argc > 1 ? atof(argv[1]) : 0.0;
    struct timespec ts = { (time_t)s, (long)((s - (time_t)s) * 1e9) };
    if (s > 0) nanosleep(&ts, NULL);
    return 0;
}
"""


def build_sleeper(dest: Path) -> None:
    """Compile a minimal sleeper whose comm is reliably PROC_NAME.

    A renamed copy of /bin/sleep is NOT usable: on Ubuntu 26.04 sleep is a uutils multicall applet that
    dispatches on its own name and exits immediately when renamed (observed during development).
    """
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        raise BenchmarkError("a C compiler (cc/gcc) is required to build the benchmark sleeper")
    src = dest.with_suffix(".c")
    src.write_text(SLEEPER_C)
    r = subprocess.run([cc, "-O2", "-o", str(dest), str(src)], capture_output=True, text=True)
    if r.returncode != 0:
        raise BenchmarkError(f"building sleeper failed: {r.stderr.strip()[:200]}")


def _cpu() -> tuple[float, float]:
    ru = resource.getrusage(resource.RUSAGE_SELF)  # microsecond resolution (os.times() ticks at 10 ms)
    return ru.ru_utime, ru.ru_stime


# --------------------------------------------------------------------------- one measured run (worker)
def _status_kb(field: str) -> int | None:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith(field + ":"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


def pct(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def lat_summary(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0}
    return {"n": len(vals), "mean": statistics.fmean(vals), "p50": pct(vals, 50), "p95": pct(vals, 95),
            "p99": pct(vals, 99), "max": max(vals)}


def measure(approach: str, consumers: int, actions: int = 160, interval: float = 0.25, action_dt: float = 0.05,
            lifetime: float = 0.6, warmup_s: float = 0.5, fail_every: int = 0,
            generator_args: list[str] | None = None) -> dict[str, Any]:
    validate_params(consumers, actions, interval, action_dt, approach=approach, lifetime=lifetime)
    if not sys.platform.startswith("linux"):
        raise BenchmarkError("collection benchmark requires Linux (procfs, inotify)")
    lab = Path(tempfile.mkdtemp(prefix="sentinel-collect-bench-"))
    try:
        (lab / "bin").mkdir()
        (lab / "files").mkdir()
        build_sleeper(lab / "bin" / PROC_NAME)
        files_dir = str(lab / "files")
        matcher = Matcher(files_dir)
        cons = [Consumer(f"c{i}", matcher, fail_every) for i in range(consumers)]
        pipes = Pipelines(approach, cons, files_dir)
        pipes.start()
        pipes.baseline()
        spec = {"lab": str(lab), "gt_path": str(lab / "gt.json"), "actions": actions, "action_dt": action_dt,
                "lifetime": lifetime}
        gen = subprocess.Popen(generator_args or [sys.executable, str(Path(__file__).resolve()), "--generator",
                                                  json.dumps(spec)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        line = gen.stdout.readline().split()
        if len(line) != 2 or line[0] != "READY":
            gen.kill()
            raise BenchmarkError(f"generator did not start (got {line!r}, exit {gen.wait()})")
        matcher.port = int(line[1])
        # warm-up: poll cycles with no benchmark activity (code paths, caches); then discard state
        t_end = time.monotonic() + warmup_s
        while time.monotonic() < t_end:
            pipes.cycle()
            time.sleep(interval)
        for c in cons:
            c.received.clear(); c.events = c.noise = c.digest = 0
        pipes.poll_t.clear(); pipes.observations = pipes.translated = 0
        if pipes.fabric is not None:
            pipes.fabric.stats.published = pipes.fabric.stats.dispatched = 0
            for s in pipes.fabric.subscriptions():
                s.delivered = 0
        gc.collect()
        rss0 = _status_kb("VmRSS")
        ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
        u0, s0 = _cpu()
        gen.stdin.write("GO\n"); gen.stdin.flush()
        w0 = time.monotonic()
        cycles, cycle_ms, overruns = 0, [], 0
        drain = 3 * interval + 0.5
        gen_done_at = None
        nxt = w0
        while True:
            c0 = time.monotonic()
            pipes.cycle()
            c1 = time.monotonic()
            cycles += 1
            cycle_ms.append((c1 - c0) * 1000)
            if c1 - c0 > interval:
                overruns += 1
            if gen_done_at is None and gen.poll() is not None:
                gen_done_at = c1
            if gen_done_at is not None and c1 - gen_done_at >= drain:
                break
            if c1 - w0 > 600:
                raise BenchmarkError("measurement window exceeded 600 s")
            nxt += interval
            sleep = nxt - time.monotonic()
            if sleep > 0:
                time.sleep(sleep)
            else:
                nxt = time.monotonic()  # behind schedule: no catch-up bursts
        window = time.monotonic() - w0
        u1, s1 = _cpu()
        ru1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        rss_peak = _status_kb("VmHWM")
        pipes.stop()
        problems = []
        if gen.returncode != 0:
            problems.append(f"generator exited {gen.returncode}")
        gt = json.loads((lab / "gt.json").read_text()) if (lab / "gt.json").exists() else {"events": []}
        counts: dict[str, int] = {}
        for e in gt["events"]:
            counts[e["cls"]] = counts.get(e["cls"], 0) + 1
        if counts != expected_ground_truth(actions):
            problems.append(f"ground truth {counts} != schedule {expected_ground_truth(actions)}")
        per = [account(gt["events"], c.received, pipes.poll_t) for c in cons]
        if pipes.failed:
            problems.append(f"{pipes.failed} consumer delivery failures")
        if pipes.translation_failures:
            problems.append(f"{pipes.translation_failures} translation failures")
        fabric = None
        if pipes.fabric is not None:
            st = pipes.fabric.stats
            fabric = {"published": st.published, "dispatched": st.dispatched, "dropped": st.dropped,
                      "delivered": [s.delivered for s in pipes.fabric.subscriptions()]}
            if st.dropped or any(d != st.dispatched for d in fabric["delivered"]):
                problems.append(f"fabric delivery accounting mismatch: {fabric}")
        recall_by_class = {cls: [p["by_class"][cls]["observed"] / p["by_class"][cls]["expected"]
                                 if p["by_class"][cls]["expected"] else None for p in per] for cls in GT_CLASSES}
        return {
            "approach": approach, "consumers": consumers, "actions": actions, "interval": interval,
            "action_dt": action_dt, "lifetime": lifetime, "valid": not problems, "problems": problems,
            "window_s": window, "cycles": cycles, "overruns": overruns,
            "cycle_ms": {"p50": pct(cycle_ms, 50), "p95": pct(cycle_ms, 95), "max": max(cycle_ms)},
            "monitor_cpu_s": (u1 - u0) + (s1 - s0), "monitor_user_s": u1 - u0, "monitor_sys_s": s1 - s0,
            "activity_cpu_s": (ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime),
            "rss_baseline_kb": rss0, "rss_peak_kb": rss_peak,
            "rss_peak_delta_kb": (rss_peak - rss0) if rss_peak is not None and rss0 is not None else None,
            "raw_observations": pipes.observations, "events_normalized": pipes.translated,
            "events_delivered": sum(c.events for c in cons), "noise_events": sum(c.noise for c in cons),
            "ground_truth": counts, "fabric": fabric,
            "per_consumer": [{"observed": p["observed"], "missing": p["missing"], "duplicates": p["duplicates"],
                              "duplicates_by_class": p["duplicates_by_class"], "unknown_matches": p["unknown_matches"]}
                             for p in per],
            "useful_unique_min": min(p["observed"] for p in per), "useful_unique_max": max(p["observed"] for p in per),
            "missing_total": sum(p["missing"] for p in per), "duplicates_total": sum(p["duplicates"] for p in per),
            "recall_by_class_mean": {c: (statistics.fmean(v) if None not in v else None) for c, v in recall_by_class.items()},
            "recall_by_class_min": {c: (min(v) if None not in v else None) for c, v in recall_by_class.items()},
            "collection_latency_us": lat_summary([x for p in per for x in p["collection_latency_us"]]),
            "processing_latency_us": lat_summary([x for p in per for x in p["processing_latency_us"]]),
            "digests_equal_across_consumers": len({c.digest for c in cons}) == 1,
        }
    finally:
        shutil.rmtree(lab, ignore_errors=True)


# --------------------------------------------------------------------------- orchestration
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
        groups.setdefault((r["approach"], r["consumers"]), []).append(r)
    rows = []
    for (approach, k), rs in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        ok = [r for r in rs if r.get("valid")]

        def med(f):
            vals = [v for v in (f(r) for r in ok) if v is not None]
            return statistics.median(vals) if vals else None

        def rng(f):
            vals = [v for v in (f(r) for r in ok) if v is not None]
            return [min(vals), max(vals)] if vals else None
        rows.append({
            "approach": approach, "consumers": k, "runs": len(rs), "valid_runs": len(ok),
            "monitor_cpu_s": med(lambda r: r["monitor_cpu_s"]), "monitor_cpu_s_range": rng(lambda r: r["monitor_cpu_s"]),
            "monitor_user_s": med(lambda r: r["monitor_user_s"]), "monitor_sys_s": med(lambda r: r["monitor_sys_s"]),
            "activity_cpu_s": med(lambda r: r["activity_cpu_s"]), "activity_cpu_s_range": rng(lambda r: r["activity_cpu_s"]),
            "window_s": med(lambda r: r["window_s"]), "cycles": med(lambda r: r["cycles"]),
            "overruns": med(lambda r: r["overruns"]),
            "cycle_ms_p50": med(lambda r: r["cycle_ms"]["p50"]), "cycle_ms_p95": med(lambda r: r["cycle_ms"]["p95"]),
            "rss_peak_delta_kb": med(lambda r: r["rss_peak_delta_kb"]),
            "raw_observations": med(lambda r: r["raw_observations"]),
            "events_normalized": med(lambda r: r["events_normalized"]),
            "events_delivered": med(lambda r: r["events_delivered"]),
            "useful_unique_min": med(lambda r: r["useful_unique_min"]),
            "missing_total": med(lambda r: r["missing_total"]), "duplicates_total": med(lambda r: r["duplicates_total"]),
            **{f"recall_{c}": med(lambda r, c=c: r["recall_by_class_mean"][c]) for c in GT_CLASSES},
            "collection_latency_p50_us": med(lambda r: r["collection_latency_us"].get("p50")),
            "collection_latency_p95_us": med(lambda r: r["collection_latency_us"].get("p95")),
            "collection_latency_p99_us": med(lambda r: r["collection_latency_us"].get("p99")),
            "processing_latency_p50_us": med(lambda r: r["processing_latency_us"].get("p50")),
            "processing_latency_p95_us": med(lambda r: r["processing_latency_us"].get("p95")),
            "processing_latency_p99_us": med(lambda r: r["processing_latency_us"].get("p99")),
            "invalid_runs": [p for r in rs if not r.get("valid") for p in r.get("problems", [])],
        })
    return rows


def comparisons(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    idx = {(r["approach"], r["consumers"]): r for r in rows}
    out = []
    for (approach, k), a in sorted(idx.items(), key=lambda kv: kv[0][1]):
        if approach != "independent":
            continue
        b, c = idx.get(("usef", k)), idx.get(("single-direct", k))
        if not b or a["monitor_cpu_s"] is None or b["monitor_cpu_s"] is None:
            continue

        def ratio(x, y):
            return x / y if x is not None and y else None
        row = {"consumers": k,
               "monitor_cpu_ratio_independent_over_usef": ratio(a["monitor_cpu_s"], b["monitor_cpu_s"]),
               "activity_cpu_ratio_independent_over_usef": ratio(a["activity_cpu_s"], b["activity_cpu_s"]),
               "cycle_p95_ratio_independent_over_usef": ratio(a["cycle_ms_p95"], b["cycle_ms_p95"]),
               "collection_p95_ratio_independent_over_usef": ratio(a["collection_latency_p95_us"], b["collection_latency_p95_us"]),
               "raw_observations_ratio": ratio(a["raw_observations"], b["raw_observations"])}
        if c and c["monitor_cpu_s"] is not None:
            row["duplicated_collection_cpu_s"] = a["monitor_cpu_s"] - c["monitor_cpu_s"]
            row["fabric_overhead_cpu_s"] = b["monitor_cpu_s"] - c["monitor_cpu_s"]
        out.append(row)
    return out


def metadata(args) -> dict[str, Any]:
    cpu_model = None
    try:
        cpu_model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                          if l.startswith("model name")), None)
    except OSError:
        pass
    return {"started_at": datetime.now(timezone.utc).isoformat(), "python": sys.version, "platform": platform.platform(),
            "kernel": platform.release(), "wsl": "microsoft" in platform.release().lower(), "cpu_model": cpu_model,
            "cpu_count": os.cpu_count(),
            "parameters": {"consumers": args.consumers, "repetitions": args.repetitions, "approaches": args.approaches,
                           "actions": args.actions, "action_dt": args.action_dt, "lifetime": args.lifetime,
                           "interval": args.interval, "warmup_s": args.warmup},
            "methodology": "each run in a fresh monitor subprocess; activity from a separate generator process with a "
                           "deterministic schedule and monotonic-clock ground truth; warm-up poll cycles before GO; "
                           "approaches rotated per repetition; medians across repetitions"}


def write_outputs(out: Path, meta, runs, rows, comps) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_text(json.dumps(meta, indent=2))
    (out / "raw_runs.json").write_text(json.dumps(runs, indent=1))
    (out / "aggregated.json").write_text(json.dumps(rows, indent=2))
    (out / "comparisons.json").write_text(json.dumps(comps, indent=2))
    flat = [{k: v for k, v in r.items() if not isinstance(v, list)} for r in rows]
    if flat:
        with open(out / "aggregated.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(flat[0]))
            w.writeheader(); w.writerows(flat)
    if comps:
        with open(out / "comparisons.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=sorted({k for c in comps for k in c}))
            w.writeheader(); w.writerows(comps)


def print_summary(rows, comps) -> None:
    f = lambda x, s="{:.3f}": "-" if x is None else s.format(x)  # noqa: E731
    print("\n== Medians per configuration (valid runs only)")
    print(f"{'k':>3} {'approach':<14} {'mon CPU s':>9} {'act CPU s':>9} {'cyc p95 ms':>10} {'raw obs':>8} "
          f"{'useful':>6} {'miss':>5} {'dup':>4} {'r.exec_l':>8} {'r.exec_s':>8} {'r.conn':>6} {'coll p95 µs':>11} {'proc p95 µs':>11} {'valid':>5}")
    for r in rows:
        print(f"{r['consumers']:>3} {r['approach']:<14} {f(r['monitor_cpu_s']):>9} {f(r['activity_cpu_s']):>9} "
              f"{f(r['cycle_ms_p95'], '{:.2f}'):>10} {f(r['raw_observations'], '{:.0f}'):>8} {f(r['useful_unique_min'], '{:.0f}'):>6} "
              f"{f(r['missing_total'], '{:.0f}'):>5} {f(r['duplicates_total'], '{:.0f}'):>4} {f(r['recall_exec_long'], '{:.2f}'):>8} "
              f"{f(r['recall_exec_short'], '{:.2f}'):>8} {f(r['recall_conn'], '{:.2f}'):>6} {f(r['collection_latency_p95_us'], '{:,.0f}'):>11} "
              f"{f(r['processing_latency_p95_us'], '{:,.0f}'):>11} {r['valid_runs']}/{r['runs']}")
    print("\n== independent vs usef (ratios > 1.0 favour USEF)")
    print(f"{'k':>3} {'mon CPU A/B':>11} {'act CPU A/B':>11} {'cycle p95 A/B':>13} {'A-C cpu s':>9} {'B-C cpu s':>9}")
    for c in comps:
        print(f"{c['consumers']:>3} {f(c['monitor_cpu_ratio_independent_over_usef'], '{:.2f}'):>11} "
              f"{f(c['activity_cpu_ratio_independent_over_usef'], '{:.2f}'):>11} {f(c['cycle_p95_ratio_independent_over_usef'], '{:.2f}'):>13} "
              f"{f(c.get('duplicated_collection_cpu_s'), '{:+.3f}'):>9} {f(c.get('fabric_overhead_cpu_s'), '{:+.3f}'):>9}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--consumers", type=int, nargs="+", default=[1, 2, 4, 8, 16])
    p.add_argument("--repetitions", type=int, default=5)
    p.add_argument("--approaches", nargs="+", default=list(APPROACHES), choices=APPROACHES)
    p.add_argument("--actions", type=int, default=160, help="activity actions (multiple of 4)")
    p.add_argument("--action-dt", type=float, default=0.05, help="seconds between actions")
    p.add_argument("--lifetime", type=float, default=0.6, help="long-lived process / connection / file-step duration (s)")
    p.add_argument("--interval", type=float, default=0.25, help="collector poll interval (s), Sentinel lab default")
    p.add_argument("--warmup", type=float, default=0.5)
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument("--out", default=None)
    p.add_argument("--worker", help=argparse.SUPPRESS)
    p.add_argument("--generator", help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    if args.generator:
        return run_generator(json.loads(args.generator))
    if args.worker:
        spec = json.loads(args.worker)
        try:
            res = measure(spec["approach"], spec["consumers"], spec["actions"], spec["interval"], spec["action_dt"],
                          spec["lifetime"], spec["warmup"])
        except BenchmarkError as exc:
            res = {**spec, "valid": False, "problems": [str(exc)]}
        res["repetition"] = spec.get("repetition")
        print(json.dumps(res))
        return 0
    try:
        for k in args.consumers:
            validate_params(k, args.actions, args.interval, args.action_dt, args.repetitions, lifetime=args.lifetime)
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not sys.platform.startswith("linux"):
        print("error: requires Linux (run inside WSL)", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else ROOT / "benchmark-results" / ("run-collection-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    meta = metadata(args)
    runs, done = [], 0
    total = len(args.consumers) * args.repetitions * len(args.approaches)
    t0 = time.perf_counter()
    for rep in range(args.repetitions):
        for k in args.consumers:
            order = args.approaches[rep % len(args.approaches):] + args.approaches[:rep % len(args.approaches)]
            for approach in order:
                spec = {"approach": approach, "consumers": k, "actions": args.actions, "interval": args.interval,
                        "action_dt": args.action_dt, "lifetime": args.lifetime, "warmup": args.warmup, "repetition": rep}
                res = run_worker(spec, args.timeout)
                runs.append(res)
                done += 1
                print(f"[{done:>3}/{total}] {'ok ' if res.get('valid') else 'BAD'} rep={rep} k={k:<2} {approach:<14} "
                      + (f"monitor CPU {res['monitor_cpu_s']:.3f}s  useful(min) {res['useful_unique_min']}/{sum(res['ground_truth'].values())}"
                         if res.get("valid") else "; ".join(res.get("problems", []))), flush=True)
    meta["elapsed_s"] = time.perf_counter() - t0
    rows, comps = aggregate(runs), None
    comps = comparisons(rows)
    bad = [r for r in runs if not r.get("valid")]
    meta["invalid_runs"] = len(bad)
    write_outputs(out, meta, runs, rows, comps)
    print_summary(rows, comps)
    print(f"\nresults: {out}  ({len(runs)} runs, {len(bad)} invalid, {meta['elapsed_s']:.0f}s)")
    if bad:
        print("ERROR: invalid runs present - see raw_runs.json 'problems'", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
