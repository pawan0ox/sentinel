"""Phase 3D.2 native Linux validation harness for the CN_PROC ProcessEventCollector.

Run INSIDE a native Linux host/VM (not WSL2, not a container), as an ordinary user, from the project root:

    python scripts/native_validation/phase3d2_harness.py preflight
    python scripts/native_validation/phase3d2_harness.py lifetimes  [--n 200 --reps 3]
    python scripts/native_validation/phase3d2_harness.py concurrent [--batches 5]
    python scripts/native_validation/phase3d2_harness.py loss
    python scripts/native_validation/phase3d2_harness.py downstream

Every invocation writes to a NEW directory benchmark-results/phase3d2-native-<cmd>-<UTC>-<pid>/ (refuses to reuse
one) containing env.json, config.json, raw_*.json and summary.json/summary.md. Nothing outside that directory and a
fresh /tmp/sentinel-3d2-* lab directory (downstream only) is written.

Modes are built ONLY from existing public interfaces (no production change):
  polling  : ProcessCollector(registry=None)
  events   : ProcessEventCollector(registry=ProcessIdentityRegistry())
  hybrid   : both, sharing one ProcessIdentityRegistry, polled in runtime order (events first, then poller)
The collectors are polled every --interval seconds (default 0.5 = runtime default), as SentinelRuntime.run_once does.

Harness-only instrumentation: a subclass of ProcessEventCollector records every decoded kernel event (type, tgid,
kernel timestamp) before delegating to the unchanged _handle(); it does not alter behaviour.

Ground truth per child: local pid (Popen), comm 'snb_proc', exe = sleeper path, ppid = harness pid, and starttime
read from /proc/<pid>/stat right after Popen returns (the child cannot be reaped before the harness reaps it).
Caveat: that read keeps a just-exited child unreaped for a few tens of microseconds longer; it is recorded as
gt_read_us so its size is visible.

Phase 3D.4F methodology (benchmark_eval.METHODOLOGY_VERSION): each observation records t_poll_start_ns (legacy
``t_ns``), t_receipt_ns (after the collector's poll() returned) and poll_seq; scoring matches by (pid, starttime)
identity first (see benchmark_eval). The legacy matching (poll-start >= spawn request) and the original full_metadata
predicate are kept as labelled ``legacy_*`` comparison values. Every run writes run_status.json (running ->
complete / failed) and records methodology/schema versions, source hashes and an optional caller-supplied --revision.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import queue
import random
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import bench_collection as orig  # noqa: E402  (sleeper builder; read-only reuse)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_eval as be  # noqa: E402  (Phase 3D.4F pure scoring; also used by rescore_experiment.py)
from sentinel.collectors import (CollectorStatus, ProcessCollector, ProcessEventCollector,  # noqa: E402
                                 ProcessIdentityRegistry)
from sentinel.collectors.proc_connector import ExecEvent, ExitEvent, ForkEvent  # noqa: E402
from sentinel.collectors import process_events as pe_mod  # noqa: E402

COMM = orig.PROC_NAME
# Phase 3D.5 B2: collector construction options selected on the command line (set once in main()) and the modes
# actually executed (appended when a mode run starts), recorded in execution.json.
COLLECTOR_KW: dict = {}
EXECUTED: list[dict] = []
LIFETIMES = [("1ms", 0.001), ("5ms", 0.005), ("10ms", 0.010), ("50ms", 0.050), ("100ms", 0.100),
             ("500ms", 0.500), ("2s", 2.0)]
MODES = ("polling", "events", "hybrid")


# ============================================================================ instrumentation
class InstrumentedEventCollector(ProcessEventCollector):
    """Records decoded kernel events; behaviour is the unchanged parent implementation."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.kevents: list[tuple] = []
        self.loss_trace: list[dict] | None = None
        self.verification_trace: list[dict] | None = None

    def _mark_loss(self, reason, category="socket_failure"):
        super()._mark_loss(reason, category)
        if self.loss_trace is not None:
            self.loss_trace.append({"category": category, "at_ns": time.monotonic_ns(),
                                    "epoch": self._transport_epoch})

    def _apply_verification(self, track, result, target):
        super()._apply_verification(track, result, target)
        if self.verification_trace is not None:
            self.verification_trace.append(
                {"pid": track.tgid, "target_epoch": target, "track_starttime": track.starttime,
                 "result_starttime": result.starttime, "outcome": result.outcome, "state": result.state,
                 "verified": track.verified_epoch == target, "at_ns": time.monotonic_ns()})

    def _handle(self, ev, now):
        t = time.monotonic_ns()
        if isinstance(ev, ForkEvent):
            self.kevents.append(("fork", ev.child_tgid, ev.parent_tgid, ev.timestamp_ns, t, ev.is_thread))
        elif isinstance(ev, ExecEvent):
            self.kevents.append(("exec", ev.tgid, None, ev.timestamp_ns, t, False))
        elif isinstance(ev, ExitEvent):
            self.kevents.append(("exit", ev.tgid, ev.parent_tgid, ev.timestamp_ns, t, ev.is_thread))
        return super()._handle(ev, now)


def environment() -> dict:
    nspid = None
    try:
        nspid = next(l.split()[1:] for l in open("/proc/self/status") if l.startswith("NSpid:"))
    except (OSError, StopIteration):
        pass
    osr = {}
    try:
        osr = dict(l.strip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
    except OSError:
        pass
    pid_max = Path("/proc/sys/kernel/pid_max").read_text().strip() if Path("/proc/sys/kernel/pid_max").exists() else None
    return {"kernel": platform.release(), "os": osr.get("PRETTY_NAME", "").strip('"'), "python": sys.version.split()[0],
            "cpu_count": os.cpu_count(), "uid": os.getuid(), "euid": os.geteuid(), "nspid": nspid,
            "nspid_levels": len(nspid) if nspid else None, "pid_max": pid_max,
            "wsl": "microsoft" in platform.release().lower(), "cc": shutil.which("cc") or shutil.which("gcc"),
            "harness_pid": os.getpid(), "time_utc": datetime.now(timezone.utc).isoformat()}


def new_outdir(root: Path, cmd: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = root / f"phase3d2-native-{cmd}-{stamp}-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=True)
    for i in range(1000):  # Phase 3D.4F: two runs in the same second/process got the same name (mkdir failed)
        out = base if i == 0 else base.with_name(f"{base.name}-{i}")
        try:
            out.mkdir(exist_ok=False)  # never reuse
            return out
        except FileExistsError:
            continue
    raise SystemExit(f"could not allocate a unique output directory under {root}")


def source_hashes() -> dict:
    import hashlib
    files = [Path(__file__).resolve(), Path(be.__file__).resolve()] + \
        sorted((ROOT / "sentinel" / "collectors").glob("*.py"))
    return {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files if f.exists()}


STATUS_NOTE = ("'complete' means the benchmark command ran to completion with exit code 0. It does not mean complete "
               "kernel notification delivery, complete telemetry capture, zero loss or correct attribution of every "
               "event; see each run's drain record and the evaluation's match/kernel counts.")


def write_status(out: Path, state: str, **extra) -> None:
    """run_status.json is (re)written on every transition: 'running' at start, then 'complete' (rc 0), 'finished_nonzero', 'failed' or 'interrupted'. A run
    whose status is still 'running' was interrupted and must not be treated as complete."""
    (out / "run_status.json").write_text(json.dumps({"state": state, "time_utc": datetime.now(timezone.utc).isoformat(),
                                                     "note": STATUS_NOTE, **extra}, indent=1))


def dump(out: Path, name: str, obj) -> None:
    p = out / name
    if p.exists():
        raise SystemExit(f"refusing to overwrite {p}")
    p.write_text(json.dumps(obj, indent=1, default=str))


def read_gt(pid: int) -> dict:
    t0 = time.monotonic_ns()
    gt = {"gt_starttime": None, "gt_comm": None, "gt_ppid": None}
    try:
        txt = Path(f"/proc/{pid}/stat").read_text()
        rest = txt.rsplit(")", 1)[1].split()
        gt = {"gt_starttime": int(rest[19]), "gt_comm": txt[txt.index("(") + 1: txt.rindex(")")],
              "gt_ppid": int(rest[1]), "gt_state": rest[0]}
    except (OSError, ValueError, IndexError):
        pass
    gt["gt_read_us"] = (time.monotonic_ns() - t0) / 1e3
    return gt


# ============================================================================ mode driver
class ModeRun:
    def __init__(self, mode: str, interval: float, rcvbuf: int | None = None, fork_grace: float = 0.25) -> None:
        self.mode, self.interval = mode, interval
        self.registry = ProcessIdentityRegistry() if mode in ("events", "hybrid") else None
        self.ev = InstrumentedEventCollector(registry=self.registry, rcvbuf=rcvbuf, fork_grace_s=fork_grace,
                                             **COLLECTOR_KW) \
            if mode in ("events", "hybrid") else None
        EXECUTED.append({"mode": mode, "perf_instrumentation_active":
                         (getattr(self.ev, "_perf", None) is not None) if self.ev is not None else None})
        self.poller = ProcessCollector(registry=self.registry if mode == "hybrid" else None) \
            if mode in ("polling", "hybrid") else None
        self.obs: list[dict] = []
        self.status_samples: list[tuple] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.poll_wall_ms: list[float] = []
        self.poll_seq = 0
        self.polls: list[dict] = []
        self.drain_polls = 0
        self.drain_info: dict | None = None

    def start(self) -> None:
        if self.ev is not None:
            self.ev.start()
            if self.ev.health.status is not CollectorStatus.RUNNING:
                raise SystemExit(f"ProcessEventCollector not RUNNING: {self.ev.health.status.value}: "
                                 f"{self.ev.health.detail}")
        if self.poller is not None:
            self.poller.start()
            self.poller.poll()  # baseline, discarded
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _record(self, o, t_poll_start: int, t_receipt: int, seq: int) -> None:
        d = o.data
        self.obs.append({"t_ns": t_poll_start, "t_poll_start_ns": t_poll_start, "t_receipt_ns": t_receipt,
                         "poll_seq": seq, "collector": o.collector, "kind": o.kind, "pid": d.get("pid"),
                         "cmdline": d.get("cmdline"), "ruid": d.get("ruid"), "euid": d.get("euid"),
                         "starttime": d.get("starttime"), "name": d.get("name"), "exe": d.get("exe"),
                         "ppid": d.get("ppid"), "enrichment": d.get("enrichment"),
                         "exec_transition": bool(d.get("exec_transition")), "identity": d.get("identity"),
                         "exit_code": d.get("exit_code"), "kernel_timestamp_ns": d.get("kernel_timestamp_ns")})

    def poll_once(self) -> int:
        """One harness poll cycle. Phase 3D.4F: observations get their own receipt time (after the collector's
        poll() returned), not the cycle's start time (the start time made observations of children spawned during
        the cycle look older than their spawn and be rejected). Returns the number of observations."""
        t0 = time.perf_counter()
        t = time.monotonic_ns()
        self.poll_seq += 1
        got = 0
        for c in (self.ev, self.poller):  # runtime order: event source first, poller reconciles after
            if c is not None:
                batch = c.poll()
                t_recv = time.monotonic_ns()
                for o in batch:
                    self._record(o, t, t_recv, self.poll_seq)
                got += len(batch)
        self.polls.append({"seq": self.poll_seq, "t_start_ns": t, "t_end_ns": time.monotonic_ns(), "observations": got})
        self.poll_wall_ms.append((time.perf_counter() - t0) * 1e3)
        if self.ev is not None:
            self.status_samples.append((t, self.ev.health.status.value))
        return got

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.poll_once()

    def stop(self, drain: float, max_drain_polls: int = 10) -> None:
        """Fixed wait, then a BOUNDED final drain: poll until two consecutive polls return nothing (at most
        max_drain_polls). This is benchmark-side only; it cannot prove the kernel has no undelivered notifications."""
        time.sleep(drain)
        self._stop.set()
        self._thread.join()
        self.drain(max_drain_polls)
        if self.ev is not None:
            self.ev.stop()
        if self.poller is not None:
            self.poller.stop()

    def drain(self, max_polls: int = 10, wait_s: float = 0.05, empty_needed: int = 2) -> dict:
        """Phase 3D.4F final audit: bounded final drain with the collectors still running (the event collector's
        reader thread keeps ingesting; nothing inspects its internal queue). Records why it stopped. Whatever is
        still queued when the collectors are stopped afterwards is not collected. 'consecutive_empty' does NOT
        establish that all kernel notifications were delivered or that telemetry is complete."""
        info = {"polls": 0, "observations": 0, "consecutive_empty": 0, "max_polls": max_polls, "wait_s": wait_s,
                "termination": None, "error": None, "completeness": "uncertain"}
        self.drain_info = info
        try:
            while info["polls"] < max_polls and info["consecutive_empty"] < empty_needed:
                info["polls"] += 1
                self.drain_polls += 1
                got = self.poll_once()
                info["observations"] += got
                info["consecutive_empty"] = info["consecutive_empty"] + 1 if got == 0 else 0
                if info["consecutive_empty"] < empty_needed and info["polls"] < max_polls:
                    time.sleep(wait_s)
        except KeyboardInterrupt:
            info["termination"] = "interrupted"
            raise
        except Exception as exc:
            info["termination"], info["error"] = "collector_failure", f"{type(exc).__name__}: {exc}"
            raise
        info["termination"] = "consecutive_empty" if info["consecutive_empty"] >= empty_needed else "max_polls"
        return info

    def diagnostics(self) -> dict:
        d = {"mode": self.mode}
        if self.ev is not None:
            d["event_collector"] = self.ev.diagnostics()
            d["event_collector_health"] = {k: v for k, v in self.ev.health.to_dict().items() if k != "diagnostics"}
        if self.poller is not None:
            d["poller_dedup_suppressed"] = self.poller.dedup_suppressed
            d["poller_read_failures"] = dict(self.poller.read_failures)
        if self.registry is not None:
            d["registry"] = self.registry.snapshot()
        return d


class Reaper(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.q: queue.Queue = queue.Queue()

    def run(self) -> None:
        while True:
            item = self.q.get()
            if item is None:
                return
            child, rec = item
            child.wait()
            rec["t_reap_ns"] = time.monotonic_ns()


def spawn(sleeper: str, life: float, reaper: Reaper, label: str, batch: str | None = None) -> dict:
    t0 = time.monotonic_ns()
    p = subprocess.Popen([sleeper, repr(life)], stdin=subprocess.DEVNULL)
    t1 = time.monotonic_ns()
    rec = {"pid": p.pid, "lifetime": label, "lifetime_s": life, "batch": batch, "t_spawn_ns": t0,
           "t_popen_return_ns": t1, **read_gt(p.pid)}
    reaper.q.put((p, rec))
    return rec


# ============================================================================ evaluation
def evaluate(children: list[dict], run: ModeRun, sleeper: str, group_key: str) -> dict:
    """Phase 3D.4F: scoring is done by benchmark_eval.evaluate (identity-first matching, explicit availability /
    correctness numerators and denominators, legacy comparison values)."""
    return be.evaluate(children, run.obs, sleeper=sleeper, harness_pid=os.getpid(), group_key=group_key,
                       kernel_events=run.ev.kevents if run.ev else None,
                       kernel_mode="enabled" if run.ev else "disabled")


def flat(s: dict) -> dict:
    """Compact per-group row for summary.md / console."""
    v = lambda k: s[k]["value"] if isinstance(s.get(k), dict) else s.get(k)  # noqa: E731
    lat = s["latency_spawn_request_to_receipt_ms"]
    return {"generated": s["generated"], "creation_captured": v("creation_captured"),
            "exit_captured": v("exit_captured"), "kernel_exec_captured": v("kernel_exec_captured"),
            "missing_creation": s["missing_creation"], "missing_exit": s["missing_exit"],
            "duplicate_creations": s["duplicate_creations"], "duplicate_exits": s["duplicate_exits"],
            "full_metadata": v("full_metadata"), "legacy_full_metadata": v("legacy_full_metadata"),
            "legacy_creation_captured": v("legacy_creation_captured"),
            "exe_available": s["availability"].get("exe", {}).get("value"),
            "exe_correct": s["correctness"]["exe"]["value"], "latency_req_to_receipt_ms_median": lat["median"],
            "latency_req_to_receipt_ms_p95": lat["p95"]}


def usage() -> dict:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return {"cpu_s": r.ru_utime + r.ru_stime, "maxrss_kb": r.ru_maxrss}


def write_md(out: Path, title: str, rows: list[tuple[str, str, str, dict]]) -> None:
    cols = list(flat(rows[0][3])) if rows else []
    lines = [f"# {title}", "", f"methodology {be.METHODOLOGY_VERSION}, schema {be.OUTPUT_SCHEMA_VERSION}; "
             "full definitions and numerators/denominators in summary.json", "",
             "| rep | mode | group | " + " | ".join(cols) + " |", "|" + "---|" * (len(cols) + 3)]
    for rep, mode, group, s in rows:
        s = flat(s)
        lines.append(f"| {rep} | {mode} | {group} | " + " | ".join("-" if s.get(c) is None else str(s.get(c)) for c in cols) + " |")
    (out / "summary.md").write_text("\n".join(lines) + "\n")


# ============================================================================ commands
def cmd_preflight(args, out: Path) -> int:
    env = environment()
    c = ProcessEventCollector(registry=ProcessIdentityRegistry())
    t0 = time.perf_counter()
    c.start()
    res = {"env": env, "self_test_s": round(time.perf_counter() - t0, 3), "status": c.health.status.value,
           "detail": c.health.detail, "diagnostics": c.diagnostics()}
    c.stop()
    res["native_candidate"] = bool(not env["wsl"] and env["nspid_levels"] == 1 and res["status"] == "running")
    dump(out, "preflight.json", res)
    print(json.dumps({k: res[k] for k in ("status", "detail", "self_test_s", "native_candidate")}, indent=1))
    print("env:", json.dumps(env))
    return 0 if res["native_candidate"] else 3


def guard_native(allow: bool) -> None:
    env = environment()
    if (env["wsl"] or env["nspid_levels"] != 1) and not allow:
        raise SystemExit(f"not a native PID namespace (wsl={env['wsl']}, NSpid levels={env['nspid_levels']}); "
                         "results would not be native evidence. Use --allow-non-native only for harness debugging.")


def prepare(out: Path) -> str:
    sleeper = out / COMM
    orig.build_sleeper(sleeper)
    path = str(sleeper.resolve())
    # independent ground truth for offline rescoring (exe/cmdline targets; harness pid also in env.json)
    dump(out, "workload.json", {"sleeper": path, "comm": COMM, "harness_pid": os.getpid(),
                                "source": "workload generation (prepare)"})
    return path


def cmd_lifetimes(args, out: Path) -> int:
    sleeper = prepare(out)
    rows, raw, diags, res = [], [], [], []
    for rep in range(args.reps):
        order = list(args.modes)
        random.Random(args.seed + rep).shuffle(order)  # mode order randomised per repetition, recorded
        for mode in order:
            run = ModeRun(mode, args.interval)
            u0 = usage()
            run.start()
            reaper = Reaper(); reaper.start()
            children = []
            for label, life in LIFETIMES:
                for _ in range(args.n):
                    children.append(spawn(sleeper, life, reaper, label))
                    time.sleep(args.spacing)
            reaper.q.put(None); reaper.join()
            run.stop(drain=2 * args.interval + 0.5)
            u1 = usage()
            ev = evaluate(children, run, sleeper, "lifetime")
            for g, s in ev["summary"].items():
                rows.append((rep, mode, g, s))
            raw.append({"rep": rep, "mode": mode, "children": children, "observations": run.obs, "polls": run.polls,
                        "drain_polls": run.drain_polls, "drain": run.drain_info,
                        "kernel_events_for_children": [e for e in run.ev.kevents
                                                       if e[1] in {c["pid"] for c in children}] if run.ev else None,
                        "kernel_events_total": len(run.ev.kevents) if run.ev else None})
            dg = run.diagnostics()
            diags.append({"rep": rep, **dg, "status_samples": run.status_samples,
                          "interpreted": be.interpret_diagnostics(dg)})
            res.append({"rep": rep, "mode": mode, "harness_cpu_s": u1["cpu_s"] - u0["cpu_s"],
                        "maxrss_kb_after": u1["maxrss_kb"], "poll_wall_ms_p50": statistics.median(run.poll_wall_ms),
                        "poll_wall_ms_max": max(run.poll_wall_ms), "per_child": ev["per_child"]})
            print(f"rep {rep} {mode:8s} done: " + ", ".join(
                f"{g}: create {flat(s)['creation_captured']:.3f} full {flat(s)['full_metadata']:.3f} "
                f"dup {s['duplicate_creations']}" for g, s in ev["summary"].items()), flush=True)
    dump(out, "raw_runs.json", raw); dump(out, "diagnostics.json", diags); dump(out, "per_child_and_resources.json", res)
    dump(out, "summary.json", [{"rep": r, "mode": m, "lifetime": g, **s} for r, m, g, s in rows])
    write_md(out, "Phase 3D.2 lifetimes (sequential creation, overlapping lifetimes)", rows)
    Path(sleeper).unlink(missing_ok=True); Path(sleeper).with_suffix(".c").unlink(missing_ok=True)
    return 0


def perf_epoch(run: "ModeRun", label: str) -> dict | None:
    """Collector-wide measurement epoch (Phase 3D.5 B2). NOT restricted to benchmark children: background activity
    in the same interval is included. Work crossing a boundary is counted in the epoch in which it was recorded."""
    if run.ev is None:
        return None
    d = run.ev.diagnostics()
    return {"label": label, "t_ns": time.monotonic_ns(), "perf": d.get("perf"),
            "enrichment_attempts": d.get("enrichment_attempts"), "loss_events": d.get("loss_events"),
            "queue_dropped": d.get("queue_dropped"), "events_received": d.get("events_received")}


def cmd_concurrent(args, out: Path) -> int:
    sleeper = prepare(out)
    rows, raw, diags = [], [], []
    for mode in args.modes:
        run = ModeRun(mode, args.interval)
        u0 = usage()
        run.start()
        reaper = Reaper(); reaper.start()
        children = []
        epochs = []
        for size in (10, 50, 100):
            epochs.append(perf_epoch(run, f"before_batch{size}"))
            for b in range(args.batches):
                tag = f"batch{size}"
                for _ in range(size):  # burst: back-to-back creation, no sleep
                    children.append(spawn(sleeper, args.life, reaper, f"{args.life}", batch=tag))
                time.sleep(args.gap)
        epochs.append(perf_epoch(run, "after_last_batch"))
        reaper.q.put(None); reaper.join()
        run.stop(drain=2 * args.interval + 0.5)
        epochs.append(perf_epoch(run, "after_drain"))
        u1 = usage()
        ev = evaluate(children, run, sleeper, "batch")
        for g, s in ev["summary"].items():
            rows.append((0, mode, g, s))
        raw.append({"mode": mode, "children": children, "observations": run.obs, "polls": run.polls,
                    "drain_polls": run.drain_polls, "drain": run.drain_info,
                    "harness_cpu_s": u1["cpu_s"] - u0["cpu_s"], "maxrss_kb_after": u1["maxrss_kb"],
                    # 3d4f.3: concurrent runs now also record kernel notifications (None = collection disabled)
                    "kernel_events_for_children": [e for e in run.ev.kevents if e[1] in {c["pid"] for c in children}]
                    if run.ev else None,
                    "kernel_events_total": len(run.ev.kevents) if run.ev else None,
                    # Phase 3D.5 B2 (additive): collector-wide diagnostics at batch-size boundaries; interval
                    # distributions are derived from bucket-count differences between consecutive epochs
                    "perf_epochs": epochs if run.ev else None})
        dg = run.diagnostics()
        diags.append({**dg, "status_samples": run.status_samples, "interpreted": be.interpret_diagnostics(dg)})
        print(f"{mode:8s} done: " + ", ".join(f"{g}: create {flat(s)['creation_captured']:.3f} "
                                               f"full {flat(s)['full_metadata']:.3f} missing {s['missing_creation']}"
                                               for g, s in ev["summary"].items()),
              flush=True)
    dump(out, "raw_runs.json", raw); dump(out, "diagnostics.json", diags)
    dump(out, "summary.json", [{"mode": m, "batch": g, **s} for _, m, g, s in rows])
    write_md(out, f"Phase 3D.2 concurrent bursts (lifetime {args.life}s)", rows)
    Path(sleeper).unlink(missing_ok=True); Path(sleeper).with_suffix(".c").unlink(missing_ok=True)
    return 0


def cmd_loss(args, out: Path) -> int:
    """Bounded receive-buffer pressure: hybrid mode with a small SO_RCVBUF; bursts of short (unrecoverable) and
    1 s (reconcilable by the poller) children. At most 2 x --burst processes alive at a time."""
    sleeper = prepare(out)
    run = ModeRun("hybrid", args.interval, rcvbuf=args.rcvbuf)
    if not 0 <= args.loss_anchors <= 8:
        raise ValueError("loss anchors must be between zero and eight")
    run.ev.loss_trace, run.ev.verification_trace = [], []
    u0 = usage()
    run.start()
    socket_before = run.ev.socket_stats(force=True)
    eff = run.ev._sock.effective_rcvbuf() if run.ev._sock is not None else None
    reaper = Reaper(); reaper.start()
    children = [spawn(sleeper, 2.0 * args.batches + 3.0, reaper, "anchor") for _ in range(args.loss_anchors)]
    if children:
        time.sleep(max(0.3, 2 * args.interval))
    for b in range(args.batches):
        for _ in range(args.burst):
            children.append(spawn(sleeper, 0.001, reaper, "short_1ms", batch=f"b{b}"))
        for _ in range(args.burst):
            children.append(spawn(sleeper, 1.0, reaper, "long_1s", batch=f"b{b}"))
        time.sleep(2.0)
    reaper.q.put(None); reaper.join()
    socket_after = run.ev.socket_stats(force=True)
    run.stop(drain=2 * args.interval + 2.5)  # > recovery_s so RUNNING can return
    ev = evaluate(children, run, sleeper, "lifetime")
    d = run.diagnostics()
    statuses = [s for _, s in run.status_samples]
    result = {"requested_rcvbuf": args.rcvbuf, "effective_rcvbuf": eff, "loss_events": d["event_collector"]["loss_events"],
              "reconciliations": d["event_collector"]["reconciliations"],
              "status_sequence_compressed": [s for i, s in enumerate(statuses) if i == 0 or statuses[i - 1] != s],
              "final_status": statuses[-1] if statuses else None, "summary": ev["summary"],
              "interpretation": "loss detected if loss_events > 0 and DEGRADED appears; reconciliation evidenced by "
                                "long_1s creations whose source is 'process' (poller) while short_1ms ones are missing"}
    dump(out, "loss_result.json", result)
    dump(out, "diagnostics.json", d)
    u1 = usage()
    dump(out, "raw_runs.json", {
        "children": children, "observations": run.obs, "status_samples": run.status_samples,
        "kernel_events_for_children": [event for event in run.ev.kevents if event[1] in {c["pid"] for c in children}],
        "harness_cpu_s": u1["cpu_s"] - u0["cpu_s"], "maxrss_kb_after": u1["maxrss_kb"],
        "socket_before": socket_before, "socket_after": socket_after, "loss_trace": run.ev.loss_trace,
        "verification_trace": run.ev.verification_trace, "drain": run.drain_info})
    print(json.dumps({k: v for k, v in result.items() if k != "summary"}, indent=1))
    for g, s in ev["summary"].items():
        print(g, {k: flat(s)[k] for k in ("creation_captured", "missing_creation", "duplicate_creations")})
    Path(sleeper).unlink(missing_ok=True); Path(sleeper).with_suffix(".c").unlink(missing_ok=True)
    return 0


def _downstream_service(path: Path) -> None:
    source = path.with_suffix(".c")
    source.write_text(r"""
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
int main(void) {
    int gate[2], status = 0;
    if (pipe(gate)) return 1;
    pid_t child = fork();
    if (child < 0) return 2;
    if (!child) {
        char ready;
        close(gate[1]);
        if (read(gate[0], &ready, 1) != 1) _exit(3);
        close(gate[0]);
        execl("/bin/sh", "sh", "-c", "sleep 0.4; exit 0", (char *)0);
        _exit(4);
    }
    close(gate[0]);
    printf("%d\n", (int)child);
    fflush(stdout);
    if (getchar() != EOF && write(gate[1], "x", 1) != 1) status = 5;
    close(gate[1]);
    int result = 0;
    return waitpid(child, &result, 0) == child && WIFEXITED(result) && !WEXITSTATUS(result) ? status : 6;
}
""")
    tool = shutil.which("cc") or shutil.which("gcc")
    if not tool:
        raise RuntimeError("a C compiler is required for the test-owned service workload")
    subprocess.run([tool, "-O2", "-o", str(path), str(source)], check=True, timeout=30)


def cmd_downstream(args, out: Path) -> int:
    """Verify two controlled process scenarios through the actual runtime and SQLite readback."""
    import select
    from downstream_eval import read_sqlite, verify_downstream
    from sentinel.config import SentinelConfig
    from sentinel.runtime import SentinelRuntime

    if not 1 <= args.n <= 40:
        raise ValueError("downstream workload must generate 1 to 40 children per rule")
    observations, events, detections = [], [], []
    database = (out / "sentinel.db").resolve()
    with tempfile.TemporaryDirectory(prefix="sentinel-downstream-") as tmp:
        service = Path(tmp) / "nginx"
        sleeper = Path(tmp) / "untrusted" / COMM
        sleeper.parent.mkdir()
        _downstream_service(service)
        orig.build_sleeper(sleeper)
        cfg = SentinelConfig.model_validate({"collectors": {"poll_interval_seconds": args.interval},
                                             "storage": {"path": str(database)},
                                             "detection": {"untrusted_exec_prefixes": [str(sleeper.parent) + "/"]},
                                             "policy": {"enforcement": {"mode": "audit"}}})
        registry = ProcessIdentityRegistry()
        connector = InstrumentedEventCollector(registry=registry, **COLLECTOR_KW)
        runtime = SentinelRuntime(cfg, collectors=[connector, ProcessCollector(registry=registry)])
        translate = runtime.normalizer.translate

        def capture(obs):
            observations.append({"kind": obs.kind, "data": obs.data, "collector": obs.collector,
                                 "observed_at": obs.observed_at.isoformat()})
            return translate(obs)

        runtime.normalizer.translate = capture
        runtime.fabric.subscribe("downstream-recorder", lambda e: events.append(e.model_dump(mode="json")), causal=True)
        runtime.detection.add_listener(lambda d: detections.append(d.to_dict()))
        children = []
        runtime.start()
        try:
            if connector.health.status is not CollectorStatus.RUNNING:
                raise RuntimeError(f"event collector unavailable: {connector.health.detail}")
            reaper = Reaper()
            reaper.start()
            try:
                for _ in range(args.n):
                    child = spawn(str(sleeper), args.life, reaper, "SEN-006")
                    children.append({**child, "rule": "SEN-006", "expected_name": COMM, "_reaped": child})
                    time.sleep(0.03)
            finally:
                reaper.q.put(None)
                reaper.join(timeout=10)
            for child in children:
                child["t_reap_ns"] = child.pop("_reaped")["t_reap_ns"]
            for _ in range(args.n):
                spawn_time = time.monotonic_ns()
                with subprocess.Popen([str(service)], text=True, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE) as owned:
                    try:
                        if not select.select([owned.stdout], [], [], 3)[0]:
                            raise TimeoutError("test-owned service did not report its child")
                        pid = int(owned.stdout.readline())
                        child = {"pid": pid, "rule": "SEN-003", "expected_ppid": owned.pid,
                                 "parent_starttime": read_gt(owned.pid)["gt_starttime"],
                                 **read_gt(pid), "expected_name": None, "t_spawn_ns": spawn_time}
                        owned.stdin.write("x\n")
                        owned.stdin.flush()
                        deadline = time.monotonic() + 0.2
                        while time.monotonic() < deadline:
                            try:
                                image = os.readlink(f"/proc/{pid}/exe")
                            except OSError:
                                break
                            if image == os.path.realpath("/bin/sh"):
                                sampled = read_gt(pid)
                                if sampled["gt_starttime"] == child["gt_starttime"]:
                                    child["expected_name"] = sampled["gt_comm"]
                                break
                            time.sleep(0.005)
                        owned.communicate(timeout=3)
                        if owned.returncode:
                            raise RuntimeError(f"test-owned service exited with {owned.returncode}")
                        children.append({**child, "t_reap_ns": time.monotonic_ns()})
                    finally:
                        if owned.poll() is None:
                            owned.terminate()
            time.sleep(max(0.2, args.interval * 2))
        finally:
            runtime.stop(timeout=10)
    graph = runtime.context.graph
    snapshot = runtime.status()
    runtime.storage.close()
    sqlite, executed = read_sqlite(database)
    raw = {"children": children, "expected_per_rule": args.n, "kernel": connector.kevents,
           "observations": observations, "events": events, "detections": detections,
           "nodes": {key: node.to_dict() for key, node in graph.nodes.items()},
           "edges": [edge.to_dict() for key in graph.nodes for edge in graph.out_edges(key)],
           "sqlite": sqlite, "executed_responses": executed, "status": snapshot,
           "collector_pending": connector.diagnostics()["queue"]["depth"], "configuration": cfg.model_dump(mode="json")}
    dump(out, "downstream_raw.json", raw)
    summary = verify_downstream(raw)
    dump(out, "summary.json", summary)
    print(json.dumps(summary, indent=1))
    return 0 if summary["passed"] else 2


def cmd_stability(args, out: Path) -> int:
    """Bounded hybrid runtime churn with sampled RSS and observable delivery limits."""
    from sentinel.config import SentinelConfig
    from sentinel.runtime import SentinelRuntime
    from sentinel.storage import Storage

    if not 10 <= args.duration <= 300:
        raise ValueError("stability duration must be between 10 and 300 seconds")
    cfg = SentinelConfig.model_validate({"collectors": {"poll_interval_seconds": args.interval},
                                         "policy": {"enforcement": {"mode": "audit"}}})
    registry = ProcessIdentityRegistry()
    connector = ProcessEventCollector(registry=registry, instrument=False)
    poller = ProcessCollector(registry=registry)
    runtime = SentinelRuntime(cfg, [connector, poller], Storage(out / "stability.db"))
    sleeper = prepare(out)
    interval_s, burst = 2, 8
    bursts = args.duration // interval_s
    rows, children = [], []
    reaper = Reaper()
    runtime.start()
    reaper.start()
    start = time.monotonic()
    try:
        if connector.health.status is not CollectorStatus.RUNNING:
            raise RuntimeError(f"event collector unavailable: {connector.health.detail}")
        for stride in range(bursts):
            for _ in range(burst):
                children.append(spawn(sleeper, 0.25, reaper, "stability"))
            time.sleep(max(0.0, min(interval_s, start + (stride + 1) * interval_s - time.monotonic())))
            rss = next((int(line.split()[1]) for line in Path("/proc/self/status").read_text().splitlines()
                        if line.startswith("VmRSS:")), None)
            status = runtime.status()
            diag = connector.diagnostics()
            rows.append({"elapsed_s": time.monotonic() - start, "rss_kib": rss, "usage": usage(),
                         "tracks": diag["tracked"], "track_capacity": connector.max_tracks,
                         "queue": diag["queue"], "reconciliation": diag["reconciliation"],
                         "registry": registry.snapshot(), "fabric": status["fabric"],
                         "storage": status["storage"]["delivery"], "loop_errors": status["loop_errors"]})
    finally:
        reaper.q.put(None)
        reaper.join(timeout=10)
        runtime.stop(timeout=10)
    payload = {"schema": "phase3d8-stability-v1", "children": children, "samples": rows,
               "configured_duration_s": args.duration, "burst": burst, "burst_interval_s": interval_s,
               "status": runtime.status(), "final_collector": connector.diagnostics(),
               "shutdown_completed": runtime.shutdown_status["state"] == "complete"}
    dump(out, "stability.json", payload)
    runtime.storage.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["preflight", "lifetimes", "concurrent", "loss", "downstream", "stability"])
    ap.add_argument("--out-root", default=str(ROOT / "benchmark-results"))
    ap.add_argument("--interval", type=float, default=0.5, help="collector poll interval (runtime default 0.5 s)")
    ap.add_argument("--n", type=int, default=200, help="processes per lifetime (lifetimes) / per scenario (downstream)")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--spacing", type=float, default=0.025, help="seconds between sequential creations")
    ap.add_argument("--seed", type=int, default=20261125)
    ap.add_argument("--batches", type=int, default=5)
    ap.add_argument("--gap", type=float, default=1.0, help="seconds between concurrent bursts")
    ap.add_argument("--life", type=float, default=0.005, help="child lifetime for concurrent/downstream")
    ap.add_argument("--burst", type=int, default=100, help="loss: children per burst kind")
    ap.add_argument("--loss-anchors", type=int, default=0)
    ap.add_argument("--duration", type=int, default=90)
    ap.add_argument("--rcvbuf", type=int, default=4096, help="loss: requested SO_RCVBUF")
    ap.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    ap.add_argument("--revision", default=None, help="caller-supplied source revision label (recorded as given)")
    ap.add_argument("--collector-instrumentation", choices=["on", "off"], default="on",
                    help="Phase 3D.5: ProcessEventCollector performance instrumentation (default on)")
    ap.add_argument("--allow-non-native", action="store_true",
                    help="harness debugging only: results are NOT native evidence (recorded in env.json)")
    args = ap.parse_args(argv)
    if not sys.platform.startswith("linux"):
        raise SystemExit("Linux only")
    if args.cmd == "downstream" and args.n == 200:
        args.n = 20
    if args.cmd != "preflight":
        guard_native(args.allow_non_native)
    COLLECTOR_KW["instrument"] = args.collector_instrumentation == "on"
    out = new_outdir(Path(args.out_root), args.cmd)
    dump(out, "env.json", environment())
    dump(out, "config.json", {**vars(args), "lifetimes": LIFETIMES, "modes": MODES,
                              "methodology_version": be.METHODOLOGY_VERSION,
                              "output_schema_version": be.OUTPUT_SCHEMA_VERSION,
                              "experiment_id": out.name, "revision_caller_supplied": args.revision,
                              # Phase 3D.5B (additive): collector performance instrumentation is active by default
                              # and reported under diagnostics.json event_collector.perf (userspace monotonic
                              # durations; distinct from the receipt-based latency in summary.json)
                              "collector_perf_instrumentation": args.collector_instrumentation == "on",
                              "collector_lock_architecture": getattr(pe_mod, "PERF_ARCHITECTURE", None),
                              # Phase 3D.5 B2 provenance: which implementation was actually bound
                              "collector_module_file": os.path.relpath(pe_mod.__file__, ROOT),
                              "collector_class": f"{ProcessEventCollector.__module__}.{ProcessEventCollector.__name__}",
                              "modes_available": list(MODES), "modes_requested": list(args.modes),
                              "source_sha256": source_hashes(), "drain": {"fixed_s": "2*interval+0.5 (cmd-specific)",
                                                                          "max_drain_polls": 10}})
    print(f"output: {out}", flush=True)
    write_status(out, "running")
    try:
        rc = {"preflight": cmd_preflight, "lifetimes": cmd_lifetimes, "concurrent": cmd_concurrent,
              "loss": cmd_loss, "downstream": cmd_downstream, "stability": cmd_stability}[args.cmd](args, out)
    except KeyboardInterrupt:
        write_status(out, "interrupted")
        raise
    except BaseException as exc:
        write_status(out, "failed", error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        # 'modes' in config.json is the list of AVAILABLE modes (historical key); this file records what ran
        (out / "execution.json").write_text(json.dumps({"modes_requested": list(args.modes),
                                                        "executed": EXECUTED}, indent=1))
    # 'complete' only for exit code 0; a non-zero code (e.g. preflight: not a native candidate) is
    # 'finished_nonzero' so it is never mistaken for a successful experiment.
    write_status(out, "complete" if rc == 0 else "finished_nonzero", exit_code=rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
