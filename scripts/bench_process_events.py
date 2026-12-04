"""Phase 3C controlled experiment: kernel event capture vs metadata enrichment vs polling, by process lifetime.

WHAT THIS IS: a measurement harness, NOT the production path. In environments where ProcessEventCollector's
namespace self-test fails (WSL2, containers) the production collector refuses to publish. To still measure how
often /proc enrichment wins the race against process exit, this harness correlates ONLY ITS OWN CHILDREN:
children are spawned strictly one at a time, so the single FORK whose parent is the harness's own global tgid
(learned via an exit-code-tagged probe child) is that child. No general PID mapping is claimed or used by Sentinel.

Per child it records separately:
  lifecycle capture : FORK / EXEC / EXIT events received (exit code checked)
  enrichment        : ProcessCollector.inspect(local pid) at EXEC receipt (the collector's enrichment code)
  name / exe        : equal to the ground truth (comm 'snb_proc', exe = sleeper path)
  parent            : ppid == harness pid
  identity          : enriched starttime == ground-truth starttime read from the unreaped zombie (waitid WNOWAIT)
  polling           : a concurrent ProcessCollector polling at --poll-interval (default 0.5 s = runtime default)
                      reported a proc.exec for the same (pid, starttime)
Latencies use the kernel timestamp (CLOCK_MONOTONIC, same clock as time.monotonic_ns()).

    python scripts/bench_process_events.py --out benchmark-results/<new dir>
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import bench_collection as orig  # noqa: E402  (sleeper builder, read-only reuse)
from sentinel.collectors import ProcessCollector  # noqa: E402
from sentinel.collectors.process import OK  # noqa: E402
from sentinel.collectors.proc_connector import (ConnectorOverflow, ConnectorSocket, ExecEvent, ExitEvent,  # noqa: E402
                                                ForkEvent, decode)

LIFETIMES = [("~1ms", 0.0, 200), ("5ms", 0.005, 200), ("10ms", 0.010, 200), ("50ms", 0.050, 100),
             ("100ms", 0.100, 50), ("500ms", 0.500, 20), ("long_2s", 2.0, 10)]


def stat_starttime(pid: int) -> int | None:
    try:
        return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


class Reader(threading.Thread):
    def __init__(self, sock: ConnectorSocket, proc: ProcessCollector) -> None:
        super().__init__(daemon=True)
        self.sock, self.proc = sock, proc
        self.stop = threading.Event()
        self.self_global: int | None = None
        self.current_local: int | None = None   # local pid of the single live child (set by main thread)
        self.child_global: int | None = None
        self.rec: dict = {}
        self.enobufs = 0
        self.lock = threading.Lock()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                data = self.sock.recv(0.05)
            except ConnectorOverflow:
                self.enobufs += 1
                continue
            if not data:
                continue
            now = time.monotonic_ns()
            for ev in decode(data)[0]:
                self.handle(ev, now)

    def handle(self, ev, now: int) -> None:
        with self.lock:
            if isinstance(ev, ForkEvent) and not ev.is_thread and self.self_global is not None \
                    and ev.parent_tgid == self.self_global:
                self.child_global = ev.child_tgid
                self.rec["fork"] = True
                self.rec["fork_delivery_us"] = (now - ev.timestamp_ns) / 1e3 if ev.timestamp_ns else None
            elif isinstance(ev, ExecEvent) and self.child_global is not None and ev.tgid == self.child_global:
                self.rec["exec"] = True
                self.rec["exec_delivery_us"] = (now - ev.timestamp_ns) / 1e3 if ev.timestamp_ns else None
                local, t_wait = self.current_local, time.monotonic_ns()
                while local is None and time.monotonic_ns() - t_wait < 50_000_000:  # Popen not yet returned
                    self.lock.release(); time.sleep(0.0001); self.lock.acquire()
                    local = self.current_local
                self.rec["mapping_wait_us"] = (time.monotonic_ns() - t_wait) / 1e3
                if local is not None:
                    outcome, info, reason = self.proc.inspect(local)
                    self.rec["enrich_done_after_exec_us"] = (time.monotonic_ns() - ev.timestamp_ns) / 1e3 \
                        if ev.timestamp_ns else None
                    self.rec["enrich_outcome"] = outcome if outcome == OK else reason
                    if info is not None:
                        self.rec.update(name=info.name, exe=info.exe, ppid=info.ppid, starttime=info.starttime)
            elif isinstance(ev, ExitEvent) and not ev.is_thread and self.child_global is not None \
                    and ev.tgid == self.child_global:
                self.rec["exit"] = True
                self.rec["exit_code"] = ev.exit_code


def learn_self_global(reader: Reader) -> int:
    """Spawn 'exit 37'; the EXIT with code 37 names the child's global tgid; its FORK's parent is our global tgid."""
    seen: list = []
    orig_handle = reader.handle

    def capture(ev, now):
        seen.append(ev)
    reader.handle = capture
    p = subprocess.Popen(["/bin/sh", "-c", "exit 37"])
    p.wait()
    time.sleep(0.3)
    reader.handle = orig_handle
    ex = [e for e in seen if isinstance(e, ExitEvent) and e.exit_code == 37 and not e.is_thread]
    if len(ex) != 1:
        raise SystemExit(f"could not identify the probe child ({len(ex)} candidates)")
    fk = [e for e in seen if isinstance(e, ForkEvent) and e.child_tgid == ex[0].tgid]
    if len(fk) != 1:
        raise SystemExit("probe FORK not found")
    return fk[0].parent_tgid


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--poll-interval", type=float, default=0.5)
    ap.add_argument("--reap-immediately", action="store_true",
                    help="parent reaps at once (realistic: zombie gone immediately); ground-truth starttime is then "
                         "unavailable, so identity correctness is not measured in this mode")
    args = ap.parse_args(argv)
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        print(f"error: {out} not empty; refusing to overwrite", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    sleeper = out / orig.PROC_NAME
    orig.build_sleeper(sleeper)
    sleeper_path = str(sleeper.resolve())
    proc = ProcessCollector(emit_baseline=False)
    sock = ConnectorSocket()
    sock.open()
    reader = Reader(sock, proc)
    reader.start()
    reader.self_global = learn_self_global(reader)

    # concurrent polling baseline
    poll_seen: set = set()
    poll_stop = threading.Event()
    poller = ProcessCollector(emit_baseline=False)
    poller.start()
    poller.poll()
    poll_cpu = {"s": 0.0, "polls": 0}

    def poll_loop():
        while not poll_stop.wait(args.poll_interval):
            c0 = time.thread_time()
            for o in poller.poll():
                if o.kind == "proc.exec" and o.data["name"] == orig.PROC_NAME:
                    poll_seen.add((o.data["pid"], o.data["starttime"]))
            poll_cpu["s"] += time.thread_time() - c0
            poll_cpu["polls"] += 1
    pt = threading.Thread(target=poll_loop, daemon=True)
    pt.start()

    rows = []
    started = datetime.now(timezone.utc).isoformat()
    for label, life, n in LIFETIMES:
        for i in range(n):
            with reader.lock:
                reader.rec, reader.child_global, reader.current_local = {}, None, None
            p = subprocess.Popen([sleeper_path, str(life)])
            with reader.lock:
                reader.current_local = p.pid
            if args.reap_immediately:
                p.wait()
                gt_start = None
                time.sleep(0.005)
            else:
                os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT)  # exited, not reaped: stat still readable
                gt_start = stat_starttime(p.pid)
                time.sleep(0.005)  # let EXIT be delivered and handled before the next child
                p.wait()
            with reader.lock:
                r = dict(reader.rec)
            rows.append({"lifetime": label, "lifetime_s": life, "trial": i, "pid": p.pid, "gt_starttime": gt_start,
                         **r})
    time.sleep(2 * args.poll_interval + 0.1)
    poll_stop.set(); pt.join(); reader.stop.set(); reader.join(); sock.close()
    sleeper.unlink(missing_ok=True); sleeper.with_suffix(".c").unlink(missing_ok=True)

    me = os.getpid()
    summary = {}
    for label, life, n in LIFETIMES:
        rs = [r for r in rows if r["lifetime"] == label]

        def frac(pred):
            return sum(1 for r in rs if pred(r)) / len(rs)

        def pctl(key, q):
            v = sorted(r[key] for r in rs if r.get(key) is not None)
            return v[min(len(v) - 1, int(q * len(v)))] if v else None
        summary[label] = {
            "n": len(rs),
            "fork_captured": frac(lambda r: r.get("fork")),
            "exec_captured": frac(lambda r: r.get("exec")),
            "exit_captured": frac(lambda r: r.get("exit") and r.get("exit_code") == 0),
            "enrichment_ok": frac(lambda r: r.get("enrich_outcome") == OK),
            "name_correct": frac(lambda r: r.get("name") == orig.PROC_NAME),
            "exe_available": frac(lambda r: r.get("exe") is not None),
            "exe_correct": frac(lambda r: r.get("exe") == sleeper_path),
            "parent_correct": frac(lambda r: r.get("ppid") == me),
            "identity_correct": None if args.reap_immediately else frac(
                lambda r: r.get("starttime") is not None and r.get("starttime") == r["gt_starttime"]),
            "wrong_identity": None if args.reap_immediately else sum(
                1 for r in rs if r.get("starttime") is not None and r["starttime"] != r["gt_starttime"]),
            "wrong_name": sum(1 for r in rs if r.get("name") not in (None, orig.PROC_NAME)),
            "polling_captured": frac(lambda r: (r["pid"], r["gt_starttime"]) in poll_seen) if not args.reap_immediately
            else frac(lambda r: (r["pid"], r.get("starttime")) in poll_seen),
            "enrich_failure_reasons": {k: sum(1 for r in rs if r.get("enrich_outcome") == k)
                                       for k in {r.get("enrich_outcome") for r in rs} if k != OK},
            "exec_delivery_us_p50": pctl("exec_delivery_us", 0.5), "exec_delivery_us_p95": pctl("exec_delivery_us", 0.95),
            "enrich_done_after_exec_us_p50": pctl("enrich_done_after_exec_us", 0.5),
            "enrich_done_after_exec_us_p95": pctl("enrich_done_after_exec_us", 0.95),
            "mapping_wait_us_p95": pctl("mapping_wait_us", 0.95),
        }
    meta = {"started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
            "kind": "Phase 3C controlled enrichment experiment (harness-correlated own children; NOT the production "
                    "path, which refuses to run in this PID namespace)",
            "environment": {"kernel": platform.release(), "python": sys.version.split()[0],
                            "wsl": "microsoft" in platform.release().lower(), "cpu_count": os.cpu_count(),
                            "uid": os.getuid()},
            "poll_interval_s": args.poll_interval, "reap_immediately": args.reap_immediately, "poller_cpu_s": poll_cpu["s"], "polls": poll_cpu["polls"],
            "enobufs": reader.enobufs, "self_global_tgid": reader.self_global, "self_local_pid": me,
            "lifetimes": LIFETIMES}
    (out / "metadata.json").write_text(json.dumps(meta, indent=2))
    (out / "raw.json").write_text(json.dumps(rows, indent=1))
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    hdr = ["lifetime", "n", "fork", "exec", "exit", "enrich_ok", "name", "exe", "parent", "identity", "polling",
           "exec_deliv_p95_us", "enrich_after_exec_p50_us"]
    print(" ".join(f"{h:>9}" for h in hdr))
    for label, s in summary.items():
        keys = ("fork_captured", "exec_captured", "exit_captured", "enrichment_ok", "name_correct", "exe_correct",
                "parent_correct", "identity_correct", "polling_captured")
        cells = [label, s["n"]] + ["-" if s[k] is None else f"{s[k]:.3f}" for k in keys] + [
            f"{s['exec_delivery_us_p95']:.0f}" if s["exec_delivery_us_p95"] else "-",
            f"{s['enrich_done_after_exec_us_p50']:.0f}" if s["enrich_done_after_exec_us_p50"] else "-"]
        print(" ".join(f"{x:>9}" for x in cells))
    print("wrong identities:", {k: v["wrong_identity"] for k, v in summary.items()},
          "wrong names:", {k: v["wrong_name"] for k, v in summary.items()}, "ENOBUFS:", reader.enobufs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
