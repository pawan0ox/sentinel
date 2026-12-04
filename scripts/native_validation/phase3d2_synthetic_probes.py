"""Phase 3D.2 deterministic probes for the suspected issues from the Phase 3D.1 audit.

Synthetic and environment-independent: synthetic CN_PROC messages are fed to the UNCHANGED ProcessEventCollector via
its public ``ingest()``, against a fake /proc tree in a temporary directory. No kernel, network or privileges are
used. Each probe prints OBSERVED behaviour and a classification; nothing in production code or tests is changed.

    python scripts/native_validation/phase3d2_synthetic_probes.py [--json OUT.json]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402
from sentinel.config import SentinelConfig  # noqa: E402
from sentinel.runtime import build_collectors  # noqa: E402

ME = os.getpid()


def make_proc(root: Path, pid: int, ppid: int, comm: str, start: int, exe: str | None = None) -> None:
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({comm}) S {ppid} " + " ".join(["0"] * 17) + f" {start} " + " ".join(["0"] * 10))
    (d / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
    (d / "cmdline").write_bytes(comm.encode() + b"\x00")
    if exe:
        os.symlink(exe, d / "exe")


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def fresh(root: Path, clock=None, registry=None) -> ProcessEventCollector:
    class S:
        def __init__(self):
            self.items = [pc.encode_fork(ME, 4242, 1) + pc.encode_exit(4242, 2, status=37 << 8, ppid=ME)]

        def open(self):
            pass

        def recv(self, timeout):
            return self.items.pop(0) if self.items else None

        def close(self):
            pass

    class Child:
        pid = 4242

        def wait(self, timeout=None):
            return 0
    c = ProcessEventCollector(root, registry=registry, socket_factory=S, spawn_probe=Child, clock=clock or Clock(),
                              self_test_timeout_s=0.5)
    ok, why = c.availability()
    assert ok, why
    c.health.status = CollectorStatus.RUNNING
    return c


def kinds(obs):
    return [(o.kind, o.data["pid"], o.data.get("enrichment"), bool(o.data.get("exec_transition"))) for o in obs]


def probe_r1_cross_datagram_order(root: Path) -> dict:
    """EXIT delivered in a datagram BEFORE the EXEC of the same process (kernel sends one event per datagram)."""
    c = fresh(root)
    make_proc(root, 500, 100, "bash", 600, "/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 500, 10))
    shutil.rmtree(root / "500")
    c.ingest(pc.encode_exit(500, 30))        # arrives first
    c.ingest(pc.encode_exec(500, 20))        # older kernel timestamp, arrives second
    obs = kinds(c.poll())
    creations = [o for o in obs if o[0] == "proc.exec" and not o[3]]
    return {"observed": obs, "creations_for_one_process": len(creations),
            "classification": "CONFIRMED DEFECT (deterministic)" if len(creations) > 1 else "not reproduced",
            "meaning": "a late EXEC after EXIT is treated as an unknown tgid and yields a second creation "
                       "observation for a process that already exited" if len(creations) > 1 else ""}


def probe_r3_stale_uncreated_tracks(root: Path) -> dict:
    clk = Clock()
    c = fresh(root, clock=clk)
    for pid in range(600, 650):               # FORK seen, /proc already gone, EXEC/EXIT lost
        c.ingest(pc.encode_fork(100, pid, 10))
    before = len(c._tracks)
    clk.t += 10_000                           # far beyond track_ttl_s (300 s)
    for _ in range(3):
        c.poll()
    after = len(c._tracks)
    return {"tracks_after_forks": before, "tracks_after_ttl_and_polls": after,
            "classification": "CONFIRMED DEFECT (deterministic): never pruned, bounded only by max_tracks"
            if after == before and before > 0 else "not reproduced"}


def probe_r2_lock_during_proc_reads(root: Path) -> dict:
    c = fresh(root)
    # Event enrichment calls ProcessCollector.inspect_identity() (Phase 3D.4B; inspect()/inspect_fields() delegate
    # to it but are not on the event path), so the delay is injected there; delay, read count and measurement are
    # unchanged.
    real = c.proc.inspect_identity
    entered = threading.Event()
    intercepted = []

    def slow(pid, *a, **kw):
        intercepted.append(pid)
        entered.set()                         # deterministic: ingest() is now inside the lock, in a /proc read
        time.sleep(0.05)                      # simulate a slow /proc read (50 ms)
        return real(pid, *a, **kw)
    c.proc.inspect_identity = slow
    msg = b"".join(pc.encode_fork(100, pid, 10 + i) for i, pid in enumerate(range(700, 710)))
    th = threading.Thread(target=c.ingest, args=(msg,))
    th.start()
    if not entered.wait(5):
        th.join()
        return {"classification": "INVALID PROBE: delay injection did not reach the enrichment path",
                "intercepted_reads": len(intercepted)}
    t0 = time.perf_counter()
    c.poll()
    blocked = (time.perf_counter() - t0) * 1e3
    th.join()
    return {"simulated_read_ms": 50, "reads_in_datagram": 10, "intercepted_reads": len(intercepted),
            "poll_blocked_ms": round(blocked, 1),
            "classification": "CONFIRMED DESIGN RISK (deterministic, synthetic timing): poll() waits for all /proc "
                              "reads of an in-flight datagram" if blocked > 100 else "not reproduced",
            "note": "real /proc reads are ~tens of microseconds; native impact must be measured (harness: "
                    "poll_wall_ms in per_child_and_resources.json)"}


def probe_r4_missing_timestamp_pid_reuse(root: Path) -> dict:
    c = fresh(root)
    make_proc(root, 800, 100, "a", 600, "/bin/a")
    c.ingest(pc.encode_fork(100, 800, 10) + pc.encode_exec(800, 11))
    c.ingest(pc.encode_exit(800, 0))          # invalid (zero) timestamp
    shutil.rmtree(root / "800")
    make_proc(root, 800, 100, "b", 900, "/bin/b")   # PID reused by a NEW process
    c.ingest(pc.encode_fork(100, 800, 50) + pc.encode_exec(800, 51))
    obs = kinds(c.poll())
    created_b = [o for o in obs if o[0] == "proc.exec"]
    return {"observed": obs, "late_fork_after_exit": c.c.late_fork_after_exit,
            "classification": ("CONFIRMED EDGE-CASE DEFECT (deterministic): the reused PID's FORK is dropped as "
                               "'late'; the new process is still reported via the EXEC unknown-tgid path")
            if c.c.late_fork_after_exit else "not reproduced",
            "second_process_reported": len(created_b) >= 2}


def probe_r5_events_without_poller() -> dict:
    cfg = SentinelConfig.model_validate({"collectors": {"process_events": {"enabled": True},
                                                        "process": {"enabled": False}}})
    cols = build_collectors(cfg)
    names = [c.name for c in cols]
    return {"accepted": True, "collectors": names,
            "has_poller": "process" in names,
            "classification": "CONFIRMED DESIGN LIMITATION: configuration accepted without the poller; the loss "
                              "warning still says the poller reconciles" if "process" not in names else "n/a"}


def probe_registry_pid_reuse_and_unenriched() -> dict:
    clk = Clock()
    reg = ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)
    a = reg.claim("create", 900, 100)
    b = reg.claim("create", 900, 200)            # reuse, different starttime
    c = reg.claim("create", 901, None)           # unenriched event
    d = reg.claim("create", 901, 555)            # poller within 5 s: suppressed as same process
    clk.t += 1
    e = reg.claim("create", 901, 777)            # genuine reuse within 5 s would ALSO be suppressed
    return {"reuse_distinct_starttime_emitted": a and b, "unenriched_then_poll_suppressed": c and not d,
            "reuse_within_window_suppressed": not e,
            "classification": "CONFIRMED DESIGN LIMITATION (deterministic): within unenriched_match_s a reused "
                              "PID is suppressed (pid-only match); documented trade-off" if not e else "n/a"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    res = {}
    with tempfile.TemporaryDirectory() as td:
        for name, fn in (("R1_cross_datagram_order", probe_r1_cross_datagram_order),
                         ("R3_stale_uncreated_tracks", probe_r3_stale_uncreated_tracks),
                         ("R2_lock_during_proc_reads", probe_r2_lock_during_proc_reads),
                         ("R4_missing_timestamp_pid_reuse", probe_r4_missing_timestamp_pid_reuse)):
            root = Path(td) / name
            root.mkdir()
            (root / "stat").write_text("btime 1700000000\n")
            (root / "uptime").write_text("1.00 0.50\n")
            make_proc(root, 1, 0, "init", 1, "/sbin/init")
            make_proc(root, 100, 1, "bash", 50, "/usr/bin/bash")
            res[name] = fn(root)
    res["R5_events_without_poller"] = probe_r5_events_without_poller()
    res["registry_pid_reuse_and_unenriched"] = probe_registry_pid_reuse_and_unenriched()
    for k, v in res.items():
        print(f"{k}: {v['classification']}")
        for kk, vv in v.items():
            if kk != "classification":
                print(f"    {kk}: {vv}")
    if a.json:
        p = Path(a.json)
        if p.exists():
            raise SystemExit(f"refusing to overwrite {p}")
        p.write_text(json.dumps(res, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
