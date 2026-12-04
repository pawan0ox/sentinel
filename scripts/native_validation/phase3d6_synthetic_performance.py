#!/usr/bin/env python3
"""Controlled synthetic Phase 3D.6 userspace timing and reconciliation resource campaign."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path


class SyntheticProcReader:
    """Portable fake-proc reader. It does not emulate descriptor lifetime or real kernel scheduling."""

    def __init__(self, root: Path, process_module) -> None:
        self.proc_root = Path(root)
        self._clk_tck = 100
        self._self_pid = os.getpid()
        self.m = process_module

    def inspect_stat(self, pid):
        try:
            raw = (self.proc_root / str(pid) / "stat").read_text(encoding="ascii")
            name, state, ppid, start = self.m.parse_stat(raw)
            return self.m.StatResult(self.m.OK, None, name, start, ppid, state)
        except FileNotFoundError:
            return self.m.StatResult(self.m.VANISHED, "vanished")
        except (OSError, ValueError):
            return self.m.StatResult(self.m.UNREADABLE, "malformed")

    def inspect_identity(self, pid, expected_starttime=None, accept=None):
        fields = dict.fromkeys(self.m.METADATA_FIELDS, self.m.FIELD_AVAILABLE)
        try:
            folder = self.proc_root / str(pid)
            raw = (folder / "stat").read_text(encoding="ascii")
            name, state, ppid, start = self.m.parse_stat(raw)
            if accept is not None and not accept(start, ppid, state):
                return self.m.InspectResult(self.m.UNREADABLE, None, "rejected", fields, start,
                                             self.m.IDENTITY_UNVERIFIED, ppid, state)
            try:
                ruid, euid, rgid, egid = self.m.parse_status_ids((folder / "status").read_text(encoding="ascii"))
            except OSError:
                ruid = euid = rgid = egid = 1000
            cmd = (folder / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace").strip()
            info = self.m.ProcInfo(pid, ppid, name, start, ruid, euid, rgid, egid, cmd, None, state)
            identity = self.m.IDENTITY_UNVERIFIED if expected_starttime is None else (
                self.m.IDENTITY_MATCH if expected_starttime == start else self.m.IDENTITY_MISMATCH)
            return self.m.InspectResult(self.m.OK, info, None, fields, start, identity, ppid, state)
        except FileNotFoundError:
            return self.m.InspectResult(self.m.VANISHED, None, "vanished", fields, None,
                                        self.m.IDENTITY_UNAVAILABLE)
        except (OSError, ValueError):
            return self.m.InspectResult(self.m.UNREADABLE, None, "malformed", fields, None,
                                        self.m.IDENTITY_UNAVAILABLE)

    def _data(self, info, **extra):
        row = {"pid": info.pid, "ppid": info.ppid, "name": info.name, "starttime": info.starttime,
               "start_time": self.start_time_iso(info.starttime), "ruid": info.ruid, "euid": info.euid,
               "rgid": info.rgid, "egid": info.egid, "cmdline": info.cmdline, "exe": info.exe,
               "state": info.state, "self": info.pid == self._self_pid}
        row.update(extra)
        return row

    def start_time_iso(self, starttime):
        if starttime is None:
            return None
        try:
            btime = int(next(line.split()[1] for line in (self.proc_root / "stat").read_text().splitlines()
                             if line.startswith("btime ")))
            from datetime import datetime, timezone
            return datetime.fromtimestamp(btime + starttime / self._clk_tck, timezone.utc).isoformat()
        except (OSError, StopIteration, ValueError):
            return None


def make_proc(root: Path, pid: int, start: int, name: str, ppid: int = 100, state: str = "S") -> None:
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({name}) {state} {ppid} " + " ".join(["0"] * 17) +
                             f" {start} " + " ".join(["0"] * 10), encoding="ascii")
    (d / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
                              encoding="ascii")
    (d / "cmdline").write_bytes(name.encode() + b"\x00")


def proc_root(path: Path) -> Path:
    root = path / "proc"
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n", encoding="ascii")
    (root / "uptime").write_text("100.00 50.00\n", encoding="ascii")
    make_proc(root, 1, 1, "init", 0)
    make_proc(root, 100, 50, "parent", 1)
    return root


def pct(values, p):
    xs = sorted(values)
    return xs[max(0, min(len(xs) - 1, int((len(xs) - 1) * p)))] if xs else None


def source_hashes(source_root: Path) -> dict:
    files = ("sentinel/collectors/process_events.py", "sentinel/collectors/process_identity.py",
             "sentinel/collectors/process.py", "sentinel/collectors/proc_connector.py",
             "sentinel/collectors/base.py", "sentinel/collectors/perf_stats.py",
             "sentinel/config.py", "sentinel/runtime.py")
    return {rel: hashlib.sha256((source_root / rel).read_bytes()).hexdigest() for rel in files}


def load_source(source_root: Path):
    for name in list(sys.modules):
        if name == "sentinel" or name.startswith("sentinel."):
            del sys.modules[name]
    resolved = str(source_root.resolve())
    sys.path[:] = [entry for entry in sys.path if entry != resolved]
    sys.path.insert(0, resolved)
    from sentinel.collectors import CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry
    from sentinel.collectors import process_events as pe
    from sentinel.collectors import proc_connector as pc
    from sentinel.collectors import process as pm
    return CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry, pe, pc, pm


def new_collector(root, registry, event_class, status, reader, instrument=False, max_tracks=100_000):
    c = event_class(root, registry=registry, fork_grace_s=0, instrument=instrument, max_tracks=max_tracks)
    c.proc = reader
    c.health.status = status.RUNNING
    return c


def ingestion_case(source_root: Path, workload: int, repetitions: int, instrument: bool) -> dict:
    status, event_class, registry_class, pe, pc, pm = load_source(source_root)
    measurements = []
    per_event = []
    for rep in range(repetitions):
        with tempfile.TemporaryDirectory(prefix="phase3d6-perf-ingest-") as td:
            root = proc_root(Path(td))
            reg = registry_class()
            c = new_collector(root, reg, event_class, status, SyntheticProcReader(root, pm), instrument)
            latencies = []
            base = (rep + 1) * 10_000_000
            for i in range(workload):
                pid, st, ts = 10_000 + i, 1_000 + i, base + i * 10 + 10
                make_proc(root, pid, st, f"p{i}")
                t0 = time.perf_counter_ns()
                c.ingest(pc.encode_fork(100, pid, ts))
                t1 = time.perf_counter_ns()
                c.ingest(pc.encode_exec(pid, ts + 1))
                t2 = time.perf_counter_ns()
                stat = root / str(pid) / "stat"
                stat.write_text(stat.read_text(encoding="ascii").replace(") S ", ") Z ", 1), encoding="ascii")
                c.ingest(pc.encode_exit(pid, ts + 2))
                t3 = time.perf_counter_ns()
                latencies.extend(((t1 - t0), (t2 - t1), (t3 - t2)))
            emitted = c.poll()
            diag = c.diagnostics()
            event_median = statistics.median(latencies) if latencies else None
            event_mean = statistics.mean(latencies) if latencies else None
            per_event.extend(latencies)
            measurements.append({"repetition": rep, "notifications": workload * 3,
                                 "observation_count": len(emitted), "elapsed_ns": sum(latencies),
                                 "per_notification_median_ns": event_median,
                                 "per_notification_mean_ns": event_mean,
                                 "queue": diag["queue"], "registry": reg.snapshot(),
                                 "instrumentation_enabled": instrument})
    rep_medians = [x["per_notification_median_ns"] for x in measurements]
    rep_means = [x["per_notification_mean_ns"] for x in measurements]
    return {"source_sha256": source_hashes(source_root), "configuration": {"workload": workload,
            "repetitions": repetitions, "instrumentation": "on" if instrument else "off"},
            "per_repetition": measurements,
            "per_notification_ns": {
                "repetition_median_ns": {"median": statistics.median(rep_medians) if rep_medians else None,
                                         "min": min(rep_medians) if rep_medians else None,
                                         "max": max(rep_medians) if rep_medians else None,
                                         "n": len(rep_medians)},
                "repetition_mean_ns": {"median": statistics.median(rep_means) if rep_means else None,
                                       "min": min(rep_means) if rep_means else None,
                                       "max": max(rep_means) if rep_means else None,
                                       "n": len(rep_means)},
                "pooled_event_sample_diagnostics": {"median": statistics.median(per_event) if per_event else None,
                                                     "min": min(per_event) if per_event else None,
                                                     "max": max(per_event) if per_event else None,
                                                     "p95_nearest_rank": pct(per_event, .95),
                                                     "n": len(per_event)}}}


def bounded_cost_case(source_root: Path, loss_n: int, diagnostic_n: int, registry_n: int,
                      repetitions: int) -> dict:
    status, event_class, registry_class, pe, pc, pm = load_source(source_root)
    rows = []
    for rep in range(repetitions):
        with tempfile.TemporaryDirectory(prefix="phase3d6-perf-cost-") as td:
            root = proc_root(Path(td))
            reg = registry_class()
            c = new_collector(root, reg, event_class, status, SyntheticProcReader(root, pm), False)
            t0 = time.perf_counter_ns()
            for _ in range(loss_n):
                c._mark_loss("synthetic repeated loss", "transport_enobufs")
            loss_elapsed = time.perf_counter_ns() - t0
            t0 = time.perf_counter_ns()
            for _ in range(diagnostic_n):
                c.diagnostics()
            diagnostics_elapsed = time.perf_counter_ns() - t0
            t0 = time.perf_counter_ns()
            for i in range(registry_n):
                reg.claim("create", 100_000 + i, 200_000 + i, source="synthetic_performance")
            registry_elapsed = time.perf_counter_ns() - t0
            rows.append({"repetition": rep, "loss_per_indication_ns": loss_elapsed / loss_n,
                         "diagnostic_per_snapshot_ns": diagnostics_elapsed / diagnostic_n,
                         "registry_per_claim_ns": registry_elapsed / registry_n,
                         "final_epochs": c._transport_epoch, "registry": reg.snapshot()})

    def run_level_summary(key: str) -> dict:
        values = [row[key] for row in rows]
        return {"median": statistics.median(values) if values else None,
                "min": min(values) if values else None, "max": max(values) if values else None,
                "n": len(values)}

    return {"source_sha256": source_hashes(source_root), "instrumentation_enabled": False,
            "configuration": {"repetitions": repetitions, "loss_indications_per_rep": loss_n,
                              "diagnostic_snapshots_per_rep": diagnostic_n,
                              "registry_exact_claims_per_rep": registry_n},
            "per_repetition": rows,
            "loss_indications_per_indication_ns": run_level_summary("loss_per_indication_ns"),
            "diagnostic_snapshots_per_snapshot_ns": run_level_summary("diagnostic_per_snapshot_ns"),
            "registry_exact_claims_per_claim_ns": run_level_summary("registry_per_claim_ns")}


def reconciliation_case(source_root: Path, count: int, rep: int, instrument: bool = False) -> dict:
    status, event_class, registry_class, pe, pc, pm = load_source(source_root)
    with tempfile.TemporaryDirectory(prefix="phase3d6-perf-reconcile-") as td:
        root = proc_root(Path(td))
        c = new_collector(root, None, event_class, status, SyntheticProcReader(root, pm), instrument,
                          max_tracks=count + 10)
        tracemalloc.start()
        for i in range(count):
            pid, st = 20_000 + i, 30_000 + i
            make_proc(root, pid, st, f"r{i}")
            c._tracks[pid] = pe._Track(pid, st, None, None, c.clock(), i + 1, created=True,
                                       transport_epoch=0, verified_epoch=0)
        c._mark_loss("reconciliation work bounds", "transport_enobufs")
        durations, inspected_deltas = [], []
        for poll_index in range(2000):
            before = c.recon["inspected"]
            t0 = time.perf_counter_ns()
            c.poll()
            durations.append(time.perf_counter_ns() - t0)
            inspected_deltas.append(c.recon["inspected"] - before)
            snap = c.loss_pressure_snapshot()
            reconciliation = snap.get("reconciliation", {})
            outcome = reconciliation.get("outcome") or snap.get("recovery", {}).get("current_state_reconciliation")
            if outcome in ("complete", "complete_with_unresolved"):
                break
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        d = c.loss_pressure_snapshot()
        reconciliation = d.get("reconciliation", {})
        outcome = reconciliation.get("outcome") or d.get("recovery", {}).get("current_state_reconciliation")
        return {"scenario_id": "reconciliation_resource_bounds", "repetition": rep,
                "configuration": {"active_tracks": count, "batch": c.reconcile_batch,
                                  "instrumentation": instrument},
                "poll_duration_ns": {"median": statistics.median(durations) if durations else None,
                                     "min": min(durations) if durations else None,
                                     "max": max(durations) if durations else None,
                                     "p95_nearest_rank": pct(durations, .95), "n": len(durations)},
                "polls_required": len(durations), "inspected_per_poll_max": max(inspected_deltas, default=0),
                "inspected_total": d["reconciliation"]["inspected"],
                "worklist_size_at_completion": reconciliation.get("pending_tracks"),
                "reconciliation_outcome": outcome,
                "unresolved_tracks": reconciliation.get("affected_tracks_unresolved_at_completion",
                                                            reconciliation.get("unresolved_at_completion")),
                "live_track_count": len(c._tracks), "tracemalloc_current_bytes": current,
                "tracemalloc_peak_bytes": peak,
                "reconciliation_timing": c.perf_snapshot().get("durations") if instrument else None}


def run(outdir: Path, sources: dict[str, Path], seed: int, repetitions: int, workload: int,
        resource_counts: tuple[int, ...], loss_n: int) -> dict:
    outdir.mkdir(parents=True, exist_ok=False)
    sources_doc = {name: {"root": str(root), "sha256": source_hashes(root)} for name, root in sources.items()}
    ingestion, bounded, reconciliation = [], [], []
    for name, root in sources.items():
        for instrument in (False, True):
            ingestion.append({"implementation": name,
                              **ingestion_case(root, workload, repetitions, instrument)})
        bounded.append({"implementation": name,
                        **bounded_cost_case(root, loss_n, 1000, workload * 10, repetitions)})
        for count in resource_counts:
            reps = repetitions if count <= 1000 else 1
            for rep in range(reps):
                reconciliation.append({"implementation": name,
                                       **reconciliation_case(root, count, rep, instrument=False)})
        if 400 in resource_counts:
            reconciliation.append({"implementation": name,
                                   **reconciliation_case(root, 400, 0, instrument=True)})
    result = {"schema": "phase3d6-synthetic-performance-v1", "created_at_utc": datetime.now(timezone.utc).isoformat(),
              "execution_environment": {"platform": platform.platform() if hasattr(platform, "platform") else os.name,
                                        "native_linux": sys.platform.startswith("linux"),
                                        "classification": "synthetic userspace only; not native kernel performance"},
              "seed": seed, "repetitions": repetitions, "workload_size": workload,
              "sources": sources_doc, "ingestion": ingestion, "bounded_costs": bounded,
              "reconciliation": reconciliation,
              "limitations": ["Synthetic proc reader omits real descriptor-relative semantics and kernel scheduling.",
                              "WSL2 or Windows timing is not native Linux performance.",
                              "Phase 3D.5 and Batch 1 source snapshots were not reconstructed in this run."]}
    p = outdir / "phase3d6_synthetic_performance.json"
    p.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    (outdir / "phase3d6_synthetic_performance.sha256").write_text(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n", encoding="ascii")
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--outdir", type=Path, required=True)
    ap.add_argument("--source", action="append", required=True, help="NAME=absolute source root; repeat")
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--repetitions", type=int, default=5)
    ap.add_argument("--workload", type=int, default=200)
    ap.add_argument("--resource-counts", type=int, nargs="+", default=[100, 400, 1000, 5000, 10000])
    ap.add_argument("--loss-indications", type=int, default=10_000)
    args = ap.parse_args(argv)
    sources = {}
    for value in args.source:
        name, path = value.split("=", 1)
        sources[name] = Path(path).resolve()
    try:
        result = run(args.outdir, sources, args.seed, args.repetitions, args.workload,
                     tuple(args.resource_counts), args.loss_indications)
    except BaseException as exc:
        args.outdir.mkdir(parents=True, exist_ok=True)
        failure = {"schema": "phase3d6-synthetic-performance-failure-v1",
                   "created_at_utc": datetime.now(timezone.utc).isoformat(),
                   "status": "fail", "error": f"{type(exc).__name__}: {exc}",
                   "source_roots": [str(x.split("=", 1)[1]) for x in args.source],
                   "seed": args.seed, "repetitions": args.repetitions,
                   "workload": args.workload, "resource_counts": args.resource_counts}
        (args.outdir / "failure.json").write_text(json.dumps(failure, indent=2), encoding="utf-8")
        print(json.dumps(failure, indent=1))
        return 2
    print(json.dumps({"status": "complete", "outdir": str(args.outdir),
                      "sources": list(sources), "reconciliation_rows": len(result["reconciliation"])}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
