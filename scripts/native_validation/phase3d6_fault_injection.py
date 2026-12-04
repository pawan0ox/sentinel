#!/usr/bin/env python3
"""Deterministic Phase 3D.6G fault campaign using synthetic procfs and encoded CN_PROC notifications.

This is a correctness harness, not a kernel-loss generator. It records independent lifecycle ground truth, generated
and withheld notifications, delivered stream, queue loss, registry decisions, reconciliation actions, emitted
observations and unknown historical facts. Each invocation creates a unique output directory and never overwrites a
prior run. On native Linux it can be used by the Phase 3D.6 runner; no actual CN_PROC subscription is required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))

from sentinel.collectors import CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402
from sentinel.collectors import process_events as pe  # noqa: E402
from sentinel.collectors.base import RawObservation  # noqa: E402
from sentinel.collectors.process import (FIELD_AVAILABLE, IDENTITY_MATCH, IDENTITY_MISMATCH, IDENTITY_UNAVAILABLE,
                                         IDENTITY_UNVERIFIED,
                                         OK, VANISHED, UNREADABLE, InspectResult, ProcInfo, StatResult,
                                         parse_stat, parse_status_ids)  # noqa: E402

SCHEMA = "phase3d6-fault-results-v1"
MISSING = (("normal", ()), ("missing_fork", ("fork",)), ("missing_exec", ("exec",)),
           ("missing_exit", ("exit",)), ("missing_fork_exec", ("fork", "exec")),
           ("missing_fork_exit", ("fork", "exit")), ("missing_exec_exit", ("exec", "exit")),
           ("entire_lifetime_missing", ("fork", "exec", "exit")))


def _make_proc(root: Path, pid: int, ppid: int, name: str, start: int, state: str = "S") -> None:
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({name}) {state} {ppid} " + " ".join(["0"] * 17) +
                             f" {start} " + " ".join(["0"] * 10), encoding="ascii")
    (d / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
                              encoding="ascii")
    (d / "cmdline").write_bytes(name.encode() + b"\x00")


class SyntheticProcReader:
    """Portable reader for the harness-owned fake proc tree; it makes no claims about real descriptor semantics."""

    def __init__(self, root: Path) -> None:
        self.proc_root = Path(root)
        self._clk_tck = 100
        self._self_pid = os.getpid()

    def _read_stat(self, pid: int):
        raw = (self.proc_root / str(pid) / "stat").read_text(encoding="ascii")
        return raw, parse_stat(raw)

    def inspect_stat(self, pid: int) -> StatResult:
        try:
            _, (name, state, ppid, start) = self._read_stat(pid)
            return StatResult(OK, None, name, start, ppid, state)
        except FileNotFoundError:
            return StatResult(VANISHED, "vanished")
        except (OSError, ValueError):
            return StatResult(UNREADABLE, "malformed")

    def inspect_identity(self, pid: int, expected_starttime: int | None = None, accept=None) -> InspectResult:
        fields = {name: FIELD_AVAILABLE for name in ("name", "starttime", "ppid", "credentials", "cmdline", "exe")}
        try:
            _, (name, state, ppid, start) = self._read_stat(pid)
            if accept is not None and not accept(start, ppid, state):
                return InspectResult(UNREADABLE, None, "rejected", fields, start, "unverified", ppid, state)
            try:
                ruid, euid, rgid, egid = parse_status_ids(
                    (self.proc_root / str(pid) / "status").read_text(encoding="ascii"))
            except OSError:
                ruid = euid = rgid = egid = 1000
            raw_cmd = (self.proc_root / str(pid) / "cmdline").read_bytes()
            info = ProcInfo(pid, ppid, name, start, ruid, euid, rgid, egid,
                            raw_cmd.replace(b"\x00", b" ").decode(errors="replace").strip(), None, state)
            identity = IDENTITY_UNVERIFIED if expected_starttime is None else (
                IDENTITY_MATCH if expected_starttime == start else IDENTITY_MISMATCH)
            return InspectResult(OK, info, None, fields, start, identity, ppid, state)
        except FileNotFoundError:
            return InspectResult(VANISHED, None, "vanished", fields, None, IDENTITY_UNAVAILABLE)
        except (OSError, ValueError):
            return InspectResult(UNREADABLE, None, "malformed", fields, None, IDENTITY_UNAVAILABLE)

    def _data(self, info: ProcInfo, **extra) -> dict:
        row = {"pid": info.pid, "ppid": info.ppid, "name": info.name, "starttime": info.starttime,
               "start_time": self.start_time_iso(info.starttime), "ruid": info.ruid, "euid": info.euid,
               "rgid": info.rgid, "egid": info.egid, "cmdline": info.cmdline, "exe": info.exe,
               "state": info.state, "self": info.pid == self._self_pid}
        row.update(extra)
        return row

    def start_time_iso(self, starttime: int | None):
        if starttime is None:
            return None
        try:
            btime = int(next(line.split()[1] for line in (self.proc_root / "stat").read_text().splitlines()
                             if line.startswith("btime ")))
            return datetime.fromtimestamp(btime + starttime / self._clk_tck, timezone.utc).isoformat()
        except (OSError, StopIteration, ValueError):
            return None


def _proc_root(path: Path) -> Path:
    root = path / "proc"
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n", encoding="ascii")
    (root / "uptime").write_text("1.00 0.50\n", encoding="ascii")
    _make_proc(root, 1, 0, "init", 1)
    _make_proc(root, 100, 1, "parent", 50)
    return root


def _new_collector(root: Path, registry: ProcessIdentityRegistry | None = None, max_queue: int = 50_000,
                   reconcile_batch: int = 32, instrument: bool = False) -> ProcessEventCollector:
    c = ProcessEventCollector(root, registry=registry, max_queue=max_queue, fork_grace_s=0,
                              reconcile_batch=reconcile_batch, instrument=instrument)
    c.health.status = CollectorStatus.RUNNING
    c.proc = SyntheticProcReader(root)
    return c


def _rm_proc(root: Path, pid: int) -> None:
    shutil.rmtree(root / str(pid), ignore_errors=True)


def _emit_rows(obs) -> list[dict]:
    return [{"kind": o.kind, "data": dict(o.data), "collector": o.collector,
             "observed_at": o.observed_at.isoformat()} for o in obs]


def _source_hashes() -> dict[str, str]:
    targets = (ROOT / "sentinel" / "collectors" / "process_events.py",
               ROOT / "sentinel" / "collectors" / "process_identity.py",
               ROOT / "sentinel" / "collectors" / "process.py",
               ROOT / "scripts" / "native_validation" / Path(__file__).name)
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in targets}


def _evaluate(gt: list[dict], generated: list[dict], delivered: list[dict], emitted: list[dict], registry: dict) -> dict:
    truth_by_pid: dict[int, list[dict]] = {}
    for life in gt:
        truth_by_pid.setdefault(life["pid"], []).append(life)
    fabricated, wrong_exact, unresolved_identity = 0, 0, 0
    create_counts: dict[tuple, int] = {}
    exit_counts: dict[tuple, int] = {}
    exact = conditional = 0
    delivered_facts = {(n["pid"], n["kind"], n["timestamp_ns"]) for n in delivered}
    delivered_by_time = {(n["pid"], n["timestamp_ns"]): n for n in delivered}
    supported = 0
    unverifiable = 0
    for o in emitted:
        d = o["data"]
        pid, st = d.get("pid"), d.get("starttime")
        candidates = truth_by_pid.get(pid, [])
        source_event = delivered_by_time.get((pid, d.get("kernel_timestamp_ns")))
        is_exit = o["kind"] == "proc.exit"
        event_support = (source_event is not None and
                         (source_event["kind"] == "exit" if is_exit else
                          source_event["kind"] in ("fork", "exec")))
        if event_support:
            supported += 1
        else:
            unverifiable += 1
        if st is None:
            conditional += 1
            unresolved_identity += 1
            life = candidates[0] if len(candidates) == 1 else None
        else:
            exact += 1
            life = next((x for x in candidates if x["starttime"] == st), None)
            if life is None or (source_event is not None and source_event.get("starttime") != st):
                wrong_exact += 1
        if is_exit:
            if not event_support:
                fabricated += 1
            else:
                k = (pid, st if st is not None else "pid-only", source_event.get("life_index"))
                exit_counts[k] = exit_counts.get(k, 0) + 1
        elif not d.get("exec_transition"):
            if not event_support:
                fabricated += 1
            else:
                k = (pid, st if st is not None else "pid-only", source_event.get("life_index"))
                create_counts[k] = create_counts.get(k, 0) + 1
    duplicate_creates = sum(max(n - 1, 0) for n in create_counts.values())
    duplicate_exits = sum(max(n - 1, 0) for n in exit_counts.values())
    generated_n = len(generated)
    delivered_n = len(delivered)
    withhold = max(0, generated_n - delivered_n)
    return {"generated_notifications": generated_n, "delivered_notifications": delivered_n,
            "withheld_notifications": withhold, "intentional_filtering": 0,
            "fabricated_lifecycle_observations": fabricated, "wrong_exact_identity_attributions": wrong_exact,
            "exact_identity_observations": exact, "conditional_or_pid_only_observations": conditional,
            "unknown_identity_observations": unresolved_identity,
            "observations_with_independent_notification_support": supported,
            "observations_without_independent_notification_support": unverifiable,
            "duplicate_creations": duplicate_creates, "duplicate_exits": duplicate_exits,
            "registry_claims": registry.get("claimed", 0), "registry_suppressed": registry.get("suppressed", 0),
            "incorrect_merges": None,
            "delivered_known_facts": len(delivered_facts)}


def _run_missing_case(outdir: Path, rep: int, scenario_id: str, omit: tuple[str, ...], known_loss: bool,
                      workload_size: int, seed: int, timeout_s: float) -> dict:
    start = time.monotonic()
    work = Path(tempfile.mkdtemp(prefix="phase3d6-fi-"))
    try:
        root = _proc_root(work)
        registry = ProcessIdentityRegistry()
        c = _new_collector(root, registry)
        gt, generated, delivered = [], [], []
        actual_rows = []
        base_ts = (seed % 1_000_000) * 1000 + rep * 100_000 + 100
        for i in range(workload_size):
            if time.monotonic() - start > timeout_s:
                raise TimeoutError("scenario exceeded its configured timeout")
            pid, st = 10_000 + rep * 20_000 + i, 100 + rep * 20_000 + i
            ts = base_ts + i * 10
            life = {"index": i, "pid": pid, "starttime": st, "name": f"p{scenario_id}_{i}",
                    "fork_observed": "fork" not in omit, "exec_observed": "exec" not in omit,
                    "exit_observed": "exit" not in omit, "create_observed": bool({"fork", "exec"} - set(omit)),
                    "actual_exit": True}
            gt.append(life)
            all_events = [("fork", pc.encode_fork(100, pid, ts), ts),
                          ("exec", pc.encode_exec(pid, ts + 1), ts + 1),
                          ("exit", pc.encode_exit(pid, ts + 2), ts + 2)]
            generated.extend({"pid": pid, "kind": kind, "timestamp_ns": event_ts} for kind, _, event_ts in all_events)
            _make_proc(root, pid, 100, life["name"], st)
            for kind, payload, event_ts in all_events:
                if kind in omit:
                    continue
                if kind == "exit":
                    stat = root / str(pid) / "stat"
                    stat.write_text(stat.read_text(encoding="ascii").replace(") S ", ") Z ", 1), encoding="ascii")
                c.ingest(payload)
                delivered.append({"pid": pid, "kind": kind, "timestamp_ns": event_ts,
                                  "life_index": i, "starttime": st})
            # The actual process exits. If EXIT is withheld, a known loss lets reconciliation retire it without
            # inventing proc.exit; silent loss deliberately leaves historical uncertainty unresolved.
            # The modeled lifetime ends whether or not the EXIT notification was delivered.
            _rm_proc(root, pid)
            actual_rows.append({"pid": pid, "starttime": st, "events": [x[0] for x in all_events]})
        if known_loss and omit:
            c._mark_loss(f"injected omission {scenario_id}", "transport_enobufs")
        observations = c.poll()
        diagnostics = c.diagnostics()
        emitted = _emit_rows(observations)
        evals = _evaluate(gt, generated, delivered, emitted, registry.snapshot())
        expected = "no fabricated lifecycle; exact identity only when observed identity supports it; unknown lifetime facts remain unknown"
        status = "pass" if evals["fabricated_lifecycle_observations"] == 0 and evals["wrong_exact_identity_attributions"] == 0 else "fail"
        return {"scenario_id": scenario_id, "repetition": rep, "seed": seed, "known_loss": known_loss,
                "omitted_notification_types": list(omit), "workload_size": workload_size,
                "configuration": {"max_queue": c.max_queue, "reconcile_batch": c.reconcile_batch,
                                  "reconcile_max_attempts": c.reconcile_max_attempts},
                "expected_invariant": expected, "status": status, "elapsed_s": time.monotonic() - start,
                "ground_truth": gt,
                "notifications": {"generated": generated, "withheld": [x for x in generated if x["kind"] in omit],
                                  "delivered": delivered, "intentional_filtering": [],
                                  "transport_loss_indications": diagnostics["loss"]["by_category"]},
                "queue": diagnostics["queue"], "epochs": diagnostics["epochs"],
                "reconciliation": diagnostics["reconciliation"], "registry": registry.snapshot(),
                "emitted_observations": emitted, "unknown_historical_facts": [
                    f"{x['pid']}:{kind} was not observed" for x in gt for kind in omit],
                "evaluation": evals, "evidence": str(outdir / f"{scenario_id}-r{rep}-{int(known_loss)}.json")}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run_loss_repeat(tmp: Path, indications: int, seed: int) -> dict:
    root = _proc_root(tmp)
    reg = ProcessIdentityRegistry()
    c = _new_collector(root, reg)
    starts = []
    for i in range(indications):
        c._mark_loss(f"synthetic loss {i}", ("transport_enobufs", "socket_failure", "transport_truncation")[i % 3])
        starts.append(c._transport_epoch)
    c.poll()
    d = c.diagnostics()
    monotonic = all(a < b for a, b in zip(starts, starts[1:]))
    return {"scenario_id": "repeated_transport_loss", "seed": seed, "configuration": {"indications": indications},
            "expected_invariant": "epochs monotonic; newest boundary not completed by an older pass; categories conserved",
            "observed": {"epoch_monotonic": monotonic, "transport_epoch": d["epochs"]["transport"],
                         "transport_loss_indications": sum(d["loss"]["by_category"][k]
                                                            for k in ("transport_enobufs", "socket_failure",
                                                                      "transport_truncation")),
                         "reconciliation": d["reconciliation"], "loss_categories": d["loss"]["by_category"]},
            "status": "pass" if monotonic and d["epochs"]["transport"] == indications else "fail"}


def _run_queue_case(tmp: Path, capacity: int, workload_size: int, seed: int) -> dict:
    root = _proc_root(tmp)
    reg = ProcessIdentityRegistry()
    c = _new_collector(root, reg, max_queue=capacity)
    pids = []
    for i in range(workload_size):
        pid, st = 30_000 + i, 40_000 + i
        _make_proc(root, pid, 100, f"q{i}", st)
        c.ingest(pc.encode_fork(100, pid, seed + i * 3 + 1) + pc.encode_exec(pid, seed + i * 3 + 2))
        pids.append((pid, st))
    out = c.poll()
    diag = c.diagnostics()
    # Facts not delivered due to overflow remain claimable by a separate exact source claim.
    dropped_claims = [reg.claim("create", pid, st, source="polling") for pid, st in pids[capacity:]]
    ok = (diag["queue"]["consistent"] and diag["queue"]["dropped"] == max(0, workload_size - capacity)
          and diag["epochs"]["transport"] == 0 and all(dropped_claims))
    return {"scenario_id": "queue_overflow_registry", "seed": seed,
            "configuration": {"capacity": capacity, "workload_size": workload_size},
            "expected_invariant": "queue drops remain delivery loss and do not create registry claims",
            "observed": {"queue": diag["queue"], "epochs": diag["epochs"], "registry": reg.snapshot(),
                         "emitted": _emit_rows(out), "dropped_claims_accepted": all(dropped_claims)},
            "status": "pass" if ok else "fail"}


def _run_resource_case(tmp: Path, count: int, seed: int) -> dict:
    root = _proc_root(tmp)
    reg = ProcessIdentityRegistry(max_entries=max(100, count * 2), max_pid_entries=max(100, count * 2))
    c = _new_collector(root, reg, max_queue=max(50_000, count * 2), instrument=True)
    tracemalloc.start()
    t0 = time.perf_counter()
    for i in range(count):
        pid, st = 50_000 + i, 60_000 + i
        _make_proc(root, pid, 100, f"r{i}", st)
        c._tracks[pid] = pe._Track(pid, st, None, None, c.clock(), seed + i * 3 + 1, created=True,
                                   transport_epoch=0, verified_epoch=0)
        reg.claim("create", pid, st, source="synthetic_resource_seed")
    c._mark_loss("resource bound probe", "transport_enobufs")
    poll_durations = []
    inspected_by_poll = []
    polls_to_terminal = 0
    while polls_to_terminal < 2000:
        inspected_before = c.recon["inspected"]
        p0 = time.perf_counter()
        c.poll()
        poll_durations.append(time.perf_counter() - p0)
        inspected_by_poll.append(c.recon["inspected"] - inspected_before)
        polls_to_terminal += 1
        recovery = c.diagnostics()["reconciliation"]
        if recovery["outcome"] in ("complete", "complete_with_unresolved", "invalidated_by_newer_boundary"):
            break
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    elapsed = time.perf_counter() - t0
    d = c.diagnostics()
    perf = c.perf_snapshot()
    return {"scenario_id": "resource_bound", "seed": seed, "configuration": {"active_tracks": count,
            "reconcile_batch": c.reconcile_batch, "registry_max_entries": reg.max_entries,
            "registry_max_pid_entries": reg.max_pid_entries},
            "expected_invariant": "live tracks, registry indexes, queue, and per-poll stat inspections remain bounded",
            "observed": {"elapsed_s": elapsed, "poll_duration_s": poll_durations,
                         "poll_duration_max_s": max(poll_durations, default=None),
                         "stat_inspections_by_poll": inspected_by_poll,
                         "max_stat_inspections_in_one_poll": max(inspected_by_poll, default=0),
                         "polls_to_terminal": polls_to_terminal,
                         "tracemalloc_current_bytes": current,
                         "tracemalloc_peak_bytes": peak, "tracked": d["tracked"], "queue": d["queue"],
                         "registry": reg.snapshot(), "reconciliation": d["reconciliation"],
                         "instrumentation_enabled": perf["enabled"],
                         "reconciliation_timing": {name: perf.get("durations", {}).get(name)
                                                    for name in ("reconciliation_lock_wait",
                                                                 "reconciliation_lock_hold",
                                                                 "reconciliation_worklist_build",
                                                                 "reconciliation_stat_inspection",
                                                                 "reconciliation_result_application",
                                                                 "poll_total")}},
            "status": "pass" if d["queue"]["consistent"] and max(inspected_by_poll, default=0) <= c.reconcile_batch
            else "fail"}


def _run_pid_reuse_case(tmp: Path, seed: int) -> dict:
    outcomes = []
    for event_first in (True, False):
        with tempfile.TemporaryDirectory(prefix="phase3d6-pid-reuse-") as td:
            root = _proc_root(Path(td))
            reg = ProcessIdentityRegistry()
            c = _new_collector(root, reg)
            poller_reader = SyntheticProcReader(root)
            pid, old_start, new_start = 70_000, 80_000, 90_000
            # A existed before the gap but was only conditionally observed and not yet claimed.
            c.ingest(pc.encode_exec(pid, seed + 1))
            pending_before = len(c._out)
            c._mark_loss("PID reuse during unclaimed observation", "transport_enobufs")
            _make_proc(root, pid, 100, "replacement", new_start)
            info = poller_reader.inspect_identity(pid).info
            poll_generation = reg.continuity_generation()

            def poller_claim():
                if info is not None and reg.claim("create", pid, info.starttime,
                                                  continuity_generation=poll_generation, source="process"):
                    return [RawObservation("proc.exec", poller_reader._data(info), collector="process")]
                return []

            if event_first:
                event_obs = c.poll()
                poll_obs = poller_claim()
            else:
                poll_obs = poller_claim()
                event_obs = c.poll()
            pid_rows = [o for o in event_obs + poll_obs if o.data.get("pid") == pid]
            exact_new = any(o.data.get("starttime") == new_start and o.collector == "process" for o in pid_rows)
            conditional_old = any(o.data.get("starttime") is None and o.collector == "process_events" for o in pid_rows)
            outcomes.append({"ordering": "event_first" if event_first else "poller_first",
                             "pending_before_boundary": pending_before,
                             "observations": _emit_rows(pid_rows), "exact_new_holder_reported": exact_new,
                             "old_conditional_not_suppressed": conditional_old,
                             "registry": reg.snapshot(),
                             "pass": exact_new and conditional_old and reg.snapshot()["suppressed"] == 0,
                             "ground_truth": [{"pid": pid, "starttime": old_start, "visible_to_event_source": False},
                                              {"pid": pid, "starttime": new_start, "visible_to_poller": True}]})
    return {"scenario_id": "pid_reuse_cross_source_orderings", "seed": seed,
            "configuration": {"orderings": ["event_first", "poller_first"]},
            "expected_invariant": "a pre-boundary pid-only fact cannot suppress either exact replacement identity",
            "observed": outcomes, "status": "pass" if all(x["pass"] for x in outcomes) else "fail",
            "ground_truth": [x["ground_truth"] for x in outcomes],
            "evaluation": {"incorrect_merges": None,
                           "incorrect_merges_note": "Cross-source suppression is checked directly; broad merge count requires independent event-to-lifetime mapping."}}


def _run_provenance_race(tmp: Path, seed: int, timeout_s: float) -> dict:
    """Hold decode after ingest captures its source generation, publish a boundary, then release deterministically."""
    root = _proc_root(tmp)
    reg = ProcessIdentityRegistry()
    c = _new_collector(root, reg)
    entered, release = threading.Event(), threading.Event()
    original_decode = pe.decode_ex
    failures = []

    def blocked_decode(data):
        entered.set()
        if not release.wait(timeout_s):
            raise TimeoutError("decode release barrier timed out")
        return original_decode(data)

    pe.decode_ex = blocked_decode
    worker = threading.Thread(target=lambda: c.ingest(pc.encode_exec(71_000, seed + 1)), daemon=True)
    started = time.monotonic()
    try:
        worker.start()
        if not entered.wait(timeout_s):
            raise TimeoutError("decode entry barrier timed out")
        old_generation = reg.continuity_generation()
        c._mark_loss("boundary while datagram decode is in flight", "transport_enobufs")
        new_generation = reg.continuity_generation()
        release.set()
        worker.join(timeout_s)
        if worker.is_alive():
            frames = sys._current_frames()
            import traceback
            for thread_id, frame in frames.items():
                failures.append({"thread_id": thread_id, "stack": "".join(traceback.format_stack(frame))})
            raise TimeoutError("ingest worker did not finish after decode release")
        pending = list(c._out)
        ok = (old_generation == 0 and new_generation == 1 and len(pending) == 1
              and pending[0].continuity_generation == old_generation)
        return {"scenario_id": "boundary_during_decode", "seed": seed,
                "configuration": {"synchronization": "threading.Event barriers", "timeout_s": timeout_s},
                "expected_invariant": "observation provenance is captured at ingest entry, before a concurrent boundary",
                "observed": {"old_generation": old_generation, "new_generation": new_generation,
                             "pending_generation": pending[0].continuity_generation if pending else None,
                             "queue_depth": len(pending), "registry": reg.snapshot(),
                             "elapsed_s": time.monotonic() - started},
                "ground_truth": {"datagram_ingest_started_before_boundary": True,
                                 "event_identity": "conditional_pid_only"},
                "status": "pass" if ok else "fail"}
    except Exception as exc:
        return {"scenario_id": "boundary_during_decode", "seed": seed, "status": "fail",
                "error": f"{type(exc).__name__}: {exc}", "thread_stacks": failures,
                "expected_invariant": "barrier-controlled ingest completes and keeps pre-boundary provenance"}
    finally:
        release.set()
        pe.decode_ex = original_decode
        if worker.ident is not None:
            worker.join(timeout_s)


def run_campaign(outdir: Path, scenario: str = "all", seed: int = 20261130, workload_size: int = 8,
                 repetitions: int = 1, timeout_s: float = 30.0, loss_indications: int = 10_000,
                 queue_capacity: int = 16, resource_counts: tuple[int, ...] = (100, 400, 1000)) -> dict:
    """Run deterministic synthetic scenarios and write their raw machine-readable evidence."""
    if outdir.exists():
        if any(outdir.iterdir()):
            raise FileExistsError(f"refusing to reuse non-empty output directory: {outdir}")
    else:
        outdir.mkdir(parents=True, exist_ok=False)
    scenario_dir = outdir / "scenarios"
    scenario_dir.mkdir(exist_ok=True)
    rng = random.Random(seed)
    results = []
    order = []

    def retain(row: dict) -> None:
        results.append(row)
        key = f"{row.get('scenario_id', 'unknown')}-r{row.get('repetition', 0)}-{len(results):04d}"
        row["evidence"] = f"scenarios/{key}.json"
        (scenario_dir / f"{key}.json").write_text(json.dumps(row, indent=2, default=str), encoding="utf-8")
        if row.get("ground_truth") is not None:
            (scenario_dir / f"{key}.ground_truth.json").write_text(
                json.dumps(row["ground_truth"], indent=2, default=str), encoding="utf-8")
        progress = {"schema": SCHEMA, "state": "running", "seed": seed,
                    "completed_scenarios": len(results), "results": results}
        (outdir / "phase3d6_fault_results.partial.json").write_text(
            json.dumps(progress, indent=2, default=str), encoding="utf-8")
    if scenario in ("all", "missing-lifecycle"):
        matrix = [(n, omit, loss) for n, omit in MISSING for loss in (False, True)]
        rng.shuffle(matrix)
        for rep in range(repetitions):
            for name, omit, loss in matrix:
                case_seed = seed + rep * 1_000_003 + len(order)
                order.append({"case": name, "known_loss": loss, "repetition": rep, "seed": case_seed})
                try:
                    with tempfile.TemporaryDirectory(prefix="phase3d6-matrix-") as td:
                        retain(_run_missing_case(outdir, rep, name, omit, loss, workload_size, case_seed, timeout_s))
                except Exception as exc:
                    retain({"scenario_id": name, "repetition": rep, "seed": case_seed, "known_loss": loss,
                            "status": "fail", "error": f"{type(exc).__name__}: {exc}",
                            "expected_invariant": "scenario completes within timeout and preserves its failure record"})
    if scenario in ("all", "repeated-loss"):
        for rep in range(repetitions):
            with tempfile.TemporaryDirectory(prefix="phase3d6-loss-") as td:
                row = _run_loss_repeat(Path(td), loss_indications, seed + rep)
                row["repetition"] = rep
                retain(row)
    if scenario in ("all", "queue-overflow"):
        for rep in range(repetitions):
            for cap in sorted({1, queue_capacity, 256}):
                with tempfile.TemporaryDirectory(prefix="phase3d6-queue-") as td:
                    row = _run_queue_case(Path(td), cap, max(cap + 2, workload_size), seed + cap + rep * 1_000_003)
                    row["repetition"] = rep
                    retain(row)
    if scenario in ("all", "resource-bounds"):
        for rep in range(repetitions):
            for count in resource_counts:
                with tempfile.TemporaryDirectory(prefix="phase3d6-resource-") as td:
                    row = _run_resource_case(Path(td), count, seed + count + rep * 1_000_003)
                    row["repetition"] = rep
                    retain(row)
    if scenario in ("all", "pid-reuse"):
        for rep in range(repetitions):
            with tempfile.TemporaryDirectory(prefix="phase3d6-pid-reuse-campaign-") as td:
                row = _run_pid_reuse_case(Path(td), seed + rep)
                row["repetition"] = rep
                retain(row)
    if scenario in ("all", "boundary-races"):
        for rep in range(repetitions):
            with tempfile.TemporaryDirectory(prefix="phase3d6-boundary-race-") as td:
                row = _run_provenance_race(Path(td), seed + rep, timeout_s)
                row["repetition"] = rep
                retain(row)
    failures = [r for r in results if r.get("status") == "fail"]
    result = {"schema": SCHEMA, "scenario": scenario, "seed": seed, "repetitions": repetitions,
              "workload_size": workload_size, "timeout_s": timeout_s, "execution_order": order,
              "source_sha256": _source_hashes(), "created_at_utc": datetime.now(timezone.utc).isoformat(),
              "status": "fail" if failures else ("pass" if results else "unsupported"),
              "failure_count": len(failures), "results": results}
    p = outdir / "phase3d6_fault_results.json"
    p.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    (outdir / "phase3d6_fault_results.sha256").write_text(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n", encoding="ascii")
    return result


def _unique_outdir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = root / f"phase3d6-synthetic-{stamp}-{os.getpid()}"
    for n in range(1000):
        path = base if n == 0 else base.with_name(f"{base.name}-{n}")
        try:
            path.mkdir(exist_ok=False)
            return path
        except FileExistsError:
            pass
    raise RuntimeError("could not allocate unique output directory")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", choices=("all", "missing-lifecycle", "repeated-loss", "queue-overflow",
                                             "resource-bounds", "pid-reuse", "boundary-races"), default="all")
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--workload-size", type=int, default=8)
    ap.add_argument("--repetitions", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--loss-indications", type=int, default=10_000)
    ap.add_argument("--queue-capacity", type=int, default=16)
    ap.add_argument("--resource-counts", type=int, nargs="+", default=[100, 400, 1000])
    ap.add_argument("--out-root", type=Path, default=ROOT / "benchmark-results")
    ap.add_argument("--outdir", type=Path)
    args = ap.parse_args(argv)
    if not (1 <= args.workload_size <= 1000 and 1 <= args.repetitions <= 100 and 1 <= args.timeout <= 600
            and 1 <= args.loss_indications <= 100_000 and 1 <= args.queue_capacity <= 50_000
            and all(1 <= n <= 10_000 for n in args.resource_counts)):
        ap.error("requested workload exceeds a declared synthetic safety bound")
    out = args.outdir if args.outdir else _unique_outdir(args.out_root)
    if args.outdir is not None and out.exists():
        ap.error(f"refusing to reuse output directory: {out}")
    result = run_campaign(out, args.scenario, args.seed, args.workload_size, args.repetitions, args.timeout,
                         args.loss_indications, args.queue_capacity, tuple(args.resource_counts))
    print(json.dumps({"outdir": str(out), "status": result["status"], "results": len(result["results"]),
                      "failures": result["failure_count"]}, indent=1))
    return 0 if result["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
