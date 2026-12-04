"""Run one controlled live measurement. Launch through the private campaign supervisor."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import resource
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from .common import PROTOCOL, mem_available, read, summarize, write

PENDING = ("collector_pending", "fabric_pending", "storage_pending")
LIFECYCLE = ("process.created", "process.exited")
API_PATHS = ("status", "workspace", "incidents?limit=6", "decisions?limit=5")


def configuration(profile, poll_seconds, watched, database):
    from sentinel.config import SentinelConfig

    contextual = profile.startswith(("context-", "managed-"))
    connector = profile in ("events", "hybrid", "context-hybrid", "managed-hybrid")
    return SentinelConfig.model_validate({
        "collectors": {"poll_interval_seconds": poll_seconds, "process": {"enabled": profile != "events"},
                       "process_events": {"enabled": connector},
                       "file": {"paths": [str(watched)]}, "network": {"enabled": False}, "usb": {"enabled": False}},
        "detection": {"behaviour": {"enabled": contextual}},
        "policy": {"evidence": {"enabled": contextual}, "enforcement": {"mode": "audit"}},
        "storage": {"path": str(database), "store_baseline_events": True},
    })


def sqlite_size(database):
    size = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            size += Path(str(database) + suffix).stat().st_size
        except FileNotFoundError:
            pass
    return size


def sample(runtime, database, start):
    self_status = Path("/proc/self/status").read_text().splitlines()
    rss = next(int(line.split()[1]) for line in self_status if line.startswith("VmRSS:"))
    counters = {"elapsed_s": time.monotonic() - start, "rss_kib": rss, "descriptors": len(os.listdir("/proc/self/fd")),
                "sqlite_bytes": sqlite_size(database) if runtime else None, "available_kib": mem_available()}
    if runtime:
        status = runtime.status()
        connector = next((c["diagnostics"] for c in status["collectors"] if c["name"] == "process_events"), {})
        counters.update(fabric_pending=status["fabric"]["pending"], storage_pending=status["storage"]["delivery"]["pending"],
                        connector_pending=connector.get("queue", {}).get("depth"),
                        events=status["storage"]["events"], loop_ms=status["last_loop_ms"])
    return counters


def safety_failure(data, safety):
    for field in ("rss_kib", "sqlite_bytes", "descriptors"):
        if data[field] is not None and data[field] > safety[field]:
            return f"safety:{field}"
    if data["available_kib"] is None or data["available_kib"] < safety["min_available_kib"]:
        return "safety:available_memory"
    return None


def capture_summary(expected, receipts):
    """Credit only unambiguous exact identities. Excess receipts remain visible."""
    indexed = {(job["pid"], job["starttime"]): job["class"] for job in expected}
    if len(indexed) != len(expected):
        raise ValueError("duplicate workload ground-truth identity")
    known = {job["pid"] for job in expected}
    counts = Counter()
    unresolved = 0
    sources = Counter()
    for receipt in receipts:
        if receipt["pid"] not in known:
            continue
        key = receipt["pid"], receipt["starttime"]
        if key not in indexed or not receipt["exact"]:
            unresolved += 1
            continue
        counts[key, receipt["kind"]] += 1
        sources[receipt["source"], receipt["kind"]] += 1
    groups = {}
    for kind in ("short", "long"):
        identities = [key for key, label in indexed.items() if label == kind]
        groups[kind] = {"eligible": len(identities)}
        for event_kind in LIFECYCLE:
            measured = [counts[key, event_kind] for key in identities]
            groups[kind][event_kind] = {"captured": sum(n > 0 for n in measured),
                                        "duplicates": sum(max(0, n - 1) for n in measured)}
    return {"classes": groups, "noncredit_pid_matches": unresolved,
            "exact_receipts_by_source_and_kind": {f"{a}/{b}": n for (a, b), n in sorted(sources.items())}}


def readback(database, expected):
    from sentinel.context.behaviour import exact_identity
    from sentinel.schema import SecurityEvent

    receipts = []
    pids = sorted({child["pid"] for child in expected})
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        integrity = [row[0] for row in db.execute("PRAGMA quick_check")] == ["ok"]
        totals = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("events", "incidents", "detections", "policy_decisions", "response_workflows")}
        totals["recorded_host_actions"] = db.execute(
            "SELECT count(*) FROM policy_decisions WHERE action='BLOCK' AND executed=1").fetchone()[0]
        for i in range(0, len(pids), 200):
            chunk = pids[i:i + 200]
            matches = db.execute(
                f"SELECT * FROM events WHERE event_type IN (?,?) AND pid IN ({','.join('?' for _ in chunk)})",
                (*LIFECYCLE, *chunk))
            for row in matches:
                fields = dict(row)
                fields.pop("category")
                fields["metadata"] = json.loads(fields["metadata"])
                event = SecurityEvent.model_validate(fields)
                receipts.append({"pid": event.pid, "starttime": event.metadata.get("starttime"),
                                 "exact": exact_identity(event) is not None, "kind": event.event_type.value,
                                 "source": event.source})
    return {"integrity": integrity, "counts": totals, "owned_capture": capture_summary(expected, receipts)}


class ManagedProbe:
    """Run the managed API and bounded dashboard-shaped HTTP reads on loopback."""

    def __init__(self, runtime, folder, refresh):
        import uvicorn
        from sentinel.api.app import create_app
        from sentinel.api.operators import OperatorDirectory

        self.done = threading.Event()
        self.latencies = []
        self.errors = 0
        self.samples = 0
        self.interval = refresh
        self.registry = OperatorDirectory(folder / "registry" / "operators.json")
        self.credential = self.registry.change("create", "benchmark-viewer", "viewer")
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}/api/"
        self.opener = build_opener(ProxyHandler({}))
        app = create_app(runtime.storage, runtime, operators=self.registry, serve_dashboard=False, session="live audit")
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False, proxy_headers=False,
                                                   limit_concurrency=32, timeout_keep_alive=5))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.listener]}, daemon=True)
        self.poller = None

    def start(self):
        self.thread.start()
        cutoff = time.monotonic() + 5
        while not self.server.started:
            if time.monotonic() > cutoff or not self.thread.is_alive():
                raise RuntimeError("managed API startup failed")
            time.sleep(0.025)
        try:
            with self.opener.open(self.url + "status", timeout=2):
                raise RuntimeError("managed read allowed without credentials")
        except HTTPError as exc:
            if exc.code != 401:
                raise

    def poll(self):
        while not self.done.is_set():
            for path in API_PATHS:
                mark = time.perf_counter()
                try:
                    req = Request(self.url + path, headers={"Authorization": "Bearer " + self.credential})
                    with self.opener.open(req, timeout=2) as response:
                        data = json.load(response)
                        if path == "status" and data["policy"]["mode"] != "audit":
                            raise ValueError("managed status was not audit")
                    self.latencies.append((time.perf_counter() - mark) * 1000)
                except (OSError, ValueError, KeyError):
                    self.errors += 1
            self.samples += 1
            self.done.wait(self.interval)

    def measure(self):
        self.poller = threading.Thread(target=self.poll, daemon=True)
        self.poller.start()

    def stop(self):
        self.done.set()
        if self.poller is not None:
            self.poller.join(timeout=9)
        self.server.should_exit = True
        if self.thread.ident is not None:
            self.thread.join(timeout=6)
        self.listener.close()
        return not self.thread.is_alive() and (self.poller is None or not self.poller.is_alive())


def run(args):
    from sentinel.runtime import SentinelRuntime

    protocol = read(PROTOCOL)
    database = args.database or args.out / "telemetry.sqlite"
    (args.out / "watched").mkdir()
    cfg = configuration(args.profile, protocol["poll_seconds"], args.out / "watched", database)
    config_record = cfg.model_dump(mode="json")
    config_record["storage"]["path"] = "<private-db>"
    config_record["collectors"]["file"]["paths"] = ["<owned-watch-directory>"]
    runtime = SentinelRuntime(cfg) if args.profile != "alone" else None
    initial_events = runtime.storage.counts()["events"] if runtime else None
    api = ManagedProbe(runtime, args.out, protocol["api_refresh_seconds"]) if args.profile.startswith("managed-") else None
    errors = []
    workload = None
    api_stopped, runtime_stopped = None, None
    stop_seconds = None
    active = None
    monitor_cpu = 0.0
    try:
        if runtime:
            runtime.start()
            if cfg.collectors.process_events.enabled and not any(
                c.name == "process_events" and c.health.status.value == "running" and c.namespace_compatible is True
                for c in runtime.collectors
            ):
                raise RuntimeError("native CN_PROC unavailable; no polling fallback is allowed for this profile")
        if api:
            api.start()
        time.sleep(protocol["warmup_seconds"])
        before_count = runtime.normalizer.translated if runtime else None
        cpu_start = time.process_time()
        child_start = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic()
        command = [sys.executable, "-B", "-m", "scripts.phase7.workload", str(args.out), args.level, str(args.seed)]
        if args.seconds:
            command += ["--seconds", str(args.seconds)]
        with (args.out / "workload.log").open("x") as log, (args.out / "samples.jsonl").open("x") as samples:
            workload = subprocess.Popen(command, stdout=log, stderr=log)
            if api:
                api.measure()
            while workload.poll() is None:
                mark = time.thread_time()
                measured = sample(runtime, database, start)
                samples.write(json.dumps(measured) + "\n")
                samples.flush()
                monitor_cpu += time.thread_time() - mark
                if reason := safety_failure(measured, protocol["safety"]):
                    raise RuntimeError(reason)
                try:
                    workload.wait(timeout=protocol["sample_seconds"])
                except subprocess.TimeoutExpired:
                    pass
        elapsed = time.monotonic() - start
        work_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
        active = {"elapsed_s": elapsed, "worker_cpu_s": time.process_time() - cpu_start,
                  "workload_cpu_s": work_cpu.ru_utime + work_cpu.ru_stime - child_start.ru_utime - child_start.ru_stime,
                  "workload_peak_rss_kib": work_cpu.ru_maxrss, "sampling_thread_cpu_s": monitor_cpu,
                  "normalized_during_active": runtime.normalizer.translated - before_count if runtime else None}
        if workload.returncode:
            raise RuntimeError("workload failed")
        time.sleep(protocol["drain_seconds"])
    except (OSError, RuntimeError, ValueError, KeyboardInterrupt) as exc:
        errors.append(str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
    finally:
        if workload is not None and workload.poll() is None:
            workload.terminate()
            try:
                workload.wait(timeout=7)
            except subprocess.TimeoutExpired:
                workload.kill()
                workload.wait(timeout=3)
        if api:
            api_stopped = api.stop()
        if runtime:
            mark = time.monotonic()
            runtime_stopped = runtime.stop()
            stop_seconds = time.monotonic() - mark
    truth_path = args.out / "truth.jsonl"
    truth = [json.loads(line) for line in truth_path.read_text().splitlines()] if truth_path.is_file() else []
    samples_path = args.out / "samples.jsonl"
    samples = [json.loads(line) for line in samples_path.read_text().splitlines()] if samples_path.is_file() else []
    counts = [job for row in truth for job in row["children"]]
    kind_counts = dict(Counter(job["class"] for job in counts))
    specification = protocol["levels"][args.level]
    expected_rounds = args.seconds // protocol["sustained"]["cadence_seconds"] if args.seconds else 1
    if len(truth) != expected_rounds or any(kind_counts.get(kind, 0) != expected_rounds * specification[kind]
                                           for kind in ("short", "long")):
        errors.append("incomplete ground truth")
    private_status = runtime.status() if runtime and runtime_stopped else None
    reduced_status = None
    saved = None
    if private_status:
        write(args.out / "runtime-status-private.json", private_status)
        connector = next((c["diagnostics"] for c in private_status["collectors"] if c["name"] == "process_events"), {})
        reduced_status = {
            "shutdown": {key: private_status["shutdown"].get(key) for key in ("state", *PENDING)},
            "delivery": private_status["delivery"], "fabric_pending": private_status["fabric"]["pending"],
            "fabric_dropped": private_status["fabric"]["dropped"], "fanout": private_status["fabric"]["fanout"],
            "storage": private_status["storage"]["delivery"], "loop_errors": private_status["loop_errors"],
            "connector": {"namespace_compatible": connector.get("namespace_compatible"),
                          "loss": connector.get("loss"), "sequence_discontinuities": connector.get("sequence", {}).get("discontinuities"),
                          "socket_drops": connector.get("transport", {}).get("socket", {}).get("drops")},
        }
        runtime.storage.close()
        saved = readback(database, counts)
    if runtime and (not saved or not saved["integrity"] or saved["counts"]["response_workflows"]
                    or saved["counts"]["recorded_host_actions"] or reduced_status["loop_errors"]
                    or any(reduced_status["shutdown"].get(key) != 0 for key in PENDING)
                    or reduced_status["delivery"]["translation_failed"] or reduced_status["delivery"]["publication_failed"]
                    or any(reduced_status["storage"][counter] for counter in ("incident_write_errors", "decision_write_errors", "flush_errors"))):
        errors.append("runtime persistence or audit gate failed")
    if api and (not api_stopped or api.errors or api.samples == 0):
        errors.append("managed endpoint gate failed")
    summaries = {key: summarize([row[key] for row in samples if row.get(key) is not None])
                 for key in ("rss_kib", "descriptors", "sqlite_bytes", "fabric_pending", "storage_pending",
                             "connector_pending", "events", "loop_ms")}
    timeline = {int(row["elapsed_s"] // 5): row for row in samples} if args.seconds else {}
    result = {"ok": not errors, "errors": errors, "profile": args.profile, "level": args.level, "seed": args.seed,
              "active": active, "samples": len(samples), "summaries": summaries, "shutdown_s": stop_seconds,
              "worker_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "status": reduced_status,
              "configuration": config_record, "initial_store_events": initial_events, "readback": saved,
              "timeline_5s": list(timeline.values()),
              "workload": {"rounds": len(truth), "classes": kind_counts, "checksums": [row["checksum"] for row in truth],
                           "launch_to_reap_s": {kind: summarize([job["launch_to_reap_s"] for job in counts
                                                                if job["class"] == kind]) for kind in ("short", "long")}},
              "api": {"cycles": api.samples, "requests": len(api.latencies), "errors": api.errors,
                      "latency_ms": summarize(api.latencies)} if api else None}
    write(args.out / "result.json", result)
    return 0 if result["ok"] else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("profile", choices=("alone", "polling", "events", "hybrid", "context-hybrid", "managed-hybrid",
                                            "context-polling", "managed-polling"))
    parser.add_argument("level", choices=("idle", "light", "moderate", "elevated"))
    parser.add_argument("seed", type=int)
    parser.add_argument("--seconds", type=int, choices=(60, 600))
    parser.add_argument("--database", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
