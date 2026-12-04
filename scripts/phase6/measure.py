"""Small repeated in-process ASGI and dashboard build comparison using synthetic rows."""
import argparse
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
import platform
import resource
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns


def measure_worker(source, mode):
    sys.path.insert(0, str(source))
    from fastapi.testclient import TestClient
    from sentinel.api.app import create_app
    from sentinel.schema import SecurityEvent
    from sentinel.storage import Storage

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with TemporaryDirectory(prefix="sentinel-policy-metrics-") as folder:
        base = Path(folder)
        storage = Storage(base / "fixtures.db")
        for i in range(12_000):
            storage.store_event(SecurityEvent(event_id=f"sample-{i:05}", event_type="process.created",
                                              pid=50 + i % 40, ppid=1, source="process_events", process_name="fixture",
                                              timestamp=start + timedelta(milliseconds=i // 4),
                                              metadata={"starttime": i // 500, "identity": "exact", "cmdline": "modelled argument"},
                                              target="/synthetic/bin/fixture"))
            if (i + 1) % 1000 == 0:
                storage.flush()
        if mode == "candidate":
            from sentinel.api.operators import OperatorDirectory
            registry = OperatorDirectory(base / "keys" / "registry.json")
            token = registry.change("create", "sample", "viewer")
            app = create_app(storage, operators=registry, serve_dashboard=False)
            paths = ["/api/event-page?limit=50", "/api/event-page?limit=50&pid=51&starttime=22"]
        else:
            token = None
            app = create_app(storage, serve_dashboard=False)
            paths = ["/api/events?limit=50"]
        result = []
        with TestClient(app, base_url="http://127.0.0.1") as client:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            for path in paths:
                for _ in range(5):
                    assert client.get(path, headers=headers).status_code == 200
                samples = []
                start_cpu = process_time_ns()
                for _ in range(60):
                    start_wall = perf_counter_ns()
                    response = client.get(path, headers=headers)
                    samples.append((perf_counter_ns() - start_wall) / 1e6)
                    assert response.status_code == 200
                cpu = (process_time_ns() - start_cpu) / 1e6
                result.append({"path": path, "median_ms": median(samples), "p95_ms": sorted(samples)[56],
                               "cpu_ms_per_60_requests": cpu, "bytes": len(response.content), "requests": len(samples)})
        result_map = {"queries": result, "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        storage.close()
        return result_map


def assets(dist):
    files = sorted(p for p in (dist / "assets").iterdir() if p.suffix in (".js", ".css"))
    return [{"file": p.name, "bytes": p.stat().st_size, "gzip_bytes": len(gzip.compress(p.read_bytes(), mtime=0)),
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("baseline_dist", type=Path)
    parser.add_argument("candidate_dist", type=Path)
    parser.add_argument("--worker", choices=("baseline", "candidate"))
    args = parser.parse_args()
    sources = {"baseline": args.baseline, "candidate": args.candidate}
    if args.worker:
        print(json.dumps(measure_worker(sources[args.worker], args.worker)))
        return
    runs = {mode: [] for mode in sources}
    for repetition in range(5):
        for mode in (tuple(sources) if repetition % 2 == 0 else tuple(reversed(sources))):
            command = [sys.executable, "-B", __file__, str(args.baseline), str(args.candidate), str(args.baseline_dist),
                       str(args.candidate_dist), "--worker", mode]
            runs[mode].append(json.loads(subprocess.check_output(command, timeout=30)))
    print(json.dumps({"synthetic_rows": 12_000, "kernel": platform.release(), "python": platform.python_version(),
                      "repetitions": runs, "build": {k: assets(getattr(args, f"{k}_dist")) for k in sources},
                      "aggregation_note": "ASGI request latency includes serialization. Peak RSS covers the whole worker, not the live runtime."},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
