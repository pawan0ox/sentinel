"""Micro-benchmarks for the USEF and the full in-process pipeline.

What each number means (and does not mean):
  * fabric-only      : publish+dispatch to N no-op consumers. Upper bound of the *bus* overhead;
                       events are pre-built, consumers do nothing.
  * event build      : cost of constructing + validating one SecurityEvent (pydantic). Paid once per
                       event regardless of consumer count - the "collect once" saving.
  * full pipeline    : the real Context + Detection + Incident + Policy + in-memory Storage on a
                       synthetic process/file mix. Realistic per-event processing ceiling.
  * procfs snapshot  : dominant collector cost per poll.
Best of 3 runs. NOT a comparison against independent per-tool pipelines (roadmap M3, E1).

    python scripts/bench_fabric.py
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel.collectors import ProcessCollector  # noqa: E402
from sentinel.config import SentinelConfig  # noqa: E402
from sentinel.fabric import EventFabric  # noqa: E402
from sentinel.runtime import SentinelRuntime  # noqa: E402
from sentinel.schema import EventType, SecurityEvent  # noqa: E402
from sentinel.storage import Storage  # noqa: E402

N = 50_000


def best(fn, runs=3):
    return max(fn() for _ in range(runs))


def fabric_only(consumers: int) -> float:
    f = EventFabric(max_buffer=N + 1)
    for i in range(consumers):
        f.subscribe(f"c{i}", lambda e: None)
    events = [SecurityEvent(event_type=EventType.FILE_MODIFIED, source="bench", target=f"/x/{i}") for i in range(N)]
    t0 = time.perf_counter()
    f.publish_many(events)
    f.dispatch()
    return N / (time.perf_counter() - t0)


def event_build() -> float:
    t0 = time.perf_counter()
    for i in range(N):
        SecurityEvent(event_type=EventType.FILE_MODIFIED, source="bench", target=f"/x/{i}", pid=i, metadata={"k": i})
    return N / (time.perf_counter() - t0)


def full_pipeline(n: int = 10_000) -> float:
    rt = SentinelRuntime(SentinelConfig(), collectors=[], storage=Storage(":memory:"))
    evs = []
    for i in range(n):
        pid = 10_000 + i
        if i % 2:
            evs.append(SecurityEvent(event_type=EventType.PROCESS_CREATED, source="bench", pid=pid, ppid=1, uid=1000,
                                     process_name="worker", metadata={"starttime": i, "exe": "/usr/bin/worker"}))
        else:
            evs.append(SecurityEvent(event_type=EventType.FILE_MODIFIED, source="bench", target=f"/data/{i % 7}/f{i}",
                                     metadata={"watch_root": f"/data/{i % 7}"}))
    t0 = time.perf_counter()
    rt.ingest(evs)
    return n / (time.perf_counter() - t0)


if __name__ == "__main__":
    for c in (1, 3, 8):
        print(f"fabric-only     consumers={c}  {best(lambda: fabric_only(c)):>10,.0f} events/s")
    print(f"event build     (pydantic)   {best(event_build):>10,.0f} events/s")
    print(f"full pipeline   (in-memory)  {best(full_pipeline):>10,.0f} events/s")
    pc = ProcessCollector(); pc.start()
    times = []
    for _ in range(3):
        t0 = time.perf_counter(); snap = pc.snapshot(); times.append((time.perf_counter() - t0) * 1000)
    print(f"procfs snapshot ({len(snap)} procs)  {min(times):.1f} ms")
