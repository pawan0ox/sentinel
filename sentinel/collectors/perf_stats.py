"""Bounded, lock-free performance instrumentation for the event collector (Phase 3D.5B; Batch 2 corrections).

``DurationHist`` is a fixed log2 histogram of nanosecond durations: 64 integer buckets plus exact count / sum / min /
max. Bucket ``i`` holds values whose ``int.bit_length()`` is ``i``: bucket 0 = {0}, bucket i = [2^(i-1), 2^i - 1] ns.
Values >= 2^62 ns (~146 years) saturate into bucket 63 (counted, never dropped; min/max/sum stay exact). Memory is
O(1) per histogram; recording is O(1) with no allocation and no lock.

Concurrency contract (Batch 2):
* Every histogram has exactly ONE writer thread (documented at each use site). The writer brackets each record with
  a sequence counter (odd while writing). ``snapshot()`` copies the fields and retries (bounded, ``SNAPSHOT_RETRIES``)
  until it sees the same even sequence before and after the copy; the result reports ``consistent: True`` only then.
  Under CPython's GIL each field read is atomic, so a validated copy is an exact, mutually consistent state (count ==
  sum of buckets, min/max/sum of the same sample set). If every retry races the writer, the last copy is returned with
  ``consistent: False`` (bounded skew: at most one in-flight sample). No reader ever blocks the writer.
* Two concurrent writers to one histogram are NOT supported (lost increments possible); the collector's public
  contract (one listener calling ingest(), one runtime thread calling poll()) guarantees a single writer.

Percentiles are APPROXIMATE: the reported value is the inclusive upper bound of the bucket that contains the
nearest-rank sample (capped at the exact max), labelled ``approx_log2_bucket_upper_bound``; true value <= reported <=
2 x true value (exact for 0). min, max, count, sum and mean are exact. Empty -> ``count: 0`` and ``None`` statistics.

Interval (epoch) distributions: ``delta(a, b)`` subtracts BUCKET COUNTS and sums of two snapshots of the same
histogram (never percentiles); interval min/max are not derivable and are reported as None.
"""
from __future__ import annotations

import time

NBUCKETS = 64
PERCENTILES = (50, 90, 95, 99)
SNAPSHOT_RETRIES = 8
PCT_METHOD = "approx_log2_bucket_upper_bound"
now_ns = time.monotonic_ns       # verified monotonic userspace clock; kernel timestamps are never subtracted from it


def bucket_of(ns: int) -> int:
    b = ns.bit_length() if ns > 0 else 0
    return b if b < NBUCKETS else NBUCKETS - 1


def bucket_upper(i: int) -> int:
    return (1 << i) - 1 if i else 0


def _stats(buckets: list[int], total: int, mn, mx) -> dict:
    n = sum(buckets)
    if n == 0:
        return {"count": 0, "sum_ns": 0, "min_ns": None, "mean_ns": None, "max_ns": None,
                **{f"p{p}_ns": None for p in PERCENTILES}, "percentile_method": PCT_METHOD}
    out = {"count": n, "sum_ns": total, "min_ns": mn, "mean_ns": total / n, "max_ns": mx}
    for p in PERCENTILES:
        rank, acc = -(-n * p // 100), 0          # nearest rank: ceil(n*p/100), 1-based
        for i, c in enumerate(buckets):
            acc += c
            if acc >= rank:
                ub = bucket_upper(i)
                out[f"p{p}_ns"] = min(ub, mx) if mx is not None else ub
                break
    out["percentile_method"] = PCT_METHOD
    return out


class DurationHist:
    __slots__ = ("buckets", "count", "total", "min", "max", "seq")

    def __init__(self) -> None:
        self.buckets = [0] * NBUCKETS
        self.count = 0
        self.total = 0
        self.min: int | None = None
        self.max: int | None = None
        self.seq = 0                 # even = stable, odd = write in progress (single writer)

    def record(self, ns: int) -> None:
        if ns < 0:                   # monotonic clock: cannot happen; never let it corrupt a bucket index
            ns = 0
        self.seq += 1
        self.buckets[bucket_of(ns)] += 1
        self.total += ns
        if self.min is None or ns < self.min:
            self.min = ns
        if self.max is None or ns > self.max:
            self.max = ns
        self.count += 1
        self.seq += 1

    def _copy(self):
        s1 = self.seq
        b, t, mn, mx = list(self.buckets), self.total, self.min, self.max
        return s1, self.seq, b, t, mn, mx

    def snapshot(self, buckets: bool = False) -> dict:
        consistent = False
        for _ in range(SNAPSHOT_RETRIES):
            s1, s2, b, t, mn, mx = self._copy()
            if s1 == s2 and not s1 & 1:
                consistent = True
                break
        out = _stats(b, t, mn, mx)
        out["consistent"] = consistent
        if buckets:
            out["buckets"] = b
        return out


def delta(a: dict | None, b: dict) -> dict:
    """Interval histogram between two snapshots of the SAME histogram taken with buckets=True (a earlier, or None
    for "since start"). Bucket counts and sums are subtracted; interval min/max are unavailable (None)."""
    if a is None:
        ab, at = [0] * NBUCKETS, 0
    else:
        ab, at = a["buckets"], a["sum_ns"]
    db = [y - x for x, y in zip(ab, b["buckets"])]
    if any(v < 0 for v in db):
        raise ValueError("snapshots are not ordered or not from the same histogram")
    out = _stats(db, b["sum_ns"] - at, None, None)
    out["min_ns"] = out["max_ns"] = None             # not derivable from bucket differences
    out["interval"] = True
    out["consistent"] = bool(b.get("consistent")) and (a is None or bool(a.get("consistent")))
    return out


class Gauge:
    """Current value + high-water mark. Writers must hold the lock that guards the measured structure."""
    __slots__ = ("value", "high_water")

    def __init__(self) -> None:
        self.value = 0
        self.high_water = 0

    def set(self, v: int) -> None:
        self.value = v
        if v > self.high_water:
            self.high_water = v
