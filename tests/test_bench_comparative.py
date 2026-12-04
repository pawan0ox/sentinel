"""Tests for the comparative benchmark infrastructure (scripts/bench_comparative.py)."""
import json
import sys
from array import array
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import bench_charts  # noqa: E402
import bench_comparative as bc  # noqa: E402

N, K = 300, 3


def run(approach, consumer_cls=bc.Consumer, n=N, k=K, batch=1):
    obs = bc.generate_observations(n, seed=7)
    arrival = array("q", [0]) * n
    cons = [consumer_cls(f"c{i}", n, arrival, 5) for i in range(k)]
    info = bc.RUNNERS[approach](obs, cons, arrival, batch)
    return cons, info, bc.delivery_report(cons, n, info["failed"])


def test_input_is_deterministic_and_covers_event_kinds():
    a, b = bc.generate_observations(500, seed=3), bc.generate_observations(500, seed=3)
    assert [(o.kind, o.data, o.observed_at) for o in a] == [(o.kind, o.data, o.observed_at) for o in b]
    assert {o.kind for o in a} == {"proc.exec", "fs.event", "sock.connect"}
    assert bc.generate_observations(500, seed=4)[0].data != a[0].data or a[1].data != bc.generate_observations(500, seed=4)[1].data


@pytest.mark.parametrize("batch", [1, 7, N])
def test_all_approaches_process_identical_logical_input_with_identical_work(batch):
    """Order-independent content digests and per-type counts must match across approaches."""
    results = {a: run(a, batch=batch) for a in bc.APPROACHES}
    digests = {a: [c.digest for c in cons] for a, (cons, _, _) in results.items()}
    by_type = {a: [c.by_type for c in cons] for a, (cons, _, _) in results.items()}
    assert len({tuple(d) for d in digests.values()}) == 1
    assert len({json.dumps(t, sort_keys=True) for t in by_type.values()}) == 1
    for a, (_, _, rep) in results.items():
        assert rep == {"expected": N * K, "actual": N * K, "missing": 0, "duplicate": 0, "failed": 0}, a


def test_construction_counts_reflect_architecture():
    """Independent builds k events per logical event; shared approaches build one."""
    assert run("independent")[1]["constructions"] == N * K
    assert run("usef")[1]["constructions"] == N
    assert run("shared-direct")[1]["constructions"] == N


def test_usef_run_uses_real_fabric_without_drops():
    _, info, _ = run("usef", batch=50)
    assert info["dropped"] == 0 and info["fabric_published"] == N and info["fabric_dispatched"] == N
    assert info["fabric_pending"] == 0


class SkippingConsumer(bc.Consumer):
    __slots__ = ()

    def handle(self, ev):
        if (ev.timestamp - bc.T0) // bc.ONE_US % 10 == 0:
            return  # silently drops every 10th event
        super().handle(ev)


class DuplicatingConsumer(bc.Consumer):
    __slots__ = ()

    def handle(self, ev):
        super().handle(ev)
        if (ev.timestamp - bc.T0) // bc.ONE_US % 25 == 0:
            super().handle(ev)  # records a duplicate delivery


class FailingConsumer(bc.Consumer):
    __slots__ = ()

    def handle(self, ev):
        if (ev.timestamp - bc.T0) // bc.ONE_US % 50 == 0:
            raise RuntimeError("consumer failure")
        super().handle(ev)


@pytest.mark.parametrize("approach", bc.APPROACHES)
def test_missing_deliveries_detected(approach):
    _, _, rep = run(approach, SkippingConsumer)
    assert rep["missing"] == K * N // 10 and rep["actual"] == N * K - rep["missing"] and rep["duplicate"] == 0


@pytest.mark.parametrize("approach", bc.APPROACHES)
def test_duplicate_deliveries_detected(approach):
    _, _, rep = run(approach, DuplicatingConsumer)
    assert rep["duplicate"] == K * N // 25 and rep["missing"] == 0 and rep["actual"] == N * K + rep["duplicate"]


@pytest.mark.parametrize("approach", bc.APPROACHES)
def test_failed_deliveries_counted_not_hidden(approach):
    _, info, rep = run(approach, FailingConsumer)
    assert info["failed"] == K * N // 50 == rep["failed"]
    assert rep["missing"] == rep["failed"]  # a failed delivery is also not a completed delivery


def test_measure_marks_violations_invalid():
    res = bc.measure("usef", 200, 2, consumer_factory=SkippingConsumer, warmup_events=0)
    assert res["valid"] is False and any("delivery invariant" in p for p in res["problems"])
    ok = bc.measure("independent", 200, 2, warmup_events=50)
    assert ok["valid"] and ok["deliveries"]["actual"] == 400 and ok["latency"]["samples"] > 0
    assert ok["latency"]["p50_us"] <= ok["latency"]["p95_us"] <= ok["latency"]["p99_us"] <= ok["latency"]["max_us"]


@pytest.mark.parametrize("kwargs", [
    {"events": 0, "consumers": 1, "batch_size": 1}, {"events": 10, "consumers": 0, "batch_size": 1},
    {"events": 10, "consumers": 1000, "batch_size": 1}, {"events": 10, "consumers": 1, "batch_size": 0},
    {"events": 10, "consumers": 1, "batch_size": 11}, {"events": 10, "consumers": 1, "batch_size": 1, "repetitions": 0},
    {"events": 10, "consumers": 1, "batch_size": 1, "approach": "magic"},
    {"events": 10, "consumers": 1, "batch_size": 1, "sample_every": 0}, {"events": 2.5, "consumers": 1, "batch_size": 1},
])
def test_invalid_parameters_rejected(kwargs):
    with pytest.raises(bc.BenchmarkError):
        bc.validate_params(**kwargs)


def test_cli_rejects_invalid_parameters(capsys):
    assert bc.main(["--events", "0", "--out", "unused"]) == 2
    assert "events must be" in capsys.readouterr().err


def test_percentile():
    assert bc.percentile([1, 2, 3, 4, 5], 50) == 3
    assert bc.percentile([0, 10], 95) == pytest.approx(9.5)


def test_end_to_end_json_outputs_and_charts(tmp_path):
    out = tmp_path / "res"
    rc = bc.main(["--events", "300", "--consumers", "1", "2", "--repetitions", "2", "--warmup-events", "50",
                  "--out", str(out)])
    assert rc == 0
    meta = json.loads((out / "metadata.json").read_text())
    raw = json.loads((out / "raw_runs.json").read_text())
    agg = json.loads((out / "aggregated.json").read_text())
    comps = json.loads((out / "comparisons.json").read_text())
    assert meta["parameters"]["repetitions"] == 2 and meta["invalid_runs"] == 0 and "python" in meta
    assert len(raw) == 2 * 2 * 3 and all(r["valid"] for r in raw)
    assert {r["approach"] for r in agg} == set(bc.APPROACHES) and all(r["valid_runs"] == 2 for r in agg)
    assert {c["consumers"] for c in comps} == {1, 2}
    assert (out / "aggregated.csv").read_text().startswith("approach,")
    charts = bench_charts.render_charts(out)
    assert len(charts) == 4 and all(p.read_text().startswith("<svg") for p in charts)


def test_worker_failure_is_reported_not_swallowed(tmp_path):
    res = bc.run_worker({"approach": "usef", "events": 0, "consumers": 1, "batch_size": 1, "seed": 1,
                         "sample_every": 1, "warmup_events": 0, "repetition": 0}, timeout=60)
    assert res["valid"] is False and "events must be" in res["problems"][0]
    agg = bc.aggregate([res])
    assert agg[0]["valid_runs"] == 0 and agg[0]["invalid_runs"]
