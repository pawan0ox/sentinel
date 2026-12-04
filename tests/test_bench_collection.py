"""Tests for the collection-inclusive benchmark (scripts/bench_collection.py)."""
import json
import sys
from pathlib import Path

import pytest

from sentinel.schema import EventType, SecurityEvent

from .conftest import linux_only

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bench_collection as bcol  # noqa: E402

FILES = "/tmp/lab/files"


def sev(et, **kw):
    kw.setdefault("source", "test")
    return SecurityEvent(event_type=et, **kw)


# --------------------------------------------------------------------------- schedule / parameters
def test_schedule_is_deterministic_and_matches_expected_ground_truth():
    assert bcol.schedule(8) == ["long_proc", "short_proc", "file", "conn"] * 2
    exp = bcol.expected_ground_truth(160)
    assert set(exp) == set(bcol.GT_CLASSES) and all(v == 40 for v in exp.values())


@pytest.mark.parametrize("kwargs", [
    dict(consumers=0, actions=40, interval=0.25, action_dt=0.05),
    dict(consumers=65, actions=40, interval=0.25, action_dt=0.05),
    dict(consumers=1, actions=42, interval=0.25, action_dt=0.05),      # not a multiple of 4
    dict(consumers=1, actions=0, interval=0.25, action_dt=0.05),
    dict(consumers=1, actions=40, interval=0.0, action_dt=0.05),
    dict(consumers=1, actions=40, interval=0.25, action_dt=0.0),
    dict(consumers=1, actions=40, interval=0.25, action_dt=0.05, repetitions=0),
    dict(consumers=1, actions=40, interval=0.25, action_dt=0.05, approach="magic"),
    dict(consumers=1, actions=40, interval=0.25, action_dt=0.05, lifetime=0.0),
])
def test_invalid_parameters_rejected(kwargs):
    with pytest.raises(bcol.BenchmarkError):
        bcol.validate_params(**kwargs)


def test_cli_rejects_invalid_parameters(capsys):
    assert bcol.main(["--consumers", "0", "--out", "unused"]) == 2
    assert "consumers must be" in capsys.readouterr().err


# --------------------------------------------------------------------------- matching (event equivalence)
def test_matcher_maps_only_benchmark_activity():
    m = bcol.Matcher(FILES, port=5555)
    assert m.key(sev(EventType.PROCESS_CREATED, pid=10, process_name=bcol.PROC_NAME)) == ("exec", 10)
    assert m.key(sev(EventType.PROCESS_EXITED, pid=10, process_name=bcol.PROC_NAME)) == ("exit", 10)
    assert m.key(sev(EventType.PROCESS_CREATED, pid=11, process_name="bash")) is None
    assert m.key(sev(EventType.FILE_CREATED, target=f"{FILES}/f1")) == ("created", f"{FILES}/f1")
    assert m.key(sev(EventType.FILE_MODIFIED, target=f"{FILES}/f1")) == ("modified", f"{FILES}/f1")
    assert m.key(sev(EventType.FILE_DELETED, target=f"{FILES}/f1")) == ("deleted", f"{FILES}/f1")
    assert m.key(sev(EventType.FILE_MODIFIED, target="/etc/passwd")) is None
    out = {"remote_port": 5555, "direction": "outbound", "local_port": 40000}
    assert m.key(sev(EventType.NETWORK_CONNECTION, metadata=out)) == ("conn", 40000)
    assert m.key(sev(EventType.NETWORK_CONNECTION, metadata={**out, "direction": "inbound"})) is None
    assert m.key(sev(EventType.NETWORK_CONNECTION, metadata={**out, "remote_port": 1})) is None


def test_identical_events_produce_identical_consumer_records():
    """Equivalence: the same event content yields the same key and digest in every consumer."""
    m = bcol.Matcher(FILES, port=5555)
    a, b = bcol.Consumer("a", m), bcol.Consumer("b", m)
    evs = [sev(EventType.PROCESS_CREATED, pid=10, process_name=bcol.PROC_NAME),
           sev(EventType.FILE_CREATED, target=f"{FILES}/f1"), sev(EventType.PROCESS_CREATED, pid=3, process_name="ls")]
    for e in evs:
        a.handle(e)
        b.handle(e)
    assert [r[0] for r in a.received] == [r[0] for r in b.received] == [("exec", 10), ("created", f"{FILES}/f1")]
    assert a.digest == b.digest and a.noise == b.noise == 1


# --------------------------------------------------------------------------- accounting
GT = [{"cls": "exec_long", "key": ["exec", 1], "t_ns": 1_000},
      {"cls": "exit_long", "key": ["exit", 1], "t_ns": 2_000},
      {"cls": "file_created", "key": ["created", f"{FILES}/f"], "t_ns": 3_000},
      {"cls": "conn", "key": ["conn", 4000], "t_ns": 4_000}]


def test_accounting_complete_delivery():
    rec = [(("exec", 1), "e1", 11_000), (("exit", 1), "e2", 12_000), (("created", f"{FILES}/f"), "e3", 13_000),
           (("conn", 4000), "e4", 14_000)]
    poll = {"e1": 10_000, "e2": 10_000, "e3": 10_000, "e4": 10_000}
    r = bcol.account(GT, rec, poll)
    assert (r["expected"], r["observed"], r["missing"], r["duplicates"]) == (4, 4, 0, 0)
    assert r["collection_latency_us"] == [9.0, 8.0, 7.0, 6.0] and r["processing_latency_us"] == [1.0, 2.0, 3.0, 4.0]


def test_accounting_detects_missing_and_duplicates_and_unknown():
    rec = [(("exec", 1), "e1", 5_000), (("exec", 1), "e1b", 6_000), (("exec", 1), "e1c", 7_000),
           (("exec", 99), "x", 8_000)]
    r = bcol.account(GT, rec, {"e1": 4_000})
    assert r["observed"] == 1 and r["missing"] == 3 and r["duplicates"] == 2 and r["unknown_matches"] == 1
    assert r["duplicates_by_class"] == {"exec_long": 2}
    assert r["by_class"]["exec_long"] == {"expected": 1, "observed": 1}
    assert r["by_class"]["conn"] == {"expected": 1, "observed": 0}


def test_aggregate_excludes_invalid_runs_and_reports_them():
    good = {"approach": "usef", "consumers": 1, "valid": True, "monitor_cpu_s": 1.0, "monitor_user_s": 0.8,
            "monitor_sys_s": 0.2, "activity_cpu_s": 2.0, "window_s": 5, "cycles": 20, "overruns": 0,
            "cycle_ms": {"p50": 1, "p95": 2}, "rss_peak_delta_kb": 0, "raw_observations": 10, "events_normalized": 10,
            "events_delivered": 10, "useful_unique_min": 8, "missing_total": 2, "duplicates_total": 0,
            "recall_by_class_mean": {c: 1.0 for c in bcol.GT_CLASSES},
            "collection_latency_us": {"p50": 1, "p95": 2, "p99": 3}, "processing_latency_us": {"p50": 1, "p95": 2, "p99": 3}}
    bad = {"approach": "usef", "consumers": 1, "valid": False, "problems": ["generator exited 1"]}
    row = bcol.aggregate([good, bad])[0]
    assert row["runs"] == 2 and row["valid_runs"] == 1 and row["monitor_cpu_s"] == 1.0
    assert row["invalid_runs"] == ["generator exited 1"]


# --------------------------------------------------------------------------- live (real kernel)
SMALL = dict(actions=16, interval=0.05, action_dt=0.05, lifetime=0.4, warmup_s=0.1)


@linux_only
@pytest.mark.parametrize("approach", bcol.APPROACHES)
def test_live_run_observes_long_lived_activity_and_accounts_deliveries(approach):
    r = bcol.measure(approach, 2, **SMALL)
    assert r["valid"], r["problems"]
    assert r["ground_truth"] == bcol.expected_ground_truth(16)  # equivalent workload in every approach
    for cls in ("exec_long", "exit_long", "file_created", "file_modified", "file_deleted", "conn"):
        assert r["recall_by_class_min"][cls] == 1.0, (cls, r["recall_by_class_min"])
    assert r["recall_by_class_min"]["exec_short"] <= 1.0  # short-lived: measured, never assumed
    if approach == "usef":
        f = r["fabric"]
        assert f["dropped"] == 0 and f["delivered"] == [f["dispatched"]] * 2
    if approach == "independent":
        assert r["raw_observations"] > 0 and r["events_delivered"] == r["events_normalized"]
    else:
        assert r["events_delivered"] == 2 * r["events_normalized"]
        assert r["digests_equal_across_consumers"]


@linux_only
def test_live_repeatability_of_workload():
    a = bcol.measure("single-direct", 1, **SMALL)
    b = bcol.measure("single-direct", 1, **SMALL)
    assert a["valid"] and b["valid"] and a["ground_truth"] == b["ground_truth"]
    assert a["useful_unique_min"] >= 12 and b["useful_unique_min"] >= 12  # 12 long-lived/file/conn events


@linux_only
def test_live_consumer_failures_invalidate_run():
    r = bcol.measure("usef", 2, fail_every=3, **SMALL)
    assert r["valid"] is False and any("consumer delivery failures" in p for p in r["problems"])


@linux_only
def test_live_generator_failure_is_reported():
    with pytest.raises(bcol.BenchmarkError, match="generator did not start"):
        bcol.measure("usef", 1, generator_args=[sys.executable, "-c", "import sys; sys.exit(3)"], **SMALL)


@linux_only
def test_worker_reports_invalid_spec_instead_of_crashing():
    res = bcol.run_worker({"approach": "usef", "consumers": 0, "actions": 16, "interval": 0.05, "action_dt": 0.05,
                           "lifetime": 0.4, "warmup": 0.1, "repetition": 0}, timeout=60)
    assert res["valid"] is False and "consumers must be" in res["problems"][0]


@linux_only
def test_end_to_end_outputs_are_valid_json(tmp_path):
    out = tmp_path / "res"
    rc = bcol.main(["--consumers", "1", "2", "--repetitions", "1", "--actions", "16", "--interval", "0.05",
                    "--action-dt", "0.05", "--lifetime", "0.4", "--warmup", "0.1", "--out", str(out)])
    assert rc == 0
    meta = json.loads((out / "metadata.json").read_text())
    raw = json.loads((out / "raw_runs.json").read_text())
    rows = json.loads((out / "aggregated.json").read_text())
    comps = json.loads((out / "comparisons.json").read_text())
    assert meta["invalid_runs"] == 0 and len(raw) == 6 and {r["approach"] for r in rows} == set(bcol.APPROACHES)
    assert [c["consumers"] for c in comps] == [1, 2] and (out / "aggregated.csv").exists()
