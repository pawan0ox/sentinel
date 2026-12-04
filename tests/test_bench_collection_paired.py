"""Tests for the paired, calibrated collection benchmark (scripts/bench_collection_paired.py)."""
import argparse
import json
import sys
import time
from pathlib import Path

import pytest

from sentinel.collectors.base import RawObservation
from sentinel.schema import EventType, SecurityEvent

from .conftest import linux_only

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bench_collection as orig  # noqa: E402
import bench_collection_paired as bp  # noqa: E402

FILES = "/tmp/lab/files"


# =========================================================================== plan
def test_plan_is_deterministic_and_seed_dependent():
    a = bp.make_plan([1, 2, 4, 8, 16], 10, seed=20261116)
    b = bp.make_plan([1, 2, 4, 8, 16], 10, seed=20261116)
    c = bp.make_plan([1, 2, 4, 8, 16], 10, seed=7)
    assert a == b and a != c


def test_plan_balance_and_block_composition():
    plan = bp.make_plan([1, 2, 4, 8, 16], 10, seed=20261116)
    assert bp.check_plan_balance(plan, 10) == []
    assert len(plan) == 50 and [b["sequence"] for b in plan] == list(range(50))
    for k in (1, 2, 4, 8, 16):
        blocks = [b for b in plan if b["consumers"] == k]
        assert len(blocks) == 10 and sorted(b["repetition"] for b in blocks) == list(range(10))
        assert {tuple(b["order"]) for b in blocks} == set(bp.ORDERS)
        for a in bp.APPROACHES:
            for pos in range(3):
                assert sum(b["order"][pos] == a for b in blocks) >= 2
    # every repetition contains every k exactly once, in a shuffled (not always identical) order
    orders = [tuple(b["consumers"] for b in plan if b["repetition"] == r) for r in range(10)]
    assert all(sorted(o) == [1, 2, 4, 8, 16] for o in orders) and len(set(orders)) > 1


def test_plan_balance_checker_detects_violations():
    plan = bp.make_plan([1], 6, seed=1)
    plan[0]["order"] = ["usef", "usef", "independent"]
    assert any("all three approaches" in p for p in bp.check_plan_balance(plan, 6))
    assert any("blocks, expected" in p for p in bp.check_plan_balance(plan[:5], 6))


def test_balanced_plan_requires_six_repetitions():
    with pytest.raises(bp.BenchmarkError):
        bp.make_plan([1], 5, seed=1, balanced=True)
    assert len(bp.make_plan([1, 16], 2, seed=1, balanced=False)) == 4


# =========================================================================== calibration flags
def cal(cpu=0.20, wall=0.20, psi=0.01, ok=True):
    return {"ok": ok, "cpu_s": cpu, "wall_s": wall, "psi_rate": psi} if ok else {"ok": False, "error": "x"}


def normal_blocks(n=8):
    return [{"block_id": f"b{i}", "pre": cal(), "post": cal()} for i in range(n)]


def test_no_flags_for_stable_calibration():
    f = bp.flag_blocks(normal_blocks())
    assert not any(b["flagged"] for b in f["blocks"].values())
    assert f["medians"]["calibration_cpu_s"] == pytest.approx(0.20)
    assert f["medians"]["calibration_psi_rate_diagnostic"] == pytest.approx(0.01)  # recorded, not used for flags


def test_cpu_slowdown_flagged():
    blocks = normal_blocks() + [{"block_id": "slow", "pre": cal(cpu=0.60, wall=0.60), "post": cal(cpu=0.61, wall=0.61)}]
    f = bp.flag_blocks(blocks)
    assert f["blocks"]["slow"]["flagged"] and any("calibration CPU" in r for r in f["blocks"]["slow"]["reasons"])
    assert not f["blocks"]["b0"]["flagged"]


def test_wall_only_slowdown_flagged():
    """Contention can stretch wall time without inflating the calibration's own CPU time."""
    blocks = normal_blocks() + [{"block_id": "stall", "pre": cal(wall=0.50), "post": cal()}]
    reasons = bp.flag_blocks(blocks)["blocks"]["stall"]["reasons"]
    assert any("calibration wall" in r for r in reasons) and not any("calibration CPU" in r for r in reasons)


def test_pre_post_disagreement_flagged():
    # 0.24/0.15 = 1.6x disagreement, while both stay below 1.5x the median (0.30) -> isolates the pre/post rule
    blocks = normal_blocks() + [{"block_id": "drift", "pre": cal(cpu=0.15), "post": cal(cpu=0.24)}]
    reasons = bp.flag_blocks(blocks)["blocks"]["drift"]["reasons"]
    assert any("disagree" in r for r in reasons)
    assert not any(r.startswith(("pre calibration CPU", "post calibration CPU")) for r in reasons)  # no over-median flag
    # 0.29/0.20 = 1.45x is NOT more than 1.5x -> not flagged
    ok = normal_blocks() + [{"block_id": "fine", "pre": cal(cpu=0.20), "post": cal(cpu=0.29)}]
    assert not bp.flag_blocks(ok)["blocks"]["fine"]["flagged"]


def test_psi_is_diagnostic_only_never_a_flag():
    """Phase 2D: PSI (even an extreme 100x spike) never flags a block; it is reported as a diagnostic."""
    blocks = normal_blocks() + [{"block_id": "psi", "pre": cal(psi=1.0), "post": cal(psi=1.0), "psi_block": 0.9}]
    f = bp.flag_blocks(blocks)
    assert not f["blocks"]["psi"]["flagged"] and f["blocks"]["psi"]["reasons"] == []
    assert f["blocks"]["psi"]["diagnostics"] == {"calibration_psi_rate": [1.0, 1.0], "block_psi_rate": 0.9}
    assert "DIAGNOSTIC ONLY" in f["psi_policy"] and "psi_rate_over_median" not in bp.THRESHOLDS


def test_missing_signals_recorded_not_invented():
    none = [{"block_id": "n", "pre": cal(psi=None), "post": cal(ok=False)}]
    fn = bp.flag_blocks(none)
    assert fn["medians"]["calibration_psi_rate_diagnostic"] is None
    assert set(fn["blocks"]["n"]["unavailable"]) == {"pre PSI unavailable (diagnostic)", "post calibration unavailable"}
    assert fn["blocks"]["n"]["diagnostics"]["calibration_psi_rate"] == [None, None]
    assert not fn["blocks"]["n"]["flagged"]  # missing data is recorded, not treated as an anomaly or imputed


def jittered_blocks(n=20, jitter=0.15, base_cpu=0.47, seed=3):
    """Realistic healthy calibration: +/-15% uniform jitter around a ~0.47 s workload."""
    import random
    rng = random.Random(seed)
    j = lambda: base_cpu * (1 + rng.uniform(-jitter, jitter))  # noqa: E731
    out = []
    for i in range(n):
        a, b = j(), j()
        out.append({"block_id": f"h{i}", "pre": cal(cpu=a, wall=a * 1.002), "post": cal(cpu=b, wall=b * 1.002)})
    return out


def test_normal_calibration_variation_does_not_flag_healthy_blocks():
    f = bp.flag_blocks(jittered_blocks())
    assert sum(b["flagged"] for b in f["blocks"].values()) == 0


@pytest.mark.parametrize("factor,expect_flag", [(1.3, False), (2.0, True), (3.0, True)])
def test_injected_slowdown_detection(factor, expect_flag):
    """A whole block slowed by the ~3x factor seen in the first Phase 2 run (or 2x) is flagged; 1.3x is not."""
    blocks = jittered_blocks()
    blocks[5] = {"block_id": "slow", "pre": cal(cpu=0.47 * factor, wall=0.47 * factor),
                 "post": cal(cpu=0.47 * factor, wall=0.47 * factor)}
    f = bp.flag_blocks(blocks)
    assert f["blocks"]["slow"]["flagged"] is expect_flag
    assert sum(b["flagged"] for bid, b in f["blocks"].items() if bid != "slow") == 0


@linux_only
def test_live_contention_slowdown_detected_by_wall_time():
    """Real (not synthetic) slowdown: calibration pinned to one CPU that two busy-loop processes also occupy.
    CPU time stays ~unchanged but wall time stretches, which the wall threshold must catch."""
    import os
    import subprocess as sp
    cpu = sorted(os.sched_getaffinity(0))[0]
    cmd = ["taskset", "-c", str(cpu), sys.executable, str(Path(bp.__file__)), "--calibrate"]
    quiet = [json.loads(sp.run(cmd, capture_output=True, text=True, check=True).stdout) for _ in range(2)]
    hogs = [sp.Popen(["taskset", "-c", str(cpu), sys.executable, "-c", "while True: pass"]) for _ in range(2)]
    try:
        time.sleep(0.3)
        loaded = json.loads(sp.run(cmd, capture_output=True, text=True, check=True).stdout)
    finally:
        for h in hogs:
            h.kill(); h.wait()
    blocks = [{"block_id": f"q{i}", "pre": {**q, "ok": True}, "post": {**q, "ok": True}} for i, q in enumerate(quiet)] * 3
    blocks = [{**b, "block_id": f"q{i}"} for i, b in enumerate(blocks)]
    blocks.append({"block_id": "loaded", "pre": {**loaded, "ok": True}, "post": {**quiet[0], "ok": True}})
    f = bp.flag_blocks(blocks)
    assert loaded["wall_s"] > 2 * statistics_median([q["wall_s"] for q in quiet])
    assert f["blocks"]["loaded"]["flagged"] and any("wall" in r for r in f["blocks"]["loaded"]["reasons"])


def statistics_median(v):
    import statistics
    return statistics.median(v)


@linux_only
def test_calibration_workload_live():
    c = bp.run_calibration_workload(cpu_iterations=20, snapshots=2)
    assert c["cpu_s"] == pytest.approx(c["user_s"] + c["sys_s"]) and c["wall_s"] > 0 and c["procs_in_snapshot"] > 0
    assert c["checksum"] == bp.run_calibration_workload(cpu_iterations=20, snapshots=2)["checksum"]  # deterministic
    if c["psi_available"]:
        assert c["psi_cpu_some_delta_us"] >= 0
    sub = bp.calibrate_subprocess()
    assert sub["ok"] and sub["cpu_s"] > 0


def test_calibration_parameters_fixed_and_recorded():
    assert bp.CALIBRATION_CPU_ITERATIONS == 10_000 and bp.CALIBRATION_SNAPSHOTS == 20


@linux_only
def test_calibration_default_duration_about_half_a_second():
    """Default workload is ~0.5 s (Phase 2C's was ~41 ms). Loose bounds: WSL timing varies."""
    sub = bp.calibrate_subprocess()
    assert sub["ok"]
    assert 0.2 <= sub["wall_s"] <= 2.0, sub["wall_s"]
    assert sub["cpu_iterations"] == 10_000 and sub["snapshots"] == 20
    seg = sub["segment_crc"]["cpu_s"] + sub["segment_procfs"]["cpu_s"]
    assert seg == pytest.approx(sub["cpu_s"], abs=1e-6)


# =========================================================================== paired statistics
def run(block, approach, cpu, k=4, valid=True, pos=1):
    return {"block_id": block, "approach": approach, "consumers": k, "monitor_cpu_s": cpu, "valid": valid,
            "position": pos, "warmup": False}


def synthetic_runs():
    runs = []
    for i, (a, b, c) in enumerate([(4.0, 1.0, 0.8), (6.0, 2.0, 1.0), (5.0, 1.0, 1.0), (2.0, 4.0, 2.0)]):
        runs += [run(f"b{i}", "independent", a), run(f"b{i}", "usef", b), run(f"b{i}", "single-direct", c)]
    return runs


def test_paired_ratios_differences_and_signs():
    pa = bp.paired_analysis(synthetic_runs(), {"blocks": {}}, resamples=500)
    row = pa["primary"]["4"]["independent/usef"]
    assert row["ratios"] == [4.0, 3.0, 5.0, 0.5] and row["differences"] == [3.0, 4.0, 4.0, -2.0]
    assert row["median_ratio"] == 3.5 and row["median_difference"] == 3.5
    assert row["sign_count"] == {"above_1": 3, "below_1": 1, "equal_1": 0}
    assert row["min_ratio"] == 0.5 and row["max_ratio"] == 5.0
    assert pa["primary"]["4"]["usef/single-direct"]["ratios"] == [1.25, 2.0, 1.0, 2.0]
    assert pa["primary"]["4"]["usef/single-direct"]["sign_count"]["equal_1"] == 1


def test_bootstrap_minimum_sample_size():
    assert bp.THRESHOLDS["minimum_bootstrap_n"] == 8
    assert bp.bootstrap_median_ci([12.3, 12.4], 1000, seed=1) is None          # n=2: never a min-max "interval"
    assert bp.bootstrap_median_ci([1.0] * 7 + [2.0], 1000, seed=1) is not None  # n=8: computed
    assert bp.bootstrap_median_ci([1.0] * 6 + [2.0], 1000, seed=1) is None      # n=7: not meaningful
    assert bp.bootstrap_status(2) == "not meaningful: n=2 < minimum 8" and bp.bootstrap_status(10) == "computed"


def test_paired_analysis_reports_bootstrap_not_meaningful_for_small_n_but_keeps_observations():
    pa = bp.paired_analysis(synthetic_runs(), {"blocks": {}}, resamples=200)
    row = pa["primary"]["4"]["independent/usef"]
    assert row["bootstrap_95_median_ratio"] is None and row["bootstrap_status"].startswith("not meaningful: n=4")
    assert row["ratios"] == [4.0, 3.0, 5.0, 0.5] and row["differences"] == [3.0, 4.0, 4.0, -2.0]
    assert pa["bootstrap"]["minimum_n"] == 8
    csv_rows = bp.paired_rows(pa)
    assert all(r["bootstrap_status"].startswith("not meaningful") for r in csv_rows)


def test_paired_analysis_computes_bootstrap_at_full_design_size():
    runs = []
    for i in range(10):
        runs += [run(f"b{i}", "independent", 2.0 + i * 0.01), run(f"b{i}", "usef", 1.0), run(f"b{i}", "single-direct", 0.9)]
    pa = bp.paired_analysis(runs, {"blocks": {}}, resamples=2000)
    row = pa["primary"]["4"]["independent/usef"]
    assert row["bootstrap_status"] == "computed" and row["bootstrap_95_median_ratio"][0] <= row["median_ratio"]
    # sensitivity analysis dropping 3 flagged blocks falls below n=8 -> reported as not meaningful there
    flags = {"blocks": {f"b{i}": {"flagged": True, "reasons": ["x"]} for i in range(3)}}
    s = bp.paired_analysis(runs, flags, resamples=500)["sensitivity_excluding_flagged"]["4"]["independent/usef"]
    assert s["n"] == 7 and s["bootstrap_status"].startswith("not meaningful")


def test_bootstrap_reproducible_and_seed_dependent():
    vals = [0.9, 1.1, 1.3, 2.0, 0.7, 1.05, 1.2, 0.95, 1.4, 1.0]
    a = bp.bootstrap_median_ci(vals, 10_000, seed=99)
    assert a == bp.bootstrap_median_ci(vals, 10_000, seed=99)
    assert a[0] <= sorted(vals)[len(vals) // 2] <= a[1]
    assert bp.bootstrap_median_ci([1.0], 100, seed=1) is None


def test_sensitivity_analysis_excludes_flagged_blocks_only_there():
    flags = {"blocks": {"b3": {"flagged": True, "reasons": ["x"]}, "b0": {"flagged": False, "reasons": []}}}
    pa = bp.paired_analysis(synthetic_runs(), flags, resamples=200)
    assert pa["primary"]["4"]["blocks"] == ["b0", "b1", "b2", "b3"]
    assert pa["sensitivity_excluding_flagged"]["4"]["blocks"] == ["b0", "b1", "b2"]
    assert pa["flagged_blocks"] == ["b3"] and pa["flagged_fraction"] == 0.25 and not pa["extension_recommended"]


def test_extension_recommended_above_30_percent_flagged():
    flags = {"blocks": {b: {"flagged": True, "reasons": ["x"]} for b in ("b0", "b1")}}
    assert bp.paired_analysis(synthetic_runs(), flags, resamples=100)["extension_recommended"]


def test_invalid_block_excluded_entirely_and_reported():
    runs = synthetic_runs()
    runs[4]["valid"] = False  # b1/usef invalid
    runs = [r for r in runs if not (r["block_id"] == "b2" and r["approach"] == "single-direct")]  # b2 incomplete
    pa = bp.paired_analysis(runs, {"blocks": {}}, resamples=100)
    assert pa["primary"]["4"]["blocks"] == ["b0", "b3"]
    reasons = {e["block_id"]: e["reason"] for e in pa["excluded_blocks"]}
    assert "usef" in reasons["b1"] and "single-direct" in reasons["b2"]


def test_warmup_runs_never_enter_analysis():
    runs = synthetic_runs() + [{**run("w", a, 9.0), "warmup": True} for a in bp.APPROACHES]
    pa = bp.paired_analysis(runs, {"blocks": {}}, resamples=100)
    assert "w" not in pa["primary"]["4"]["blocks"]


def test_order_effects_reported_per_position():
    runs = synthetic_runs()
    for i, r in enumerate(runs):
        r["position"] = (i % 3) + 1
    oe = bp.order_effects(runs)
    assert set(oe) == {f"{a}@{p}" for a in bp.APPROACHES for p in (1, 2, 3)}


def test_order_effects_values():
    """A run in position 1 that costs 2x its approach median shows up as relative CPU 2.0 at that position."""
    runs = []
    for i in range(3):
        for pos, a in enumerate(bp.APPROACHES, start=1):
            runs.append({**run(f"b{i}", a, 1.0), "position": pos})
    runs.append({**run("b9", "usef", 2.0), "position": 1})
    runs += [{**run("b9", "independent", 1.0), "position": 2}, {**run("b9", "single-direct", 1.0), "position": 3}]
    oe = bp.order_effects(runs)
    assert oe["usef@1"] == {"n": 1, "median_relative_cpu": 2.0}
    assert oe["usef@2"]["median_relative_cpu"] == 1.0 and oe["usef@2"]["n"] == 3
    assert oe["independent@1"]["n"] == 3 and oe["independent@2"]["n"] == 1


def test_saturation_rule():
    assert bp.is_saturated(2, 40) is False   # exactly 5% is not MORE than 5%
    assert bp.is_saturated(3, 40) is True
    assert bp.is_saturated(0, 0) is None


# =========================================================================== bookkeeping & latency
def sev(et, **kw):
    kw.setdefault("source", "process")
    return SecurityEvent(event_type=et, **kw)


def test_cycle_indexed_latency_arithmetic():
    clock = bp.CycleClock(1)
    m = orig.Matcher(FILES, port=5555)
    c = bp.Consumer("c0", 0, m, clock)
    clock.cycle = 0
    clock.poll_done[0] = [[10_000], [20_000], [30_000]]
    clock.handoff[0] = [40_000]
    c.first[("created", f"{FILES}/f")] = (0, 1, 55_000)  # observed by the file collector (index 1) in cycle 0
    c.hits[("created", f"{FILES}/f")] = 1
    gt = [{"cls": "file_created", "key": ["created", f"{FILES}/f"], "t_ns": 5_000}]
    r = bp.account_consumer(c, gt, clock)
    assert r["collection_latency_us"] == [15.0]   # 20_000 - 5_000 ns
    assert r["intra_cycle_wait_us"] == [20.0]     # handoff 40_000 - poll 20_000
    assert r["processing_latency_us"] == [15.0]   # recv 55_000 - handoff 40_000


class FakeCollector:
    def __init__(self, name, obs=None, delay=0.0):
        self.name, self._obs, self.delay = name, obs or [], delay

    def poll(self):
        if self.delay:
            time.sleep(self.delay)
        return list(self._obs)


def fs_obs(path, collector):
    return RawObservation("fs.event", {"path": path, "kind": "created", "is_dir": False, "mask": 256,
                                       "watch_root": FILES, "attribution": "none"}, collector=collector)


@pytest.mark.parametrize("approach", bp.APPROACHES)
def test_handoff_latency_excludes_other_collectors_polling(approach):
    m = orig.Matcher(FILES, port=5555)
    pipes = bp.Pipelines(approach, 2, m, FILES)
    for i in range(len(pipes.sets)):  # replace real collectors: process collector emits, network collector is slow
        pipes.sets[i] = ([FakeCollector("process", [fs_obs(f"{FILES}/f", "process")]), FakeCollector("file"),
                          FakeCollector("network", delay=0.06)], pipes.sets[i][1])
    pipes.cycle()
    gt = [{"cls": "file_created", "key": ["created", f"{FILES}/f"], "t_ns": pipes.clock.poll_done[0][0][0] - 1000}]
    for c in pipes.consumers:
        r = bp.account_consumer(c, gt, pipes.clock)
        assert r["intra_cycle_wait_us"][0] >= 55_000          # waited for the slow network collector
        assert r["processing_latency_us"][0] < 20_000          # ... but that wait is NOT processing latency
    assert pipes.delivery_problems() == []


def test_bookkeeping_does_not_grow_with_event_or_noise_count():
    m = orig.Matcher(FILES, port=5555)
    sizes = []
    for n_noise in (10, 2000):
        pipes = bp.Pipelines("usef", 4, m, FILES)
        noise = [RawObservation("fs.event", {"path": f"/elsewhere/{i}", "kind": "created", "is_dir": False, "mask": 256,
                                             "watch_root": "/elsewhere", "attribution": "none"}, collector="file")
                 for i in range(n_noise)]
        pipes.sets[0] = ([FakeCollector("process"), FakeCollector("file", noise), FakeCollector("network")], pipes.sets[0][1])
        for _ in range(3):
            pipes.cycle()
        sizes.append((pipes.clock.entries(), sum(len(c.first) + len(c.hits) for c in pipes.consumers)))
        assert all(c.noise == 3 * n_noise for c in pipes.consumers)
    assert sizes[0] == sizes[1] == (3 * 3 + 3, 0)  # 3 cycles x (3 polls + 1 hand-off); no per-event state


def test_independent_bookkeeping_scales_with_sets_not_events():
    m = orig.Matcher(FILES, port=5555)
    pipes = bp.Pipelines("independent", 4, m, FILES)
    for i in range(4):
        pipes.sets[i] = ([FakeCollector("process"), FakeCollector("file"), FakeCollector("network")], pipes.sets[i][1])
    pipes.cycle(); pipes.cycle()
    assert pipes.clock.entries() == 4 * 2 * (3 + 1)


def test_delivery_accounting_detects_mismatch():
    m = orig.Matcher(FILES, port=5555)
    pipes = bp.Pipelines("single-direct", 2, m, FILES)
    pipes.sets[0] = ([FakeCollector("process", [fs_obs(f"{FILES}/a", "process")]), FakeCollector("file"),
                      FakeCollector("network")], pipes.sets[0][1])
    pipes.cycle()
    assert pipes.delivery_problems() == []
    pipes.consumers[1].events -= 1
    assert any("c1: delivered" in p for p in pipes.delivery_problems())


def test_usef_fabric_accounting_checked():
    m = orig.Matcher(FILES, port=5555)
    pipes = bp.Pipelines("usef", 3, m, FILES)
    pipes.sets[0] = ([FakeCollector("process", [fs_obs(f"{FILES}/a", "process")] * 3), FakeCollector("file"),
                      FakeCollector("network")], pipes.sets[0][1])
    pipes.cycle()
    assert pipes.delivery_problems() == [] and all(c.events == 3 for c in pipes.consumers)
    pipes.fabric.stats.dropped = 1
    assert any("fabric accounting" in p for p in pipes.delivery_problems())


# =========================================================================== duplicate classification
def test_duplicate_classification_categories():
    clock = bp.CycleClock(1)
    clock.poll_done[0] = [[1_000_000_000, 2_000_000_000, 2_700_000_000], [0, 0, 0], [0, 0, 0]]
    gt = [{"cls": "exec_long", "key": ["exec", 10], "t_ns": 1_900_000_000},
          {"cls": "exit_long", "key": ["exit", 10], "t_ns": 2_800_000_000},   # reaped at 2.8 s
          {"cls": "exec_long", "key": ["exec", 11], "t_ns": 900_000_000}]
    base = {"starttime": 1, "name": "snb_proc", "previous_name": None, "has_exe": True, "state": "S", "collector": 0,
            "exec_transition": False}
    evs = [
        {**base, "pid": 10, "cycle": 1},                                                         # genuine creation
        {**base, "pid": 10, "cycle": 2, "exec_transition": True, "previous_name": "snb_proc",
         "has_exe": False, "state": "Z"},                     # spurious, zombie state, poll 2.7 s in [2.5, 2.8] window
        {**base, "pid": 11, "cycle": 0, "exec_transition": True, "previous_name": "python3"},   # exec transition
        {**base, "pid": 11, "cycle": 1, "exec_transition": True, "previous_name": "snb_proc",
         "has_exe": False, "state": "S"},                     # spurious, not zombie; poll 2.0 s outside window (no reap GT)
        {**base, "pid": 12, "cycle": 1, "exec_transition": True, "previous_name": "snb_proc", "has_exe": True},  # odd
    ]
    r = bp.classify_process_events(evs, gt, clock, 0, lifetime_s=0.6)
    assert r["counts"] == {"genuine_creation": 1, "genuine_exec_transition": 1, "spurious_unreadable_exe": 2,
                           "zombie_confirmed": 1, "zombie_window_consistent": 1, "unclassified": 1}
    z = [d for d in r["details"] if d.get("zombie_confirmed")][0]
    assert z["pid"] == 10 and z["in_zombie_window"] is True


def test_consumer_records_process_metadata_without_production_changes():
    clock = bp.CycleClock(1)
    clock.cycle = 3
    c = bp.Consumer("c0", 0, orig.Matcher(FILES, port=1), clock)
    c.handle(sev(EventType.PROCESS_CREATED, pid=7, process_name=orig.PROC_NAME,
                 metadata={"exec_transition": True, "previous_name": orig.PROC_NAME, "state": "Z", "starttime": 5}))
    rec = c.proc_events[0]
    assert rec == {"pid": 7, "starttime": 5, "name": orig.PROC_NAME, "exec_transition": True,
                   "previous_name": orig.PROC_NAME, "has_exe": False, "state": "Z", "cycle": 3, "collector": 0}


# =========================================================================== live smoke tests
SMALL = dict(actions=16, interval=0.05, action_dt=0.05, lifetime=0.4, warmup_s=0.1)


@pytest.fixture(scope="module")
def sleeper(tmp_path_factory):
    if not sys.platform.startswith("linux"):
        pytest.skip("linux only")
    path = tmp_path_factory.mktemp("sleeper") / "snb_proc"
    orig.build_sleeper(path)
    return str(path)


@linux_only
@pytest.mark.parametrize("approach", bp.APPROACHES)
def test_live_measure_smoke(approach, sleeper):
    r = bp.measure(approach, 2, sleeper, **SMALL)
    assert r["valid"], r["problems"]
    assert r["ground_truth"] == orig.expected_ground_truth(16)
    for g in ("process_long", "file", "network"):
        assert r["recall_consumer0"][g]["recall"] == 1.0, (g, r["recall_consumer0"])
    assert r["cycles"] > 0 and r["cpu_per_cycle_ms"] > 0 and r["saturated"] in (True, False)
    assert r["monitor_cpu_s"] == pytest.approx(r["monitor_user_s"] + r["monitor_sys_s"])
    assert r["collection_latency_primary_us"]["n"] > 0 and r["processing_latency_us"]["n"] > 0
    assert r["collector_sets"] == (2 if approach == "independent" else 1)
    assert r["bookkeeping_timestamp_entries"] == r["cycles"] * r["collector_sets"] * 4
    if approach == "independent":
        assert r["collection_latency_other_pipelines_us"]["n"] > 0
    else:
        assert r["digests_equal_across_consumers"]


@linux_only
def test_live_end_to_end_outputs(tmp_path, sleeper):
    out = tmp_path / "exp"
    out.mkdir()
    args = argparse.Namespace(actions=16, action_dt=0.05, lifetime=0.4, interval=0.05, warmup=0.1, timeout=120)
    logged = []
    rc = bp.run_experiment(out, [1, 2], 1, 123, False, args, lambda m: logged.append(m), warmup_ks=[1])
    assert rc == 0
    for name in ("metadata", "plan", "raw_runs", "calibration", "flags", "aggregated", "paired", "duplicates"):
        json.loads((out / f"{name}.json").read_text())
    assert (out / "aggregated.csv").exists() and (out / "paired.csv").exists()
    assert not (out / "snb_proc").exists() and not (out / "snb_proc.c").exists()
    meta = json.loads((out / "metadata.json").read_text())
    assert meta["thresholds"] == bp.THRESHOLDS and meta["parameters"]["seed"] == 123 and "definitions" in meta
    raw = json.loads((out / "raw_runs.json").read_text())
    assert len(raw) == 3 + 6 and sum(r["warmup"] for r in raw) == 3
    cal = json.loads((out / "calibration.json").read_text())
    assert len(cal) == 3 and all(c["pre"]["ok"] and c["post"]["ok"] for c in cal)
    assert any(m.startswith("plan written") for m in logged)


def fake_result(spec, cpu):
    """Minimal-but-complete worker result for orchestration tests (no OS activity)."""
    lat = {"n": 1, "mean": 1.0, "p50": 1.0, "p95": 1.0, "p99": 1.0, "min": 1.0, "max": 1.0}
    rec = {"expected": 40, "observed": 40, "missing": 0, "recall": 1.0}
    return {"approach": spec["approach"], "consumers": spec["consumers"], "valid": True, "problems": [],
            "monitor_cpu_s": cpu, "monitor_user_s": cpu / 2, "monitor_sys_s": cpu / 2, "activity_cpu_s": 0.5,
            "window_s": 11.5, "cycles": 46, "overruns": 0, "overrun_fraction": 0.0, "saturated": False,
            "cpu_per_cycle_ms": cpu / 46 * 1000, "cpu_per_useful_event_ms": cpu / 240 * 1000,
            "rss_peak_delta_kb": 128, "psi_window_delta_us": 50_000, "cycle_ms": lat,
            "collection_latency_primary_us": lat, "collection_latency_other_pipelines_us": {"n": 0},
            "intra_cycle_wait_us": lat, "processing_latency_us": lat,
            "recall_consumer0": {g: rec for g in bp.CLASS_GROUPS}, "collector_sets": 1,
            "collector_level_duplicates": 0, "collector_level_duplicates_per_set": 0.0,
            "consumer_delivered_duplicates": 0, "duplicate_classification": {"genuine_creation": 40},
            "duplicate_classification_details": [],
            **{k: spec[k] for k in ("block_id", "position", "repetition", "sequence", "warmup")}}


def test_full_balanced_design_orchestration(monkeypatch, tmp_path):
    """End-to-end orchestration of the FULL design (5 k x 10 reps x 3 approaches) with stubbed workers/calibration:
    150 measured runs, balanced plan, n=10 per k -> bootstrap computed, all outputs written, sleeper cleaned up."""
    cpu = {"independent": 2.0, "usef": 0.2, "single-direct": 0.19}
    monkeypatch.setattr(bp, "run_worker", lambda spec, timeout: fake_result(spec, cpu[spec["approach"]] * spec["consumers"] ** 0.5))
    monkeypatch.setattr(bp, "calibrate_subprocess", lambda timeout=60: {"ok": True, "cpu_s": 0.41, "wall_s": 0.41,
                                                                        "user_s": 0.4, "sys_s": 0.01, "psi_rate": 0.01})
    monkeypatch.setattr(orig, "build_sleeper", lambda dest: Path(dest).write_text("stub"))
    args = argparse.Namespace(actions=160, action_dt=0.05, lifetime=0.6, interval=0.25, warmup=0.5, timeout=60)
    rc = bp.run_experiment(tmp_path, [1, 2, 4, 8, 16], 10, 20261116, True, args, lambda m: None, warmup_ks=[1, 16])
    assert rc == 0
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    assert len(raw) == 156 and sum(not r["warmup"] for r in raw) == 150
    plan = json.loads((tmp_path / "plan.json").read_text())["blocks"]
    assert bp.check_plan_balance(plan, 10) == []
    pa = json.loads((tmp_path / "paired.json").read_text())
    for k in ("1", "2", "4", "8", "16"):
        row = pa["primary"][k]["independent/usef"]
        assert row["n"] == 10 and row["bootstrap_status"] == "computed" and row["median_ratio"] == pytest.approx(10.0)
    agg = json.loads((tmp_path / "aggregated.json").read_text())
    assert len(agg) == 15 and all(r["valid_runs"] == 10 for r in agg)
    meta = json.loads((tmp_path / "metadata.json").read_text())
    assert meta["measurement_window"]["cycles"] == 46 and meta["parameters"]["seed"] == 20261116
    assert not (tmp_path / "snb_proc").exists() and len(json.loads((tmp_path / "calibration.json").read_text())) == 52


def test_invalid_run_in_full_design_excludes_only_its_block(monkeypatch, tmp_path):
    def worker(spec, timeout):
        r = fake_result(spec, 1.0)
        if spec["block_id"] == "r03-k04" and spec["approach"] == "usef":
            r.update(valid=False, problems=["only 2 drain cycles after generator finished (< 3)"])
        return r
    monkeypatch.setattr(bp, "run_worker", worker)
    monkeypatch.setattr(bp, "calibrate_subprocess", lambda timeout=60: {"ok": True, "cpu_s": 0.41, "wall_s": 0.41,
                                                                        "user_s": 0.4, "sys_s": 0.01, "psi_rate": 0.01})
    monkeypatch.setattr(orig, "build_sleeper", lambda dest: Path(dest).write_text("stub"))
    args = argparse.Namespace(actions=160, action_dt=0.05, lifetime=0.6, interval=0.25, warmup=0.5, timeout=60)
    assert bp.run_experiment(tmp_path, [4], 10, 1, True, args, lambda m: None, warmup_ks=[]) == 1  # invalid -> rc 1
    pa = json.loads((tmp_path / "paired.json").read_text())
    assert pa["excluded_blocks"] == [{"block_id": "r03-k04", "reason": "invalid or missing run(s): ['usef']"}]
    assert pa["primary"]["4"]["independent/usef"]["n"] == 9
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    assert any(not r["valid"] for r in raw)  # retained in raw data, not discarded


@linux_only
def test_cli_refuses_to_overwrite_existing_full_results(tmp_path):
    out = tmp_path / "x"
    out.mkdir()
    (out / "raw_runs.json").write_text("[]")
    assert bp.main(["--out", str(out)]) == 2
    assert (out / "raw_runs.json").read_text() == "[]"


def test_pilot_directory_is_new_and_timestamped(monkeypatch, tmp_path):
    """Pilots never reuse a directory: an existing pilot/ (Phase 2C) is left untouched."""
    if not sys.platform.startswith("linux"):
        pytest.skip("linux only")
    (tmp_path / "pilot").mkdir()
    (tmp_path / "pilot" / "raw_runs.json").write_text("old")
    seen = {}

    def fake_run(out, consumers, reps, seed, balanced, args, log, warmup_ks):
        seen.update(out=out, consumers=consumers, reps=reps, balanced=balanced)
        return 0
    monkeypatch.setattr(bp, "run_experiment", fake_run)
    assert bp.main(["--pilot", "--out", str(tmp_path)]) == 0
    assert seen["out"].name.startswith("pilot-") and seen["out"].parent == tmp_path
    assert seen["consumers"] == [1, 16] and seen["reps"] == 2 and seen["balanced"] is False
    assert (tmp_path / "pilot" / "raw_runs.json").read_text() == "old"


# =========================================================================== measurement window
def test_planned_window_cycles_is_schedule_derived_and_identical_for_all_approaches():
    assert bp.GENERATOR_MARGIN_S == 1.5 and bp.DRAIN_CYCLES == 3
    n = bp.planned_window_cycles(160, 0.05, 0.6, 0.25)
    # 8.0 s schedule + 1.2 s (2 lifetimes) + 1.5 s margin = 10.7 s -> 43 cycles, + 3 drain cycles
    assert n == 46
    assert bp.planned_window_cycles(160, 0.05, 0.6, 0.25, margin_s=0.5) == 42   # Phase 2D value, for the record
    assert bp.planned_window_cycles(16, 0.05, 0.4, 0.05) == 65
    assert bp.planned_window_cycles(160, 0.05, 0.6, 0.25, drain_cycles=5) == 48


def test_margin_does_not_change_scheduled_workload():
    """The margin only lengthens the observation window; the generator's schedule and ground truth are unchanged."""
    assert orig.schedule(160) == ["long_proc", "short_proc", "file", "conn"] * 40
    assert orig.expected_ground_truth(160) == {c: 40 for c in orig.GT_CLASSES}


@pytest.mark.parametrize("done,n,expected", [
    (37, 46, {"valid": True, "drain_cycles": 8, "completion_margin_cycles": 5}),   # typical completion
    (42, 46, {"valid": True, "drain_cycles": 3, "completion_margin_cycles": 0}),   # exactly the minimum drain
    (43, 46, {"valid": False, "drain_cycles": 2, "completion_margin_cycles": -1}),  # insufficient drain
    (45, 46, {"valid": False, "drain_cycles": 0, "completion_margin_cycles": -3}),
])
def test_window_validity_rule(done, n, expected):
    v = bp.window_validity(done, n)
    assert {k: v[k] for k in expected} == expected
    assert (v["problem"] is None) == expected["valid"]
    if not expected["valid"]:
        assert "drain cycles" in v["problem"]


def test_window_validity_generator_never_finished():
    v = bp.window_validity(None, 46)
    assert v["valid"] is False and v["drain_cycles"] is None and "still running" in v["problem"]


@linux_only
def test_live_fixed_cycle_window_across_approaches(sleeper):
    res = [bp.measure(a, 2, sleeper, **SMALL) for a in bp.APPROACHES]
    planned = bp.planned_window_cycles(16, 0.05, 0.4, 0.05)
    assert all(r["valid"] for r in res), [r["problems"] for r in res]
    assert {r["cycles"] for r in res} == {planned} and {r["window_cycles_planned"] for r in res} == {planned}
    assert all(r["drain_cycles"] >= bp.DRAIN_CYCLES for r in res)
    for run in res:
        assert run["ground_truth"] == bp.orig.expected_ground_truth(SMALL["actions"])
        assert run["generator_returncode"] == 0
        assert run["drain_cycles"] == planned - 1 - run["generator_done_cycle"]
        timing = run["window_timing"]
        assert timing["status"] != "invalid_timeline", timing
        assert len(timing["cycle_times"]) == planned
        assert timing["nominal_min_s"] == pytest.approx((planned - 1) * SMALL["interval"])
        assert timing["elapsed_s"] == run["window_s"]
        assert run["window_s"] >= timing["cycle_times"][-1]["finish_s"] >= timing["nominal_min_s"] - 1e-6


@pytest.mark.parametrize("operation_delay,wake_delay,rebases,status", [
    (0.005, 0.0, 0, "within_one_slot_of_nominal_minimum"),
    (0.005, 0.24, 1, "not_comparable_as_fixed_wall"),
    (0.11, 0.0, 1, "not_comparable_as_fixed_wall"),
])
def test_poll_window_timing_under_controlled_clock(operation_delay, wake_delay, rebases, status):
    now = 20.0
    executed = 0
    first_sleep = True

    def clock():
        return now

    def cycle():
        nonlocal now, executed
        now += operation_delay if executed == 0 else 0.005
        executed += 1

    def sleep(duration):
        nonlocal now, first_sleep
        now += duration + (wake_delay if first_sleep else 0)
        first_sleep = False

    elapsed, samples, done, actual_rebases = bp.poll_window(
        cycle, lambda: 0 if executed >= 2 else None, 5, 0.05, clock=clock, sleep=sleep)
    report = bp.window_timing(elapsed, samples, 0.05, actual_rebases)
    assert executed == len(samples) == 5 and done == 1 and actual_rebases == rebases
    assert report["status"] == status
    assert report["nominal_min_s"] == pytest.approx(0.20)
    assert samples[0] == pytest.approx((0, 0, operation_delay))
    assert elapsed == pytest.approx(samples[-1][2])
    assert report["max_start_lateness_s"] == pytest.approx(wake_delay)
    assert not bp.window_validity(done, 5, executed_cycles=4)["valid"]
    if operation_delay > 0.05:
        assert bp.is_saturated(sum(f - s > 0.05 for _, s, f in samples), 5)


def test_window_timing_rejects_invalid_measurement_boundaries():
    assert bp.window_timing(0.03, [(0, 0, 0.02), (0.05, 0.05, 0.06)], 0.05, 0)["status"] == "invalid_timeline"



@linux_only
def test_live_too_short_window_invalidates_run(sleeper):
    r = bp.measure("usef", 1, sleeper, window_cycles=3, **SMALL)  # generator cannot finish in 3 cycles
    assert r["valid"] is False and any("generator still running" in p for p in r["problems"])


def test_cli_rejects_invalid_parameters(capsys):
    if not sys.platform.startswith("linux"):
        pytest.skip("linux only")
    assert bp.main(["--consumers", "0", "--out", "unused"]) == 2
    assert "consumers must be" in capsys.readouterr().err
