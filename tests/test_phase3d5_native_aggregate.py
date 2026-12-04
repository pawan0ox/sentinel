"""Phase 3D.5 native comparison aggregation on synthetic harness-shaped outputs: validity checks, interval
(epoch) distributions from bucket differences, unavailable measurements, failure recording, no overwrite."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import phase3d5_native_aggregate as agg  # noqa: E402
import phase3d5_synthetic_probes as probes  # noqa: E402
from sentinel.collectors import process_events as pe  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402


def collector_epochs(tmp, instrument=True):
    probes.CTOR_KW.clear()
    probes.CTOR_KW["instrument"] = instrument
    try:
        root = probes.proc_tree(tmp, f"proc{instrument}")
        c, _ = probes.build(pe, root)
        eps, pid = [], 60000
        for label, n in (("before_batch10", 2), ("before_batch50", 3), ("before_batch100", 4),
                         ("after_last_batch", 0), ("after_drain", 0)):
            d = c.diagnostics()
            eps.append({"label": label, "t_ns": len(eps), "perf": d["perf"], "loss_events": 0, "queue_dropped": 0,
                        "events_received": d["events_received"], "enrichment_attempts": d["enrichment_attempts"]})
            for _ in range(n):
                probes.make_proc(root, pid, 100, "x", pid, "/x")
                c.ingest(pc.encode_fork(100, pid, pid) + pc.encode_exec(pid, pid + 1))
                pid += 1
        return eps, c.diagnostics()
    finally:
        probes.CTOR_KW.clear()


def harness_run(exp, out, cfg, arch, instr, tmp, status="complete"):
    d = exp / out / "phase3d2-native-concurrent-x"
    d.mkdir(parents=True)
    (tmp / out).mkdir(parents=True)
    eps, diag = collector_epochs(tmp / out, instr)
    (d / "run_status.json").write_text(json.dumps({"state": status}))        # actual harness file and key
    (d / "config.json").write_text(json.dumps({"collector_lock_architecture": arch,
                                               "collector_perf_instrumentation": instr, "modes_requested": ["events"],
                                               "source_sha256": {"f": cfg}}))
    (d / "execution.json").write_text(json.dumps({"executed": [{"mode": "events",
                                                                "perf_instrumentation_active": instr}]}))
    frac = lambda n: {"num": n, "den": 50, "value": n / 50}  # noqa: E731
    (d / "summary.json").write_text(json.dumps([{"mode": "events", "batch": "batch10", "creation_captured": frac(50),
                                                 "creation_captured_exact": frac(20), "full_metadata": frac(10)}]))
    (d / "diagnostics.json").write_text(json.dumps([{"mode": "events", "event_collector": diag}], default=str))
    (d / "raw_runs.json").write_text(json.dumps([{"mode": "events", "perf_epochs": eps}], default=str))


def test_aggregation_validity_epochs_unavailable_and_no_overwrite(tmp_path):
    exp = tmp_path / "exp"
    exp.mkdir()
    harness_run(exp, "runs/01_B_r1", "B", "3d5-split-queue-lock", True, tmp_path)
    harness_run(exp, "runs/02_C_r1", "C", "3d5-split-queue-lock", False, tmp_path)
    harness_run(exp, "runs/03_A_r1", "A", "3d5-split-queue-lock", True, tmp_path)      # WRONG tree bound
    plan = {"preconditions": {"historical_inputs_unchanged": True},
            "runs": [{"index": 1, "config": "B", "rep": 1, "out_root": "runs/01_B_r1", "rc": 0, "executed": True},
                     {"index": 2, "config": "C", "rep": 1, "out_root": "runs/02_C_r1", "rc": 0, "executed": True},
                     {"index": 3, "config": "A", "rep": 1, "out_root": "runs/03_A_r1", "rc": 0, "executed": True},
                     {"index": 4, "config": "B", "rep": 2, "out_root": "runs/04_B_r2", "rc": 1, "executed": True}]}
    (exp / "plan.json").write_text(json.dumps(plan))
    assert agg.main(["--exp", str(exp)]) == 1                       # incomplete: nothing declared
    acc = json.loads((exp / "acceptance.json").read_text())
    assert acc["experiment_status"] == "incomplete_or_invalid" and "NOT DETERMINED" in acc["architectural_decision"]
    assert acc["configurations"]["A"]["valid"] == 0 and "architecture" in str(acc["configurations"]["A"]["invalid"])
    assert acc["configurations"]["B"] == {"planned": 2, "valid": 1, "source_hashes_consistent": True,
                                          "invalid": [{"index": 4, "problems": "harness output directory missing "
                                                                               "or ambiguous"}]}
    a = json.loads((exp / "aggregate.json").read_text())["aggregate"]
    ep = a["B"]["events"]["epochs"]
    assert ep["batch10"]["handle_exec.count"]["median"] == 2 and ep["batch50"]["handle_exec.count"]["median"] == 3
    assert ep["batch100"]["handle_exec.count"]["median"] == 4
    assert a["C"]["events"]["collector_wide"]["procfs_child.mean_ns"] is None        # off -> unavailable, not 0
    assert a["B"]["events"]["batches"]["batch10"]["creation_captured_exact"]["median"] == 20
    with pytest.raises(SystemExit):
        agg.main(["--exp", str(exp)])                               # never overwrites


def test_epochs_unavailable_without_buckets():
    e = [{"label": "before_batch10", "t_ns": 0, "perf": {"status": "collected", "durations": {"handle_exec": {
        "count": 1, "sum_ns": 5}}}}, {"label": "before_batch50", "t_ns": 1, "perf": {
            "status": "collected", "durations": {"handle_exec": {"count": 2, "sum_ns": 9}}}}]
    out = agg.epoch_deltas(e)
    assert out["batch10"]["durations"]["handle_exec"] == {"unavailable": "snapshot has no buckets"}
    assert out["batch50"] is None
