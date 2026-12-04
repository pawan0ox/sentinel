"""Writer-to-reader contract: artifacts written by the REAL phase3d2_harness.main() concurrent command (real writers,
real ModeRun construction and instrumentation selection, real poll_once/_record, real benchmark_eval scoring, real
collector) are read by phase3d5_native_aggregate. Only process spawning, the CN_PROC socket and /proc are replaced by
deterministic fakes; the harness's documented --allow-non-native debug flag is used (outputs are labelled non-native
in env.json and are never evidence)."""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))
import phase3d2_harness as h  # noqa: E402
import phase3d5_native_aggregate as agg  # noqa: E402
import phase3d5_synthetic_probes as probes  # noqa: E402
from sentinel.collectors import CollectorStatus  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402

SL = "/x/snb_proc"


@pytest.fixture
def fake_harness(tmp_path, monkeypatch):
    proc = probes.proc_tree(tmp_path, "proc")
    me = os.getpid()
    state = {"run": None, "pid": 70000}

    class FakeRun(h.ModeRun):
        def __init__(self, mode, interval, rcvbuf=None, fork_grace=0.25):
            super().__init__(mode, interval, rcvbuf, fork_grace)    # real construction + EXECUTED provenance
            self.ev = h.InstrumentedEventCollector(proc, registry=self.registry, socket_factory=probes.FakeSock,
                                                   spawn_probe=probes.Child, self_test_timeout_s=0.5,
                                                   **h.COLLECTOR_KW)
            assert self.ev.availability()[0]
            self.ev.health.status = CollectorStatus.RUNNING
            self.poller = None                                       # no real /proc poller in a unit test
            state["run"] = self

        def start(self):
            pass

        def stop(self, drain, max_drain_polls=10):
            self.poll_once()
            self.drain_info = {"fake": True}

    def spawn(sleeper, life, reaper, label, batch=None):
        pid = state["pid"]
        state["pid"] += 1
        probes.make_proc(proc, pid, me, h.COMM, pid, sleeper)
        t0 = h.time.monotonic_ns()
        state["run"].ev.ingest(pc.encode_fork(me, pid, pid) + pc.encode_exec(pid, pid + 1) + pc.encode_exit(pid, pid + 2))
        rec = {"pid": pid, "lifetime": label, "lifetime_s": life, "batch": batch, "t_spawn_ns": t0,
               "t_popen_return_ns": t0 + 1, "gt_starttime": pid, "gt_comm": h.COMM, "gt_ppid": me, "gt_read_us": 1.0,
               "t_reap_ns": t0 + 2}
        if pid % 7 == 0:
            state["run"].poll_once()
        return rec

    class Reaper:
        def __init__(self):
            self.q = type("Q", (), {"put": lambda self, x: None})()

        def start(self):
            pass

        def join(self):
            pass

    def prepare(out):
        h.dump(out, "workload.json", {"sleeper": SL, "comm": h.COMM, "harness_pid": me, "source": "test"})
        return SL
    monkeypatch.setattr(h, "ModeRun", FakeRun)
    monkeypatch.setattr(h, "spawn", spawn)
    monkeypatch.setattr(h, "Reaper", Reaper)
    monkeypatch.setattr(h, "prepare", prepare)
    return tmp_path


def run_harness(exp, out_root, instrumentation):
    h.EXECUTED.clear()                    # the real harness runs one command per process
    argv = ["concurrent", "--out-root", str(exp / out_root), "--batches", "1", "--gap", "0", "--interval", "0.5",
            "--modes", "events", "hybrid", "--collector-instrumentation", instrumentation, "--allow-non-native"]
    return h.main(argv)


def test_real_harness_artifacts_are_read_correctly(fake_harness):
    exp = fake_harness / "exp"
    exp.mkdir()
    assert run_harness(exp, "runs/01_B_r1", "on") == 0
    assert run_harness(exp, "runs/02_C_r1", "off") == 0
    d = next((exp / "runs/01_B_r1").glob("phase3d2-native-concurrent-*"))
    names = {p.name for p in d.iterdir()}
    assert {"run_status.json", "config.json", "execution.json", "summary.json", "diagnostics.json",
            "raw_runs.json", "env.json", "workload.json"} <= names and "status.json" not in names
    assert json.loads((d / "run_status.json").read_text())["state"] == "complete"
    cfg = json.loads((d / "config.json").read_text())
    assert cfg["collector_lock_architecture"] == "3d5-split-queue-lock" and cfg["collector_perf_instrumentation"]
    assert cfg["modes_requested"] == ["events", "hybrid"] and cfg["collector_module_file"].endswith(
        os.path.join("sentinel", "collectors", "process_events.py"))
    env = {"kernel": "x", "matches_expected": True}
    plan = {"preconditions": {"historical_inputs_unchanged": True, "environment_matches_expected": True,
                              "environment": env, "regression_suite_rc": 0, "preflight_rc": 0,
                              "sequence": ["B:1", "C:1"]},
            "runs": [{"index": 1, "config": "B", "rep": 1, "out_root": "runs/01_B_r1", "rc": 0, "executed": True},
                     {"index": 2, "config": "C", "rep": 1, "out_root": "runs/02_C_r1", "rc": 0, "executed": True}]}
    (exp / "plan.json").write_text(json.dumps(plan))
    assert agg.main(["--exp", str(exp)]) == 0
    acc = json.loads((exp / "acceptance.json").read_text())
    assert acc["experiment_status"] == "complete" and acc["blockers"] == [] and acc["environment"] == env
    out = json.loads((exp / "aggregate.json").read_text())
    runs = {r["config"]: r for r in out["runs"]}
    assert runs["B"]["valid"] and runs["B"]["modes_executed"] == ["events", "hybrid"]
    assert runs["C"]["instrumentation_active"] == [False, False]
    b = out["aggregate"]["B"]["events"]
    assert b["batches"]["batch10"]["generated"]["median"] == 10            # real scoring fields read
    assert b["batches"]["batch100"]["creation_captured_exact"]["median"] is not None
    assert b["epochs"]["batch50"]["handle_exec.count"]["median"] == 50     # interval from bucket differences
    assert b["collector_wide"]["procfs_child.mean_ns"]["median"] > 0
    c = out["aggregate"]["C"]["events"]
    assert c["collector_wide"]["procfs_child.mean_ns"] is None             # disabled: unavailable, not 0
    assert "lock metrics excluded" not in json.dumps(out["indicators"]["instrumentation (B vs C)"])


def test_incomplete_configuration_and_environment_mismatch_never_complete(fake_harness):
    exp = fake_harness / "exp2"
    exp.mkdir()
    assert run_harness(exp, "runs/01_B_r1", "on") == 0
    base = {"historical_inputs_unchanged": True, "environment_matches_expected": False, "regression_suite_rc": 0,
            "preflight_rc": 0, "sequence": ["B:1"]}
    runs = [{"index": 1, "config": "B", "rep": 1, "out_root": "runs/01_B_r1", "rc": 0, "executed": True}]
    (exp / "plan.json").write_text(json.dumps({"preconditions": base, "runs": runs}))
    assert agg.main(["--exp", str(exp)]) == 1                               # environment mismatch: preserved
    assert json.loads((exp / "acceptance.json").read_text())["experiment_status"] == "complete_environment_mismatch"
    for name in ("aggregate.json", "AGGREGATE.md", "acceptance.json"):
        (exp / name).unlink()
    pre = {**base, "environment_matches_expected": True, "sequence": ["A:1", "B:1"]}   # A planned, never ran
    (exp / "plan.json").write_text(json.dumps({"preconditions": pre, "runs": runs}))
    assert agg.main(["--exp", str(exp)]) == 1
    acc = json.loads((exp / "acceptance.json").read_text())
    assert acc["experiment_status"] == "incomplete_or_invalid" and "without runs" in acc["blockers"][0]


def test_interval_rejects_inconsistent_incompatible_and_non_monotonic():
    good = {"count": 1, "sum_ns": 5, "consistent": True, "buckets": [0, 0, 0, 1] + [0] * 60}
    later = {"count": 2, "sum_ns": 9, "consistent": True, "buckets": [0, 0, 0, 2] + [0] * 60}
    assert agg.interval(good, later)["count"] == 1
    assert "inconsistent" in agg.interval(good, {**later, "consistent": False})["unavailable"]
    assert "incompatible" in agg.interval(good, {**later, "buckets": [1, 1]})["unavailable"]
    assert "non-monotonic" in agg.interval(later, good)["unavailable"]
    assert "not measured" in agg.interval(None, later)["unavailable"]
    assert agg._cumulative({**later, "consistent": False}) is None
