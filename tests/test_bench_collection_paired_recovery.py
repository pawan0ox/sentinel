"""Phase 2F: crash-safe persistence, resume and detached execution of scripts/bench_collection_paired.py.

Orchestration tests stub the worker and calibration subprocesses (no OS activity) and simulate interruptions with
bp.CRASH_HOOK raising SimulatedCrash (a BaseException, so harness code cannot swallow it, like a SIGKILL from the
point of view of persisted state). The live detach test is Linux-only.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bench_collection as orig  # noqa: E402
import bench_collection_paired as bp  # noqa: E402
import verify_collection_paired as vp  # noqa: E402

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="linux only")
ARGS = argparse.Namespace(actions=160, action_dt=0.05, lifetime=0.6, interval=0.25, warmup=0.5, timeout=60)
CPU = {"independent": 2.0, "usef": 0.2, "single-direct": 0.19}


def fake_result(spec):
    """Complete worker result incl. every field the independent verifier reads."""
    k, a = spec["consumers"], spec["approach"]
    cpu = CPU[a] * k ** 0.5
    lat = {"n": 1, "mean": 1.0, "p50": 1.0, "p95": 1.0, "p99": 1.0, "min": 1.0, "max": 1.0}
    rec = {"expected": 40, "observed": 40, "missing": 0, "recall": 1.0}
    norm = 320
    return {"approach": a, "consumers": k, "valid": True, "problems": [],
            "monitor_cpu_s": cpu, "monitor_user_s": cpu / 2, "monitor_sys_s": cpu / 2, "activity_cpu_s": 0.5,
            "window_s": 11.5, "cycles": 46, "overruns": 0, "overrun_fraction": 0.0, "saturated": False,
            "completion_margin_cycles": 5, "ground_truth": {f"c{i}": 40 for i in range(8)},
            "digests_equal_across_consumers": True, "events_normalized": norm,
            "events_delivered": norm * (k if a != "independent" else 1),
            "cpu_per_cycle_ms": cpu / 46 * 1000, "cpu_per_useful_event_ms": cpu / 240 * 1000,
            "rss_peak_delta_kb": 128, "psi_window_delta_us": 50_000, "cycle_ms": lat,
            "collection_latency_primary_us": lat, "collection_latency_other_pipelines_us": {"n": 0},
            "intra_cycle_wait_us": lat, "processing_latency_us": lat,
            "recall_consumer0": {g: rec for g in bp.CLASS_GROUPS}, "collector_sets": 1,
            "collector_level_duplicates": 0, "collector_level_duplicates_per_set": 0.0,
            "consumer_delivered_duplicates": 0, "duplicate_classification": {"genuine_creation": 40},
            "duplicate_classification_details": [],
            **{x: spec[x] for x in ("block_id", "position", "repetition", "sequence", "warmup")}}


@pytest.fixture
def stubs(monkeypatch):
    calls = {"runs": [], "cal": 0}

    def worker(spec, timeout):
        calls["runs"].append((spec["block_id"], spec["position"]))
        return fake_result(spec)

    def calib(timeout=60):
        calls["cal"] += 1
        return {"ok": True, "cpu_s": 0.41, "wall_s": 0.41, "user_s": 0.4, "sys_s": 0.01, "psi_rate": 0.01}
    monkeypatch.setattr(bp, "run_worker", worker)
    monkeypatch.setattr(bp, "calibrate_subprocess", calib)
    monkeypatch.setattr(orig, "build_sleeper", lambda dest: Path(dest).write_text("stub"))
    monkeypatch.setattr(bp, "CRASH_HOOK", None)
    return calls


def small(out, resume=False, seed=7, **kw):
    """Pilot-shaped design: k in {1,16}, 2 reps, unbalanced, 1 warm-up block -> 5 blocks, 15 runs."""
    return bp.run_experiment(out, [1, 16], 2, seed, False, ARGS, lambda m: None, [1], resume=resume, **kw)


def crash_at(stage, n=1, **match):
    """Hook raising SimulatedCrash on the n-th call of `stage` whose context matches."""
    seen = {"n": 0}

    def hook(st, **ctx):
        if st == stage and all(ctx.get(k) == v for k, v in match.items()):
            seen["n"] += 1
            if seen["n"] == n:
                raise bp.SimulatedCrash(stage)
    return hook


def journal(out):
    return bp.Journal.load(out / bp.JOURNAL)


def simulate_dead_process(out):
    """The status file names this (live) test process; give it a start time no process has, as for a dead pid."""
    s = json.loads((out / bp.STATUS).read_text())
    s["pid_start_ticks"] = -1
    (out / bp.STATUS).write_text(json.dumps(s))


def types(out):
    return [r["type"] for r in journal(out).records]


# ----------------------------------------------------------------------------------------------- persistence
def test_every_run_is_persisted_immediately(stubs, tmp_path):
    # plan order for seed 7: warmup-0-k01, r00-k16, r00-k01, r01-k01, r01-k16
    bp.CRASH_HOOK = crash_at("before_run", block_id="r00-k01", position=2)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    j = journal(tmp_path)
    runs = [r["body"]["result"] for r in j.records if r["type"] == "run"]
    # warm-up (3) + r00-k16 (3) + r00-k01 pos1 (1) persisted before the crash; nothing final written
    assert len(runs) == 7 and runs[-1]["block_id"] == "r00-k01" and runs[-1]["position"] == 1
    assert not (tmp_path / "raw_runs.json").exists()
    assert json.loads((tmp_path / bp.STATUS).read_text())["state"] == "running"  # stale: process "died"


def test_calibrations_are_persisted_immediately(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("calibration_post", block_id="r00-k01")
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    t = types(tmp_path)
    assert t.count("cal_pre") == 3 and t.count("block_done") == 2 and t[-1] == "run"
    pre = [r["body"] for r in journal(tmp_path).records if r["type"] == "cal_pre"][-1]
    assert pre["block_id"] == "r00-k01" and pre["pre"]["cpu_s"] == 0.41


def test_crash_during_pre_calibration_leaves_previous_blocks_intact(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("calibration_pre", block_id="r01-k01")
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    s = bp.journal_state(journal(tmp_path), {b["block_id"]: b for b in
                                             json.loads((tmp_path / "plan.json").read_text())["warmup_blocks"] +
                                             json.loads((tmp_path / "plan.json").read_text())["blocks"]})
    assert sorted(s["complete"]) == ["r00-k01", "r00-k16", "warmup-0-k01"] and not s["partial"]


def test_atomic_write_keeps_old_content_if_interrupted(tmp_path, monkeypatch):
    p = tmp_path / "metadata.json"
    bp.atomic_write_text(p, "old")

    def boom(src, dst):
        raise bp.SimulatedCrash("rename")
    monkeypatch.setattr(bp.os, "replace", boom)
    with pytest.raises(bp.SimulatedCrash):
        bp.atomic_write_text(p, "new-content")
    assert p.read_text() == "old"


def test_torn_journal_tail_is_truncated_and_recorded_on_resume(stubs, tmp_path):
    def hook(stage, **ctx):
        if stage == "journal_write" and ctx["record"]["type"] == "run" and ctx["record"]["body"]["block_id"] == "r01-k01":
            os.write(ctx["fd"], ctx["line"][: len(ctx["line"]) // 2])  # half a record hits the disk, then "power off"
            raise bp.SimulatedCrash("torn")
    bp.CRASH_HOOK = hook
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    j = journal(tmp_path)
    assert j.torn_tail and j.torn_tail["bytes"] > 0
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    meta = json.loads((tmp_path / "metadata.json").read_text())
    assert meta["resumes"][0]["torn_journal_tail_truncated"]["bytes"] == j.torn_tail["bytes"]
    assert journal(tmp_path).torn_tail is None
    assert len([r for r in json.loads((tmp_path / "raw_runs.json").read_text()) if not r["warmup"]]) == 12


def test_corrupted_journal_line_rejects_resume_without_touching_files(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    jp = tmp_path / bp.JOURNAL
    lines = jp.read_text().splitlines(keepends=True)
    assert '"cpu_s":0.41' in lines[2]
    lines[2] = lines[2].replace('"cpu_s":0.41', '"cpu_s":0.11')  # tamper a complete, newline-terminated record
    jp.write_text("".join(lines))
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    bp.CRASH_HOOK = None
    with pytest.raises(bp.StateError, match="corrupted"):
        small(tmp_path, resume=True)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.name in before} == before


def test_duplicate_run_record_is_rejected(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("between_approaches", block_id="r00-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    j = journal(tmp_path)
    last_run = [r for r in j.records if r["type"] == "run"][-1]["body"]
    j.append("run", last_run)  # same identity journaled twice
    bp.CRASH_HOOK = None
    with pytest.raises(bp.StateError, match="duplicate run record"):
        small(tmp_path, resume=True)


def test_out_of_order_run_record_is_rejected(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("between_approaches", block_id="r00-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    j = journal(tmp_path)
    body = [r for r in j.records if r["type"] == "run"][-1]["body"]
    j.append("run", {**body, "result": {**body["result"], "position": 3}})
    bp.CRASH_HOOK = None
    with pytest.raises(bp.StateError, match="out of planned order"):
        small(tmp_path, resume=True)


def test_new_run_refuses_existing_experiment(stubs, tmp_path):
    assert small(tmp_path) == 0
    with pytest.raises(bp.StateError, match="use --resume"):
        small(tmp_path)


# ----------------------------------------------------------------------------------------------- plan validation
def test_resume_rejects_different_seed(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    bp.CRASH_HOOK = None
    with pytest.raises(bp.StateError, match="mismatch"):
        small(tmp_path, resume=True, seed=8)


def test_resume_rejects_changed_parameters(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    bp.CRASH_HOOK = None
    other = argparse.Namespace(**{**vars(ARGS), "actions": 120})
    with pytest.raises(bp.StateError, match="mismatch"):
        bp.run_experiment(tmp_path, [1, 16], 2, 7, False, other, lambda m: None, [1], resume=True)


def test_resume_rejects_edited_plan_file(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    plan = json.loads((tmp_path / "plan.json").read_text())
    plan["blocks"][2]["order"] = list(reversed(plan["blocks"][2]["order"]))
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    bp.CRASH_HOOK = None
    with pytest.raises(bp.StateError, match="plan.json does not match"):
        small(tmp_path, resume=True)


def test_resume_rejects_changed_harness_unless_explicitly_allowed(stubs, tmp_path, monkeypatch):
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    bp.CRASH_HOOK = None
    monkeypatch.setattr(bp, "harness_sha256", lambda: "0" * 64)
    with pytest.raises(bp.StateError, match="harness code changed"):
        small(tmp_path, resume=True)
    assert small(tmp_path, resume=True, allow_code_change=True) == 0
    assert json.loads((tmp_path / "metadata.json").read_text())["resumes"][-1]["harness_code_changed"] is True


def test_resume_without_journal_and_after_finalize_rejected(stubs, tmp_path):
    with pytest.raises(bp.StateError, match="nothing to resume"):
        small(tmp_path, resume=True)
    assert small(tmp_path) == 0
    with pytest.raises(bp.StateError, match="already finalized"):
        small(tmp_path, resume=True)


# ----------------------------------------------------------------------------------------------- resume
def test_resume_after_interruption_completes_and_skips_completed_blocks(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("calibration_pre", block_id="r01-k01")  # between blocks: no partial work
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    first = list(stubs["runs"])
    assert len(first) == 9
    stubs["runs"].clear()
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    assert set(stubs["runs"]).isdisjoint(first) and len(stubs["runs"]) == 6  # only the 2 missing blocks
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    assert len(raw) == 15 and all(r["attempt"] == 0 for r in raw)
    abandoned = json.loads((tmp_path / "abandoned_runs.json").read_text())["runs"]
    assert abandoned == []
    meta = json.loads((tmp_path / "metadata.json").read_text())
    assert len(meta["resumes"]) == 1 and meta["resumes"][0]["blocks_complete_before"] == 3 and "finished_at" in meta
    assert types(tmp_path).count("session") == 2 and types(tmp_path)[-1] == "finalized"


def test_partial_block_rerun_in_full_and_partial_runs_retained_as_abandoned(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("between_approaches", block_id="r00-k16", position=2)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    stubs["runs"].clear()
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    assert stubs["runs"][:3] == [("r00-k16", 1), ("r00-k16", 2), ("r00-k16", 3)]  # whole block again
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    blk = [r for r in raw if r["block_id"] == "r00-k16"]
    assert len(blk) == 3 and {r["attempt"] for r in blk} == {1}
    ab = json.loads((tmp_path / "abandoned_runs.json").read_text())["runs"]
    assert [(r["block_id"], r["position"], r["attempt"]) for r in ab] == [("r00-k16", 1, 0), ("r00-k16", 2, 0)]
    cal = json.loads((tmp_path / "calibration.json").read_text())
    assert next(c for c in cal if c["block_id"] == "r00-k16")["attempt"] == 1
    meta = json.loads((tmp_path / "metadata.json").read_text())
    assert meta["resumes"][0]["incomplete_attempts_abandoned"] == ["r00-k16#attempt0"] and meta["abandoned_runs"] == 2


def test_crash_after_run_before_persist_reruns_that_block(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("after_run_before_persist", block_id="r01-k16", position=3)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    ab = json.loads((tmp_path / "abandoned_runs.json").read_text())["runs"]
    assert [(r["block_id"], r["position"]) for r in ab] == [("r01-k16", 1), ("r01-k16", 2)]


def test_crash_during_aggregation_is_recovered_without_new_measurements(stubs, tmp_path):
    bp.CRASH_HOOK = crash_at("aggregation_write", name="paired.json")
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    assert (tmp_path / "raw_runs.json").exists() and not (tmp_path / "paired.json").exists()
    assert "finalized" not in types(tmp_path)
    simulate_dead_process(tmp_path)
    assert bp.experiment_status(tmp_path)["state"].startswith("interrupted")
    stubs["runs"].clear()
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    assert stubs["runs"] == [] and (tmp_path / "paired.json").exists()
    assert bp.experiment_status(tmp_path)["state"] == "completed"


def test_multiple_interruptions_and_resumes(stubs, tmp_path):
    for stage, ctx in (("before_run", {"block_id": "r00-k01", "position": 2}),
                       ("calibration_post", {"block_id": "r00-k01"}),
                       ("between_approaches", {"block_id": "r01-k16", "position": 1})):
        bp.CRASH_HOOK = crash_at(stage, **ctx)
        with pytest.raises(bp.SimulatedCrash):
            small(tmp_path, resume=(tmp_path / bp.JOURNAL).exists())
    bp.CRASH_HOOK = None
    assert small(tmp_path, resume=True) == 0
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    assert len(raw) == 15 and len({(r["block_id"], r["position"]) for r in raw}) == 15
    assert next(r for r in raw if r["block_id"] == "r00-k01")["attempt"] == 2
    assert len(json.loads((tmp_path / "metadata.json").read_text())["resumes"]) == 3


def test_full_design_interrupted_resumed_and_independently_verified(stubs, tmp_path):
    """Verifier compatibility: full 50-block design, partial-block interruption, resume, then verify."""
    bp.CRASH_HOOK = crash_at("between_approaches", block_id="r04-k08", position=1)
    with pytest.raises(bp.SimulatedCrash):
        bp.run_experiment(tmp_path, [1, 2, 4, 8, 16], 10, 20261116, True, ARGS, lambda m: None, [1, 16])
    bp.CRASH_HOOK = None
    assert bp.run_experiment(tmp_path, [1, 2, 4, 8, 16], 10, 20261116, True, ARGS, lambda m: None, [1, 16],
                             resume=True) == 0
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    assert len(raw) == 156 and sum(not r["warmup"] for r in raw) == 150
    res = vp.verify(tmp_path)
    assert res["all_ok"], {k: v for k, v in res["checks"].items() if not v["ok"]}
    assert "1 abandoned" in res["checks"]["journal integrity and raw_runs.json == journaled completed attempts"]["detail"]


def test_verifier_detects_raw_runs_tampering(stubs, tmp_path):
    assert small(tmp_path) == 0
    raw = json.loads((tmp_path / "raw_runs.json").read_text())
    raw[4]["monitor_cpu_s"] *= 0.5
    (tmp_path / "raw_runs.json").write_text(json.dumps(raw))
    ok, detail = vp.journal_check(tmp_path / bp.JOURNAL, raw)
    assert not ok and "differs from journal" in detail


# ----------------------------------------------------------------------------------------------- status / detach
def test_status_reports_running_interrupted_completed(stubs, tmp_path):
    assert bp.experiment_status(tmp_path)["state"] == "not started"
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    if sys.platform.startswith("linux"):
        st = bp.experiment_status(tmp_path)  # the status file names THIS (live) process
        assert st["state"] == "running" and st["process_alive"]
    s = json.loads((tmp_path / bp.STATUS).read_text())
    s["pid_start_ticks"] = -1  # same pid, different start time: a reused pid must not count as alive
    (tmp_path / bp.STATUS).write_text(json.dumps(s))
    st = bp.experiment_status(tmp_path)
    assert not st["process_alive"] and st["state"].startswith("interrupted")
    assert st["blocks_complete"] == 3 and st["measured_runs_complete"] == 6 and st["warmup_runs_complete"] == 3
    bp.CRASH_HOOK = None
    small(tmp_path, resume=True)
    st = bp.experiment_status(tmp_path)
    assert st["state"] == "completed" and st["measured_runs_complete"] == 12


def test_status_cli_exit_codes(stubs, tmp_path):
    assert bp.main(["--status", str(tmp_path)]) == 5
    assert small(tmp_path) == 0
    assert bp.main(["--status", str(tmp_path)]) == 0


@linux_only
def test_process_alive_uses_pid_start_time():
    me = os.getpid()
    assert bp.process_alive(me, bp._pid_start_ticks(me))
    assert not bp.process_alive(me, (bp._pid_start_ticks(me) or 0) + 1)
    p = subprocess.Popen(["true"])
    p.wait()
    assert not bp.process_alive(p.pid, 12345)


@linux_only
def test_detach_starts_new_session_with_persistent_log(tmp_path):
    out = tmp_path / "d"
    t0 = time.time()
    assert bp.detach(["--calibrate", "--detach"], out) == 0  # child: calibration (~0.5 s), stdout -> stdout.log
    log = out / bp.STDOUT_LOG
    while time.time() - t0 < 60 and not log.read_text().strip():
        time.sleep(0.1)
    res = json.loads(log.read_text().strip().splitlines()[-1])
    assert res["cpu_s"] > 0 and res["cpu_iterations"] == bp.CALIBRATION_CPU_ITERATIONS
    assert time.time() - t0 < 60


@linux_only
def test_detached_child_is_session_leader_without_terminal(tmp_path):
    """The detach mechanism (start_new_session=True, stdin=/dev/null) makes the child its own session leader, so
    terminal hangups / the launching shell's process group do not reach it."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        fields = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
        assert int(fields[3]) == p.pid  # session id == pid
        assert int(fields[4]) == 0      # no controlling tty
        assert os.readlink(f"/proc/{p.pid}/fd/0") == "/dev/null"
    finally:
        p.kill()
        p.wait()


@linux_only
def test_cli_resume_takes_parameters_from_metadata(stubs, tmp_path, monkeypatch):
    seen = {}

    def fake(out, consumers, reps, seed, balanced, args, log, warmup_ks, resume=False, allow_code_change=False):
        seen.update(consumers=consumers, reps=reps, seed=seed, balanced=balanced, resume=resume, actions=args.actions,
                    warmup_ks=warmup_ks)
        return 0
    bp.CRASH_HOOK = crash_at("before_run", block_id="r01-k01", position=1)
    with pytest.raises(bp.SimulatedCrash):
        small(tmp_path)
    monkeypatch.setattr(bp, "run_experiment", fake)
    assert bp.main(["--resume", "--out", str(tmp_path), "--actions", "999"]) == 0
    assert seen == {"consumers": [1, 16], "reps": 2, "seed": 7, "balanced": False, "resume": True, "actions": 160,
                    "warmup_ks": [1]}


@linux_only
def test_cli_new_run_refuses_dir_with_journal(tmp_path):
    (tmp_path / bp.JOURNAL).write_text("")
    assert bp.main(["--out", str(tmp_path)]) == 2
