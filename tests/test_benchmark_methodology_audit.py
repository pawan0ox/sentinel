"""Phase 3D.4F final methodology audit (F1-F6). Synthetic fixtures only; no collectors, no native workloads."""
import ast
import hashlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import benchmark_eval as be  # noqa: E402
import rescore_experiment as rs  # noqa: E402

SL = "/x/snb_proc"
HP = os.getpid()                       # the original evaluator uses os.getpid() as the expected ppid
MS = 1_000_000
BACKUP = Path(r"D:\skills\Sentinel_backups\phase3d4f\phase3d2_harness.py.pre3d4f.orig")
if not BACKUP.exists():
    BACKUP = Path("/mnt/d/skills/Sentinel_backups/phase3d4f/phase3d2_harness.py.pre3d4f.orig")
BACKUP_SHA = "58ac67a26d84404f2c8491bcedee1f4147ccc17660452c784db4d1de3efcad8c"


def child(pid=5000, st=100, t_spawn=1000 * MS, t_reap=2000 * MS, group="g", **kw):
    return {"pid": pid, "lifetime": group, "lifetime_s": 0.1, "batch": None, "t_spawn_ns": t_spawn,
            "t_popen_return_ns": t_spawn + MS, "t_reap_ns": t_reap, "gt_starttime": st, "gt_comm": "snb_proc",
            "gt_ppid": HP, "gt_read_us": 1.0, **kw}


def obs(pid=5000, st=100, t=1500 * MS, t_ns=None, kind="proc.exec", trans=False, receipt=True, **kw):
    o = {"t_ns": t if t_ns is None else t_ns, "t_poll_start_ns": t if t_ns is None else t_ns, "collector": "x",
         "kind": kind, "pid": pid, "starttime": st, "name": "snb_proc", "exe": SL, "ppid": HP,
         "cmdline": f"{SL} 0.1", "ruid": 1000, "euid": 1000, "rgid": 1000, "egid": 1000, "exec_transition": trans,
         "enrichment": "complete", "identity": None, "exit_code": None, "kernel_timestamp_ns": None}
    if receipt:
        o["t_receipt_ns"] = t
    o.update(kw)
    return o


def ev(children, observations, sleeper=SL, hp=HP, **kw):
    return be.evaluate(children, observations, sleeper=sleeper, harness_pid=hp, group_key="lifetime", **kw)


# ============================================================== F1 identity-aware matching
def test_f1_decision_table():
    def cls(children, o, **kw):
        return be.classify_observation(o, [i for i, c in enumerate(children) if c["pid"] == o["pid"]], children,
                                       kw.get("slack", be.DEFAULT_DRAIN_SLACK_NS))
    assert cls([child(st=100)], obs(st=200)) == ("known_mismatch", None)                       # A: no PID fallback
    assert cls([child(st=None)], obs(st=200)) == ("pid_conditional", 0)                        # B: never "exact"
    reuse = [child(st=100, t_spawn=1000 * MS, t_reap=1100 * MS), child(st=150, t_spawn=1200 * MS, t_reap=1300 * MS)]
    assert cls(reuse, obs(st=None, t=1250 * MS)) == ("ambiguous", None)                        # C: overlapping slack
    assert cls([child(st=100), child(st=100, t_spawn=1001 * MS)], obs(st=100)) == ("ambiguous", None)  # D
    assert cls([child()], obs(t=999 * MS)) == ("timing_contradiction", None)                   # E (schema 2)
    assert cls([child()], obs(t=999 * MS, receipt=False)) == ("exact", 0)                      # E not for schema 1
    late = obs(t=9000 * MS)
    assert cls([child()], late) == ("exact", 0)                                                # F: identity decides
    assert cls([child(st=None)], obs(st=None, t=9000 * MS)) == ("outside_window", None)       # F: pid-only: outside
    assert cls([child(st=None)], obs(st=None, receipt=False)) == ("pid_only_untimed", 0)      # G
    assert cls([child(st=None), child(st=None, t_spawn=1200 * MS)], obs(st=None, receipt=False)) == ("ambiguous", None)


def test_f1_capture_split_no_double_attribution_and_late_counted():
    cs = [child(pid=1, st=10), child(pid=2, st=None), child(pid=3, st=30), child(pid=3, st=30, t_spawn=1001 * MS)]
    os_ = [obs(pid=1, st=10, t=9000 * MS), obs(pid=2, st=None), obs(pid=3, st=30)]
    r = ev(cs, os_)
    s = r["summary"]["g"]
    assert s["creation_captured_exact"]["num"] == 1 and s["creation_captured_conditional"]["num"] == 1
    assert s["creation_captured"]["num"] == 2 and r["match_counts"]["ambiguous"] == 1
    assert r["match_counts"]["exact_late_receipt"] == 1
    assert sum(p["creations"] for p in r["per_child"]) == 2                 # each observation at most one child
    assert r["match_counts"]["timing_contradiction"] == 0


# ============================================================== F2 availability / empty-value ambiguity
def test_f2_field_status_and_contract():
    o = obs(cmdline="", ruid=0, euid=0, rgid=0, egid=0, ppid=0)
    assert be.field_status(o, "cmdline") == "empty_uncertain" and be.field_status(o, "ruid") == "present"
    assert be.field_status(o, "ppid") == "present"                          # zero is valid
    assert be.field_status(obs(cmdline=None), "cmdline") == "unavailable"
    o2 = obs()
    del o2["cmdline"]
    assert be.field_status(o2, "cmdline") == "not_recorded"
    cs = [child(pid=p, st=p) for p in (1, 2, 3, 4)]
    os_ = [obs(pid=1, st=1), obs(pid=2, st=2, cmdline=""), obs(pid=3, st=3, cmdline=None, exe=None),
           obs(pid=4, st=4, name="evil", exe="/bin/evil", cmdline="/bin/evil 0.1")]   # complete but incorrect
    s = ev(cs, os_)["summary"]["g"]
    c = s["availability"]["cmdline"]
    assert (c["num"], c["den"], c["empty_uncertain"], c["unavailable"]) == (2, 4, 1, 1)
    assert s["correctness"]["cmdline"] == {"num": 1, "den": 2, "value": 0.5, "incorrect": 1}  # "" excluded
    assert s["correctness"]["exe"]["incorrect"] == 1 and s["availability"]["exe"]["num"] == 3
    assert s["availability"]["ruid"]["num"] == 4


def test_f2_not_recorded_and_historical_fields():
    o = obs(exe=None, ppid=None, previous_image={"exe": SL, "name": "snb_proc"}, fork_parent_pid=HP)
    del o["cmdline"]
    s = ev([child()], [o])["summary"]["g"]
    assert s["availability"]["cmdline"]["value"] is None and s["availability"]["cmdline"]["not_recorded"] == 1
    assert s["availability"]["exe"]["num"] == 0 and s["availability"]["ppid"]["num"] == 0
    assert s["correctness"]["exe"]["den"] == 0 and s["correctness"]["exe"]["value"] is None  # 0 den != 0 %


# ============================================================== F3 independent ground truth
def _art(d: Path, workload=None, env=None, config=None, obs_exe="/plausible/snb_proc", children=None):
    d.mkdir(parents=True)
    ch = children or [child()]
    (d / "raw_runs.json").write_text(json.dumps([{"rep": 0, "mode": "hybrid", "children": ch,
                                                 "observations": [obs(exe=obs_exe)]}]))
    for name, v in (("workload.json", workload), ("env.json", env), ("config.json", config)):
        if v is not None:
            (d / name).write_text(json.dumps(v))
    return d


def _doc(out):
    return json.loads((out / "rescore.json").read_text())


def test_f3_no_circular_inference_and_sources(tmp_path):
    # no recorded sleeper: the observed exe is NOT adopted as truth -> exe correctness unavailable
    d = _doc(rs.rescore(_art(tmp_path / "a", env={"harness_pid": HP}), tmp_path / "o"))
    s = d["rescored"][0]["summary"]["g"]
    assert s["correctness"]["exe"]["den"] == 0 and s["full_metadata"]["value"] is None
    assert d["rescored"][0]["ground_truth_sources"]["sleeper"]["status"] == "unavailable"
    assert any("sleeper ground truth unavailable" in x for x in d["limitations"])
    # recorded workload ground truth: plausible-but-wrong observed exe scored incorrect
    d = _doc(rs.rescore(_art(tmp_path / "b", workload={"sleeper": SL, "harness_pid": HP}), tmp_path / "o"))
    s = d["rescored"][0]["summary"]["g"]
    assert s["correctness"]["exe"] == {"num": 0, "den": 1, "value": 0.0, "incorrect": 1}
    assert d["rescored"][0]["ground_truth_sources"]["sleeper"]["status"] == "recorded"
    # caller-supplied value is labelled as such
    d = _doc(rs.rescore(_art(tmp_path / "c", env={"harness_pid": HP}), tmp_path / "o", sleeper=SL))
    assert d["rescored"][0]["ground_truth_sources"]["sleeper"]["status"] == "caller_supplied"


def test_f3_conflicts_and_missing_harness_pid_and_starttime(tmp_path):
    d = _doc(rs.rescore(_art(tmp_path / "a", workload={"sleeper": SL}, env={"harness_pid": HP}), tmp_path / "o",
                        sleeper="/other/snb_proc"))
    assert d["rescored"][0]["ground_truth_sources"]["sleeper"]["status"] == "conflict"
    assert d["rescored"][0]["summary"]["g"]["correctness"]["exe"]["den"] == 0
    nogt = [child(gt_ppid=None, st=None)]
    d = _doc(rs.rescore(_art(tmp_path / "b", workload={"sleeper": SL}, children=nogt, obs_exe=SL), tmp_path / "o"))
    s = d["rescored"][0]["summary"]["g"]
    assert d["rescored"][0]["ground_truth_sources"]["harness_pid"]["status"] == "unavailable"
    assert s["correctness"]["ppid"]["den"] == 0 and s["full_metadata"]["value"] is None
    assert s["correctness"]["starttime"]["den"] == 0 and s["creation_captured_exact"]["num"] == 0
    assert any("lack ground-truth starttime" in x for x in d["limitations"])
    d = _doc(rs.rescore(_art(tmp_path / "c", workload={"sleeper": SL}, env={"harness_pid": HP + 1}),
                        tmp_path / "o"))                                    # env vs children gt_ppid disagree
    assert d["rescored"][0]["ground_truth_sources"]["harness_pid"]["status"] == "conflict"


# ============================================================== F4 kernel notification accounting
def k(t, pid=5000, recv=None, kts=None, thread=False, parent=1):
    return (t, pid, parent, kts, recv, thread)


def test_f4_kernel_attribution():
    reuse = [child(st=100, t_spawn=1000 * MS, t_reap=1100 * MS), child(st=150, t_spawn=1200 * MS, t_reap=1300 * MS)]
    per, c = be.match_kernel_events(reuse, [k("fork", recv=1250 * MS), k("exit", recv=1250 * MS)])
    assert c["ambiguous"] == 2 and all(sum(v.values()) == 0 for v in per.values())   # not counted for either
    per, c = be.match_kernel_events(reuse, [k("fork", recv=1050 * MS)], slack_ns=0)
    assert per[0]["fork"] == 1 and per[1]["fork"] == 0 and c["attributed"] == 1
    per, c = be.match_kernel_events([child()], [k("exec", recv=1500 * MS, kts=1), k("exec", recv=1501 * MS, kts=2),
                                                k("exec", recv=1502 * MS, kts=2)])
    assert per[0]["exec"] == 2 and c["duplicate_recorded"] == 1             # 2 legitimate EXECs + 1 duplicate
    per, c = be.match_kernel_events([child()], [k("fork", recv=None, kts=None)])
    assert per[0]["fork"] == 1 and c["attributed_untimed"] == 1             # missing receipt + kernel ts
    per, c = be.match_kernel_events(reuse, [k("fork", recv=None)])
    assert c["ambiguous"] == 1
    per, c = be.match_kernel_events([child()], [k("fork", recv=500 * MS), k("fork", recv=1500 * MS, thread=True)])
    assert c["unattributed"] == 1 and per[0]["fork"] == 0                   # incompatible timing; thread excluded


def test_f4_kernel_capture_reported_separately_and_legacy_double_count():
    reuse = [child(st=100, t_spawn=1000 * MS, t_reap=1100 * MS), child(st=150, t_spawn=1200 * MS, t_reap=1300 * MS)]
    r = ev(reuse, [], kernel_events=[k("exec", recv=1250 * MS, kts=1250 * MS)])
    s = r["summary"]["g"]
    assert s["kernel_exec_captured"]["num"] == 0 and r["kernel_match_counts"]["ambiguous"] == 1
    assert s["legacy_kernel_captured"]["exec"]["num"] == 2                  # original rule counted it twice
    assert s["creation_captured"]["num"] == 0                               # independent of observation capture


# ============================================================== F5 legacy equivalence vs the original harness
def _original_evaluate():
    if not BACKUP.exists():
        pytest.skip("original harness backup not present on this host")
    data = BACKUP.read_bytes()
    assert hashlib.sha256(data).hexdigest() == BACKUP_SHA and len(data) == 32281
    tree = ast.parse(data.decode())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "evaluate")
    ns = {"os": os, "COMM": "snb_proc", "dict": dict, "list": list}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(BACKUP), "exec"), ns)    # function only; no entry point
    return ns["evaluate"]


def test_f5_legacy_equivalence_with_original_evaluator():
    orig = _original_evaluate()
    T = 1000 * MS
    C, O, K = [], [], []

    def case(g, pid, st, obs_list, extra_children=(), kev=()):
        C.append(child(pid=pid, st=st, group=g, t_spawn=T))
        C.extend(child(pid=pid, group=g, **e) for e in extra_children)
        O.extend(obs_list)
        K.extend(kev)
    case("1_complete", 1, 11, [obs(pid=1, st=11, t=T + 1)], kev=[k("fork", pid=1, kts=T + 1, recv=T + 1)])
    case("2_name", 2, 12, [obs(pid=2, st=12, t=T + 1, name="x")])
    case("3_exe", 3, 13, [obs(pid=3, st=13, t=T + 1, exe="/bin/x")])
    case("4_ppid", 4, 14, [obs(pid=4, st=14, t=T + 1, ppid=1)])
    case("5_missing_st", 5, None, [obs(pid=5, st=None, t=T + 1)])           # original: None == None counts
    case("6_conflict_st", 6, 16, [obs(pid=6, st=99, t=T + 1)])
    case("7_before", 7, 17, [obs(pid=7, st=17, t=T - 1)])
    case("8_equal", 8, 18, [obs(pid=8, st=18, t=T)])
    case("9_after", 9, 19, [obs(pid=9, st=19, t=T + 5)])
    case("10_multi", 10, 20, [obs(pid=10, st=20, t=T + 1), obs(pid=10, st=20, t=T + 2)])
    case("11_trans", 11, 21, [obs(pid=11, st=21, t=T + 1, trans=True)])
    case("12_exit_only", 12, 22, [obs(pid=12, st=22, t=T + 1, kind="proc.exit")])
    case("13_reuse", 13, 23, [obs(pid=13, st=None, t=T + 1)], extra_children=[{"st": 33, "t_spawn": T}])
    case("14_quality", 14, 24, [obs(pid=14, st=24, t=T + 1, exe=None), obs(pid=14, st=24, t=T + 2)])  # first wins
    case("16_missing_fields", 16, 26, [obs(pid=16, st=26, t=T + 1, name=None, exe=None, ppid=None)])
    run = SimpleNamespace(ev=SimpleNamespace(kevents=K), obs=O)
    old = orig(C, run, SL, "lifetime")
    new = ev(C, O, kernel_events=K)
    for g, os_ in old["summary"].items():
        ns_ = new["summary"][g]
        assert os_["observed_creation"] == ns_["legacy_creation_captured"]["original_rounding"], g
        assert os_["full_metadata"] == round(ns_["legacy_full_metadata"]["value"], 4), g
        for kk in ("fork", "exec", "exit"):
            assert os_[f"kernel_{kk}_captured"] == round(ns_["legacy_kernel_captured"][kk]["value"], 4), g
    assert old["summary"]["5_missing_st"]["full_metadata"] == 1.0           # quirk reproduced, not "fixed"
    assert old["summary"]["7_before"]["observed_creation"] == 0.0           # the pre-poll defect itself


# ============================================================== F6 drain / completion
def _run(h, batches, fail_at=None):
    class P:
        n = 0

        def poll(self):
            P.n += 1
            if fail_at is not None and P.n == fail_at:
                raise OSError("boom")
            return [SimpleNamespace(collector="process", kind="proc.exec", data={"pid": 1})] * (batches.pop(0)
                                                                                                 if batches else 0)
    r = h.ModeRun.__new__(h.ModeRun)
    r.ev, r.poller, r.obs, r.status_samples, r.poll_wall_ms = None, P(), [], [], []
    r.poll_seq, r.polls, r.drain_polls, r.drain_info = 0, [], 0, None
    return r


def test_f6_drain_termination_reasons():
    h = pytest.importorskip("phase3d2_harness")
    d = _run(h, []).drain(wait_s=0)
    assert (d["termination"], d["polls"], d["observations"], d["completeness"]) == ("consecutive_empty", 2, 0,
                                                                                    "uncertain")
    d = _run(h, [3, 0, 2, 0, 0]).drain(wait_s=0)                            # data during drain; empty then non-empty
    assert (d["termination"], d["polls"], d["observations"]) == ("consecutive_empty", 5, 5)
    d = _run(h, [1] * 20).drain(max_polls=4, wait_s=0)
    assert (d["termination"], d["polls"]) == ("max_polls", 4)
    r = _run(h, [1, 1], fail_at=2)
    with pytest.raises(OSError):
        r.drain(wait_s=0)
    assert r.drain_info["termination"] == "collector_failure" and "boom" in r.drain_info["error"]


@pytest.mark.parametrize("behaviour,state", [("ok", "complete"), ("rc3", "finished_nonzero"),
                                             ("interrupt", "interrupted"), ("error", "failed")])
def test_f6_run_status(tmp_path, monkeypatch, behaviour, state):
    h = pytest.importorskip("phase3d2_harness")

    def fake(args, out):
        if behaviour == "interrupt":
            raise KeyboardInterrupt
        if behaviour == "error":
            raise RuntimeError("x")
        return 0 if behaviour == "ok" else 3
    monkeypatch.setattr(h, "cmd_preflight", fake)
    if behaviour in ("interrupt", "error"):
        with pytest.raises((KeyboardInterrupt, RuntimeError)):
            h.main(["--out-root", str(tmp_path), "preflight"])
    else:
        h.main(["--out-root", str(tmp_path), "preflight"])
    st = json.loads(next(tmp_path.glob("*/run_status.json")).read_text())
    assert st["state"] == state
    assert "does not mean complete" in st["note"]                           # success != complete telemetry


def test_versions():
    assert (be.METHODOLOGY_VERSION, be.OUTPUT_SCHEMA_VERSION) == ("3d4f.3", 4)   # 3d4f.3: kernel evidence
