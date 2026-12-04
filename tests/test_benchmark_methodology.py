"""Phase 3D.4F: benchmark methodology (pure scoring in scripts/native_validation/benchmark_eval.py, offline
rescoring, harness timestamp/status plumbing). All fixtures are SYNTHETIC; none are recovered historical data."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import benchmark_eval as be  # noqa: E402
import rescore_experiment as rs  # noqa: E402

SL = "/x/snb_proc"
HP = 4000
MS = 1_000_000


def child(pid=10, st=500, t_spawn=120, t_ret=None, t_reap=10_000 * MS, life=0.1, label="100ms", **kw):
    return {"pid": pid, "lifetime": label, "lifetime_s": life, "batch": None, "t_spawn_ns": t_spawn,
            "t_popen_return_ns": t_ret if t_ret is not None else t_spawn + 5, "t_reap_ns": t_reap,
            "gt_starttime": st, "gt_comm": "snb_proc", "gt_ppid": HP, **kw}


def obs(pid=10, st=500, t_start=100, t_recv=130, kind="proc.exec", trans=False, **kw):
    o = {"t_ns": t_start, "t_poll_start_ns": t_start, "t_receipt_ns": t_recv, "poll_seq": 1, "collector": "x",
         "kind": kind, "pid": pid, "starttime": st, "name": "snb_proc", "exe": SL, "ppid": HP,
         "cmdline": f"{SL} 0.1", "ruid": 1000, "exec_transition": trans}
    o.update(kw)
    return o


def ev(children, observations, **kw):
    return be.evaluate(children, observations, sleeper=SL, harness_pid=HP, group_key="lifetime", **kw)


def summ(r, g="100ms"):
    return r["summary"][g]


# ------------------------------------------------------------------ timestamps / historical defect (1-10, 16)
def test_historical_pre_poll_defect_reproduced_and_corrected():
    """Synthetic fixture of the Phase 3D.3 hybrid case: poll starts 100, spawn completes 120, observation available
    130, poll ends 140; legacy timestamp 100 < spawn request 120 -> legacy rejects; identity match accepts."""
    r = ev([child(t_spawn=120)], [obs(t_start=100, t_recv=130)])
    s = summ(r)
    assert s["legacy_creation_captured"]["value"] == 0 and s["legacy_full_metadata"]["num"] == 0
    assert s["creation_captured"]["value"] == 1 and s["missing_creation"] == 0 and s["full_metadata"]["num"] == 1
    assert r["match_counts"]["exact"] == 1


@pytest.mark.parametrize("early_ms", [1.725, 1.116])
def test_synthetic_fixtures_matching_reported_discrepancies(early_ms):
    t_spawn = 1_000 * MS
    r = ev([child(t_spawn=t_spawn)], [obs(t_start=t_spawn - int(early_ms * MS), t_recv=t_spawn + 3 * MS)])
    assert summ(r)["legacy_creation_captured"]["num"] == 0 and summ(r)["creation_captured"]["num"] == 1


def test_conflicting_known_starttime_still_rejected():
    r = ev([child(st=500)], [obs(st=999)])
    assert r["match_counts"]["known_mismatch"] == 1 and summ(r)["missing_creation"] == 1


def test_process_created_before_poll_and_before_spawn_completion():
    # created before poll begins: receipt later than spawn; created before popen returned: receipt < t_popen_return
    r = ev([child(pid=10, t_spawn=50, t_ret=200), child(pid=11, t_spawn=60)],
           [obs(pid=10, t_start=100, t_recv=150), obs(pid=11, st=None, t_start=100, t_recv=130)])
    s = summ(r)
    assert s["creation_captured"]["num"] == 2
    lat = s["latency_spawn_completion_to_receipt_ms"]
    assert lat["negative"] == 1 and lat["min"] < 0                          # kept, not clamped / dropped


def test_multiple_observations_in_one_poll_and_later_drain():
    cs = [child(pid=p, st=500 + p) for p in (10, 11, 12)]
    os_ = [obs(pid=p, st=500 + p, t_recv=130) for p in (10, 11)] + [obs(pid=12, st=512, t_start=900, t_recv=950)]
    assert summ(ev(cs, os_))["creation_captured"]["num"] == 3


def test_missing_receipt_time_falls_back_to_pid_uniqueness():
    o = obs(st=None)
    del o["t_receipt_ns"]
    r = ev([child()], [o])
    assert r["match_counts"]["pid_only_untimed"] == 1                      # 3d4f.2: untimed PID-only is labelled
    assert summ(r)["latency_spawn_request_to_receipt_ms"]["n"] == 0        # unavailable, not zero


def test_percentiles_nearest_rank_and_negatives():
    p = be.percentiles([-1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
    assert (p["n"], p["min"], p["median"], p["p90"], p["p99"], p["negative"]) == (10, -1, 5, 9, 10, 1)
    assert be.percentiles([])["median"] is None


# ------------------------------------------------------------------ identity matching (11-20)
def test_unknown_starttime_single_vs_multiple_candidates_and_pid_reuse():
    one = ev([child(st=None)], [obs(st=None)])
    assert one["match_counts"]["pid_conditional"] == 1                     # 3d4f.2: conditional, not exact
    reuse = [child(pid=10, st=None, t_spawn=100, t_reap=10_000), child(pid=10, st=None, t_spawn=200, t_reap=20_000)]
    amb = ev(reuse, [obs(st=None, t_recv=5_000)])                          # compatible with both lifetimes
    assert amb["match_counts"]["ambiguous"] == 1 and summ(amb)["creation_captured"]["num"] == 0
    known = [child(pid=10, st=500, t_spawn=100), child(pid=10, st=600, t_spawn=200)]
    ex = ev(known, [obs(st=600, t_recv=5_000)])                            # identity resolves PID reuse
    assert ex["match_counts"]["exact"] == 1 and ex["per_child"][1]["creations"] == 1


def test_temporally_incompatible_observation_unmatched():
    r = ev([child(st=None, t_spawn=1000, t_reap=2000)], [obs(st=None, t_recv=500)], slack_ns=0)
    assert r["match_counts"]["outside_window"] == 1 and summ(r)["missing_creation"] == 1


def test_duplicates_transitions_and_exit_without_creation():
    cs = [child(pid=10), child(pid=11, st=511)]
    os_ = [obs(), obs(t_recv=140), obs(trans=True, name="other"), obs(kind="proc.exit"), obs(kind="proc.exit"),
           obs(pid=11, st=511, kind="proc.exit")]
    s = summ(ev(cs, os_))
    assert s["duplicate_creations"] == 1 and s["transitions"] == 1          # EXEC transition is not a duplicate
    assert s["duplicate_exits"] == 1 and s["exit_captured"]["num"] == 2 and s["missing_creation"] == 1


def test_one_observation_never_satisfies_two_processes():
    cs = [child(pid=10, st=500), child(pid=10, st=500, t_spawn=200)]       # identical identities: cannot decide
    r = ev(cs, [obs()])
    assert r["match_counts"]["ambiguous"] == 1 and summ(r)["creation_captured"]["num"] == 0


def test_metadata_errors_do_not_cause_missing_lifecycle():
    r = ev([child()], [obs(name="wrong", exe="/bin/wrong", ppid=1)])
    s = summ(r)
    assert s["creation_captured"]["num"] == 1 and s["full_metadata"]["num"] == 0
    assert s["correctness"]["exe"]["incorrect"] == 1 and s["correctness"]["name"]["incorrect"] == 1


# ------------------------------------------------------------------ metadata availability / correctness (21-29)
def test_availability_vs_correctness_partial_unavailable_and_empty_cmdline():
    cs = [child(pid=p, st=500 + p) for p in (10, 11, 12)]
    os_ = [obs(pid=10, st=510), obs(pid=11, st=511, exe=None, cmdline=None), obs(pid=12, st=512, cmdline="")]
    s = summ(ev(cs, os_))
    a = s["availability"]
    assert (a["exe"]["num"], a["exe"]["den"], a["exe"]["unavailable"]) == (2, 3, 1)
    assert s["correctness"]["exe"]["den"] == 2                             # unavailable is not incorrect
    # 3d4f.2 (F2): "" is empty_uncertain (production also uses "" for some failed reads), not confirmed retrieval
    assert (a["cmdline"]["num"], a["cmdline"]["empty_uncertain"], a["cmdline"]["unavailable"]) == (1, 1, 1)
    assert s["correctness"]["cmdline"] == {"num": 1, "den": 1, "value": 1.0, "incorrect": 0}


def test_missing_ground_truth_not_counted_incorrect():
    s = summ(ev([child(st=None)], [obs(st=500)]))
    assert s["correctness"]["starttime"]["den"] == 0 and s["correctness"]["starttime"]["value"] is None


def test_historical_fields_do_not_inflate_current_metadata():
    o = obs(exe=None, ppid=None, previous_image={"name": "snb_proc", "exe": SL}, fork_parent_pid=HP)
    s = summ(ev([child()], [o]))
    assert s["availability"]["exe"]["num"] == 0 and s["availability"]["ppid"]["num"] == 0
    assert s["full_metadata"]["num"] == 0


def test_legacy_full_metadata_predicate_preserved():
    ok, bad_ppid = obs(t_start=200), obs(pid=11, st=511, t_start=200, ppid=1)   # poll start after spawn
    s = summ(ev([child(), child(pid=11, st=511)], [ok, bad_ppid]))
    assert s["legacy_full_metadata"]["num"] == s["full_metadata"]["num"] == 1


def test_fields_not_recorded_are_unavailable_metrics():
    o = obs()
    del o["cmdline"], o["ruid"]                                            # schema-1 observations lack them
    s = summ(ev([child()], [o]))
    assert s["availability"]["cmdline"]["value"] is None and "note" in s["availability"]["ruid"]


# ------------------------------------------------------------------ diagnostics (30-36)
def test_diagnostic_interpretation_and_old_schema():
    d = {"mode": "hybrid", "registry": {"suppressed": 7}, "event_collector": {
        "enrichment_failed": {"fork:rejected": 4, "exec:vanished": 2}, "loss_events": 1,
        "attribution": {"exec_mismatch_ambiguous": 3, "fork_parent_mismatch": 1, "exit_not_zombie": 0},
        "parent_lookup": {"attempted": 5, "name_available": 4, "excluded_younger": 0, "unavailable": 1},
        "enrichment_attempts": {"exec": {"total": 9}}}}
    i = be.interpret_diagnostics(d)
    assert i["intentional_fork_rejections"] == 4 and i["retrieval_failures"] == {"exec:vanished": 2}
    assert i["withheld_exec_notifications"] == 3 and i["registry_suppressed"] == 7
    assert i["parent_lookup"]["attempted"] == 5 and "unknown" in i["loss_note"]
    old = be.interpret_diagnostics({"mode": "events", "event_collector": {"enrichment_failed": {"exec:x": 1}}})
    assert old["withheld_exec_notifications"] is None and old["parent_lookup"] is None and old["lifecycle"] is None
    assert be.interpret_diagnostics({"mode": "polling"})["event_collector"] is None


# ------------------------------------------------------------------ reproducibility / output safety (37-42)
def test_versions_and_json_serialization_of_unavailable():
    r = ev([child(st=None)], [])
    txt = json.dumps(r)
    assert r["methodology_version"] == be.METHODOLOGY_VERSION and be.OUTPUT_SCHEMA_VERSION >= 2
    assert json.loads(txt)["summary"]["100ms"]["latency_spawn_request_to_receipt_ms"]["median"] is None


def _artifact(d: Path, schema1=True):
    d.mkdir(parents=True)
    o = obs(t_start=100, t_recv=130)
    if schema1:
        for k in ("t_receipt_ns", "t_poll_start_ns", "poll_seq", "cmdline", "ruid"):
            o.pop(k)
    (d / "raw_runs.json").write_text(json.dumps([{"rep": 0, "mode": "hybrid", "children": [child(t_spawn=120)],
                                                 "observations": [o]}]))
    (d / "summary.json").write_text(json.dumps([{"rep": 0, "mode": "hybrid", "lifetime": "100ms",
                                                 "observed_creation": 0.0}]))
    (d / "env.json").write_text(json.dumps({"harness_pid": HP}))
    (d / "diagnostics.json").write_text(json.dumps([{"mode": "hybrid"}]))
    return d


def test_offline_rescore_does_not_modify_inputs_and_preserves_original(tmp_path):
    src = _artifact(tmp_path / "phase3d2-native-lifetimes-synthetic")
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in src.iterdir()}
    out = rs.rescore(src, tmp_path / "rescored")
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in src.iterdir()} == before
    doc = json.loads((out / "rescore.json").read_text())
    assert doc["original_summary"][0]["observed_creation"] == 0.0          # verbatim
    s = doc["rescored"][0]["summary"]["100ms"]
    assert s["creation_captured"]["num"] == 1 and s["legacy_creation_captured"]["num"] == 0
    assert doc["source_schema_version"] == 1 and any("schema 1" in x for x in doc["limitations"])
    assert s["latency_spawn_request_to_receipt_ms"]["n"] == 0
    with pytest.raises(SystemExit):
        rs.rescore(src, src)                                               # never writes into the source


def test_harness_outdirs_status_and_receipt_timestamps(tmp_path, monkeypatch):
    h = pytest.importorskip("phase3d2_harness")
    a, b = h.new_outdir(tmp_path, "lifetimes"), h.new_outdir(tmp_path, "lifetimes")
    assert a != b
    h.write_status(a, "running")
    assert json.loads((a / "run_status.json").read_text())["state"] == "running"  # interrupted = still running

    class O:
        def __init__(self, pid):
            self.collector, self.kind, self.data = "process_events", "proc.exec", {"pid": pid, "starttime": 1}

    class C:
        batches = [[O(1), O(2)], [], []]

        def poll(self):
            return self.batches.pop(0) if self.batches else []
    run = h.ModeRun.__new__(h.ModeRun)
    run.ev, run.poller, run.obs, run.status_samples, run.poll_wall_ms = None, C(), [], [], []
    run.poll_seq, run.polls, run.drain_polls = 0, [], 0
    run.poll_once()
    o1, o2 = run.obs
    assert o1["t_receipt_ns"] >= o1["t_poll_start_ns"] == o1["t_ns"] and o1["poll_seq"] == o2["poll_seq"] == 1
    assert run.polls[0]["observations"] == 2 and run.polls[0]["t_end_ns"] >= run.polls[0]["t_start_ns"]
