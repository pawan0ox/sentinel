"""Phase 3D.4 completion (methodology 3d4f.3): kernel capture is computed only from recorded notifications.
Synthetic artifacts reproduce the historical raw structures (verified against the original harness writer):
concurrent runs {mode, children, observations, harness_cpu_s, maxrss_kb_after} (no kernel records); lifetime runs
{rep, mode, children, observations, kernel_events_for_children, kernel_events_total} with 6-tuples
(type, pid, parent, kernel_ts, harness_receipt_ns, is_thread)."""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import benchmark_eval as be  # noqa: E402
import phase3d4_final_summary as fs  # noqa: E402
import rescore_experiment as rs  # noqa: E402

SL = "/x/snb_proc"
HP = os.getpid()
MS = 1_000_000


def child(pid=10, st=500, group="g", gk="lifetime"):
    c = {"pid": pid, "lifetime_s": 0.005, "t_spawn_ns": 1000 * MS, "t_popen_return_ns": 1001 * MS,
         "t_reap_ns": 1100 * MS, "gt_starttime": st, "gt_comm": "snb_proc", "gt_ppid": HP, "gt_read_us": 1.0}
    if gk == "lifetime":
        c.update(lifetime=group, batch=None)
    else:
        c.update(lifetime="5ms", batch=group)
    return c


def obs(pid=10, st=500, kind="proc.exec", t=1050 * MS):
    return {"t_ns": t, "collector": "process_events", "kind": kind, "pid": pid, "starttime": st, "name": "snb_proc",
            "exe": SL, "ppid": HP, "exec_transition": False, "enrichment": "complete", "identity": None,
            "exit_code": None, "kernel_timestamp_ns": None}


def kev(t, pid=10):
    return [t, pid, HP, 1050 * MS, 1050 * MS, False]


def ev(kernel_events, kernel_mode, children=None):
    return be.evaluate(children if children is not None else [child()], [obs()], sleeper=SL, harness_pid=HP,
                       group_key="lifetime", kernel_events=kernel_events, kernel_mode=kernel_mode)


@pytest.mark.parametrize("events,mode,status,num", [
    (None, "enabled", "unavailable", None),                 # missing field / explicit None
    ([], "enabled", "recorded", 0),                         # recorded empty list: measured zero
    ([], "disabled", "not_applicable", None),               # polling: absence is not loss
    (None, "disabled", "not_applicable", None),
    ([], None, "unknown", None),                            # unknown mode: uncertainty preserved
    (None, None, "unknown", None),
    ([kev("fork"), kev("exec"), kev("exit")], "enabled", "recorded", 1),
    ([kev("fork"), kev("exec"), kev("exit")], None, "recorded", 1),
])
def test_kernel_evidence_semantics(events, mode, status, num):
    r = ev(events, mode)
    s = r["summary"]["g"]
    assert r["kernel_evidence"] == s["kernel_evidence"] == status
    for k in ("fork", "exec", "exit"):
        for m in (s[f"kernel_{k}_captured"], s["legacy_kernel_captured"][k]):
            assert (m["num"], m["den"], m["status"]) == (num, 1, status)
            assert m["value"] == (None if num is None else float(num))
    assert (r["kernel_match_counts"] is None) == (status != "recorded")
    assert s["creation_captured"]["num"] == 1 and s["full_metadata"]["num"] == 1     # unrelated metrics unchanged


def test_zero_generated_denominator_and_serialization():
    r = be.evaluate([], [], sleeper=SL, harness_pid=HP, group_key="lifetime", kernel_events=None,
                    kernel_mode="enabled")
    assert r["summary"] == {} and r["kernel_evidence"] == "unavailable"
    assert be.kfrac([], "k_fork", 0, "recorded") == {"num": 0, "den": 0, "value": None, "status": "recorded"}
    s = json.loads(json.dumps(ev(None, "enabled")))["summary"]["g"]
    assert s["kernel_fork_captured"] == {"num": None, "den": 1, "value": None, "status": "unavailable"}


# ------------------------------------------------------------------ synthetic artifacts + rescoring + summary
def write(d: Path, raw, summary, config=None, workload=None):
    d.mkdir(parents=True)
    (d / "raw_runs.json").write_text(json.dumps(raw))
    (d / "summary.json").write_text(json.dumps(summary))
    (d / "env.json").write_text(json.dumps({"harness_pid": HP}))
    if config:
        (d / "config.json").write_text(json.dumps(config))
    if workload:
        (d / "workload.json").write_text(json.dumps(workload))
    return d


def hist_concurrent(root):
    raw = [{"mode": m, "children": [child(gk="batch", group=10)],
            "observations": [] if m == "polling" else [obs()], "harness_cpu_s": 1.0, "maxrss_kb_after": 1}
           for m in ("polling", "events", "hybrid")]
    summ = [{"mode": m, "batch": 10, "observed_creation": 1.0, "kernel_fork_captured": None if m == "polling" else 1.0,
             "kernel_exec_captured": None if m == "polling" else 1.0,
             "kernel_exit_captured": None if m == "polling" else 1.0} for m in ("polling", "events", "hybrid")]
    return write(root / "phase3d2-native-concurrent-20261125T092055Z-24044", raw, summ)


def hist_lifetimes(root):
    raw = [{"rep": 0, "mode": "polling", "children": [child()], "observations": [obs()],
            "kernel_events_for_children": [], "kernel_events_total": None}]
    raw += [{"rep": 0, "mode": m, "children": [child(pid=10), child(pid=11, st=511)],
             "observations": [obs(t=999 * MS), obs(pid=11, st=511)],            # pid 10: pre-poll stamp (false miss)
             "kernel_events_for_children": [kev("fork"), kev("exec"), kev("exit"), kev("fork", 11)],
             "kernel_events_total": 99} for m in ("events", "hybrid")]
    summ = [{"rep": 0, "mode": "polling", "lifetime": "g", "observed_creation": 1.0, "kernel_fork_captured": None}]
    return write(root / "phase3d2-native-lifetimes-20261128T070131Z-13690", raw, summ)


def fresh(root, sleeper=SL):
    chs = [child(), child(pid=11, st=511)]
    kevs = [kev("fork"), kev("exec"), kev("exit")]
    raw, summ = [], []
    for m in ("events", "hybrid"):
        o = [{**obs(), "t_receipt_ns": 1050 * MS, "cmdline": f"{SL} 0.005"},
             {**obs(pid=11, st=511), "t_receipt_ns": 1050 * MS, "cmdline": f"{SL} 0.005"}]
        raw.append({"rep": 0, "mode": m, "children": chs, "observations": o, "kernel_events_for_children": kevs,
                    "kernel_events_total": 3})
        live = be.evaluate(chs, o, sleeper=sleeper, harness_pid=HP, group_key="lifetime", kernel_events=kevs,
                           kernel_mode="enabled")
        summ += [{"rep": 0, "mode": m, "lifetime": g, **s} for g, s in live["summary"].items()]
    return write(root / "phase3d2-native-lifetimes-20261128T123200Z-5660", raw, summ,
                 config={"output_schema_version": 3, "methodology_version": "3d4f.2"}, workload={"sleeper": SL})


def hashes(d):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}


def test_rescore_historical_and_current_structures(tmp_path):
    hc, hl, fr = hist_concurrent(tmp_path / "in"), hist_lifetimes(tmp_path / "in"), fresh(tmp_path / "in")
    before = {d: hashes(d) for d in (hc, hl, fr)}
    out = {d: rs.rescore(d, tmp_path / "out") for d in (hc, hl, fr)}
    assert {d: hashes(d) for d in (hc, hl, fr)} == before                    # inputs untouched
    c = json.loads((out[hc] / "rescore.json").read_text())
    st = {r["mode"]: r["kernel_evidence"] for r in c["rescored"]}
    assert st == {"polling": "not_applicable", "events": "unavailable", "hybrid": "unavailable"}
    ev_run = next(r for r in c["rescored"] if r["mode"] == "events")
    assert ev_run["summary"]["10"]["kernel_fork_captured"]["num"] is None
    assert ev_run["original_kernel_aggregate"][0]["kernel_fork_captured"] == 1.0          # preserved, labelled
    assert ev_run["original_kernel_aggregate"][0]["provenance"] == "original_reported_not_recomputed"
    assert any("kernel notification records absent" in x for x in c["limitations"])
    assert c["source_methodology_version"].startswith("pre-3d4f") and c["evaluation_methodology_version"] == "3d4f.3"
    lt = json.loads((out[hl] / "rescore.json").read_text())
    hy = next(r for r in lt["rescored"] if r["mode"] == "hybrid")["summary"]["g"]
    assert hy["kernel_fork_captured"]["num"] == 2 and hy["kernel_exec_captured"]["num"] == 1
    assert (hy["legacy_creation_captured"]["num"], hy["creation_captured"]["num"]) == (1, 2)
    f = json.loads((out[fr] / "rescore.json").read_text())
    assert f["source_schema_version"] == 3 and f["source_methodology_version"] == "3d4f.2"


def test_final_summary_script_end_to_end(tmp_path, capsys):
    hc, hl, fr = hist_concurrent(tmp_path / "in"), hist_lifetimes(tmp_path / "in"), fresh(tmp_path / "in")
    o = {d: rs.rescore(d, tmp_path / "out") for d in (hc, hl, fr)}
    rc = fs.main(["--out", str(tmp_path / "s.md"), "--hist-concurrent", str(o[hc]), "--hist-lifetimes", str(o[hl]),
                  "--fresh", str(o[fr]), "--expect-recovery", f"{hl.name}:3:5"])
    text = (tmp_path / "s.md").read_text()
    assert rc == 0 and "RESULT: PASS" in text and "FAIL" not in text.replace("RESULT: PASS", "")
    assert "| events | 1 | 1 |" in text and "null/null/null | unavailable" in text
    assert len(text.splitlines()) < 80                                       # compact
    with pytest.raises(SystemExit):                                          # never overwrites
        fs.main(["--out", str(tmp_path / "s.md"), "--fresh", str(o[fr])])
    rc = fs.main(["--out", str(tmp_path / "s2.md"), "--hist-lifetimes", str(o[hl]),
                  "--expect-recovery", f"{hl.name}:3:4"])
    assert rc == 1                                                           # wrong expectation detected
