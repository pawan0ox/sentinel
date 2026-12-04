from argparse import Namespace
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/native_validation"))
import phase3d8_native_runner as runner
from phase3d8_native_aggregate import _aggregate_row, _junit, _n6, aggregate
from phase3d8_native_plan import FAMILIES, MANIFEST, PREVIOUS_MANIFEST, plan


def read(path):
    return json.loads(path.read_text())


def dump(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))


def args(tmp_path, mode, family=None):
    return Namespace(mode=mode, out_root=tmp_path / "runs", seed=5, family=family,
                     max_duration=200, command_timeout=30)


def test_final_matrix_counts_and_independent_outer_repetitions():
    p = plan(5)
    assert set(p["mandatory"]) == set(FAMILIES)
    assert p["invocations_by_family"] == {"N3": 5, "N4": 5, "N6": 15, "N8": 3, "N9": 1, "N10": 10}
    assert p["scheduled_workload_creations"] == 3748 and p["estimated_peak_children"] == 100
    assert p["native"] == plan(5)["native"] and p["native"] != plan(8)["native"]
    assert {r["command"]["reps"] for r in p["native"] if r["family"] == "N10"} == {1}


def test_plan_only_never_executes_commands_or_claims_native(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "run_bounded", lambda *a, **k: pytest.fail("plan-only ran a child"))
    code, folder = runner.execute(args(tmp_path, "plan-only"))
    assert code == 0 and not read(folder / "plan.json")["native_verification_performed"]
    assert (folder / "SHA256SUMS").is_file()
    assert not aggregate(folder)["native_verified"]


def test_non_native_mode_refuses_before_workloads(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.platform, "release", lambda: "6.6.87-microsoft-standard-WSL2")
    monkeypatch.setattr(runner, "run_bounded", lambda *a, **k: pytest.fail("non-native ran a child"))
    code, folder = runner.execute(args(tmp_path, "focused"))
    assert code == 3 and read(folder / "plan.json")["status"] == "refused_non_native_or_root"
    assert not read(folder / "acceptance.json")["native_workload_attempted"]


@pytest.mark.parametrize("drift", [False, True])
def test_mocked_final_runner_retains_failed_command_and_source_drift(tmp_path, monkeypatch, drift):
    repo = tmp_path / "repo"
    manifest = repo / MANIFEST
    manifest.parent.mkdir(parents=True)
    entry = repo / "fixture.py"
    entry.write_text("x = 1\n")
    manifest.write_text(f"{hashlib.sha256(entry.read_bytes()).hexdigest()}  fixture.py\n")
    monkeypatch.setattr(runner.platform, "release", lambda: "6.16.8+kali-amd64")
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runner, "clock_compatibility", lambda: {"compatible": True})
    monkeypatch.setattr(runner, "environment_resources", lambda: {
        "cpu_count": 4, "load_average": [0.1, 0.0, 0.0], "memory_available_kib": 5_000_000})
    monkeypatch.setattr(runner, "dependency_provenance", lambda _: {"distributions": {
        name: "test" for name in ("pytest", "pydantic", "PyYAML", "fastapi", "uvicorn", "httpx")}})
    monkeypatch.setattr(runner.shutil, "which", lambda _: "/usr/bin/cc")

    def preflight(repo, out, *unused):
        dump(out / "native_preflight.json", {"native_candidate": True})
        dump(out / "cn_proc_preflight.json", {"native_candidate": True})
        return True

    def command(argv, timeout, log, status, cwd):
        if drift:
            entry.write_text("x = 2\n")
        row = {"status": "timeout", "exit_code": -15, "timed_out": True, "elapsed_s": 1}
        dump(status, row)
        return row

    monkeypatch.setattr(runner, "_preflight", preflight)
    monkeypatch.setattr(runner, "run_bounded", command)
    code, out = runner.execute(args(tmp_path, "focused", ["N3"]), repo)
    assert code == (3 if drift else 2)
    rows = read(out / "plan.json")["native"]
    assert rows[0]["status"] == "timeout"
    assert rows[0]["source_integrity_after_run"] == ("fail" if drift else "pass")
    report = read(out / "acceptance.json")
    assert report["native_verified"] is False
    assert report["runs"][0]["classification"] == ("source_drift" if drift else "execution_incomplete")
    assert (out / "SHA256SUMS").is_file()


@pytest.mark.parametrize("command_status,exit_code,with_xml,expected_exit,expected_status", [
    ("failed", 1, True, 3, "native_regression_failed"),
    ("interrupted", -15, False, 130, "interrupted_during_regression"),
    ("complete", 0, False, 3, "native_regression_evidence_invalid"),
    ("complete", 0, True, 3, "native_regression_evidence_invalid"),
])
def test_failed_or_unverifiable_n2_gates_every_workload(
        tmp_path, monkeypatch, command_status, exit_code, with_xml, expected_exit, expected_status):
    repo = tmp_path / "repo"
    manifest = repo / MANIFEST
    manifest.parent.mkdir(parents=True)
    entry = repo / "fixture.py"
    entry.write_text("fixture")
    manifest.write_text(f"{hashlib.sha256(entry.read_bytes()).hexdigest()}  fixture.py\n")
    monkeypatch.setattr(runner.platform, "release", lambda: "6.16.8+kali-amd64")
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runner, "clock_compatibility", lambda: {"compatible": True})
    monkeypatch.setattr(runner, "dependency_provenance", lambda _: {"distributions": {"pytest": "test"}})
    monkeypatch.setattr(runner.shutil, "which", lambda _: "/usr/bin/cc")
    monkeypatch.setattr(runner, "_preflight", lambda *_: True)
    calls = []

    def command(argv, timeout, log, status, cwd):
        assert status.name == "native_regression_command.json"
        calls.append(status)
        if with_xml:
            (status.parent / "native_regression.xml").write_text(
                '<testsuite><testcase name="original failure"><failure/></testcase></testsuite>')
        result = {"status": command_status, "exit_code": exit_code, "timed_out": False}
        dump(status, result)
        return result

    monkeypatch.setattr(runner, "run_bounded", command)
    code, out = runner.execute(args(tmp_path, "full"), repo)
    report = read(out / "acceptance.json")
    assert code == expected_exit and len(calls) == 1
    assert report["checks"]["source_integrity"] is True and report["checks"]["N2_regression"] is False
    assert report["campaign_status"] == expected_status and report["native_workload_attempted"] is False
    assert len(report["runs"]) == 39 and report["native_actual_loss"] == "not_evaluated"
    assert all(row["classification"] == "not_executed" and row["reason"] == expected_status for row in report["runs"])
    assert all(status == "not_evaluated" for status in report["objectives"].values())


def test_aggregate_old_manifest_and_planned_rows_for_failed_n2(tmp_path):
    matrix = plan()
    matrix.update(mode="full", status="native_regression_failed")
    dump(tmp_path / "plan.json", matrix)
    content = "f" * 64 + "  fixture.py\n"
    path = tmp_path / Path(PREVIOUS_MANIFEST).name
    path.write_text(content)
    integrity = {"status": "pass", "manifest_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "files_checked": 1}
    dump(tmp_path / "source_integrity.json", integrity)
    dump(tmp_path / "source_after.json", integrity)
    report = aggregate(tmp_path)
    assert report["checks"]["source_integrity"] is True
    assert report["runs"][0]["classification"] == "not_executed"


@pytest.mark.parametrize("status,source,classification", [
    ("complete", None, "missing_evidence"),
    ("complete", "pass", "missing_evidence"),
    ("complete", "fail", "source_drift"),
    ("source_drift_before_run", None, "source_drift"),
    ("timeout", None, "execution_incomplete"),
    ("running", None, "execution_incomplete"),
])
def test_experiment_evidence_classifications_are_distinct(tmp_path, status, source, classification):
    row = plan()["native"][0]
    row.update(status=status, source_integrity_after_run=source)
    assert _aggregate_row(tmp_path, row, {"fixture.py": "f"}, "campaign_recorded")["classification"] == classification


def test_keyboard_interrupt_writes_command_and_signals_owned_group(tmp_path, monkeypatch):
    import phase3d6_native_runner as common

    class Child:
        pid = 123
        waits = 0

        def wait(self, *, timeout):
            self.waits += 1
            if self.waits == 1:
                raise KeyboardInterrupt
            return -15

    signals = []
    monkeypatch.setattr(common.subprocess, "Popen", lambda *a, **kw: Child())
    monkeypatch.setattr(common.os, "killpg", lambda pid, sig: signals.append((pid, sig)))
    meta = tmp_path / "command.json"
    result = common.run_bounded(["fixture"], 30, tmp_path / "command.log", meta)
    assert signals == [(123, common.signal.SIGTERM)]
    assert read(meta) == result and result["status"] == "interrupted" and result["timed_out"] is False


def test_malformed_plan_and_junit_cannot_pass(tmp_path):
    dump(tmp_path / "plan.json", {"schema": "phase3d8-native-plan-v1", "selected_families": "N3"})
    assert aggregate(tmp_path)["status"] == "incomplete"
    path = tmp_path / "bad.xml"
    path.write_text("<damaged")
    assert _junit(path) is None


@pytest.mark.parametrize("same_identity", [True, False])
def test_n6_timing_is_only_reported_for_same_identity_and_epoch(tmp_path, same_identity):
    relative = "runs/native-001/phase3d2-native-loss-example"
    dump(tmp_path / relative / "raw_runs.json", {"children": [{"pid": 8, "gt_starttime": 15,
         "t_popen_return_ns": 10, "t_reap_ns": 90, "lifetime": "anchor"}]})
    row = {"index": 1, "evidence": {"harness_dir": relative,
           "objective_status": "observed", "loss": {"requested_rcvbuf": 4096, "effective_rcvbuf": 8192},
           "resource_measurements": [{"loss_trace": [{"category": "transport_enobufs", "at_ns": 30, "epoch": 2}],
                                      "verification_trace": [{"pid": 8, "track_starttime": 15,
             "result_starttime": 15 if same_identity else 22, "state": "S", "at_ns": 45, "target_epoch": 2,
             "verified": True}]}]}}
    result = _n6(tmp_path, row)
    assert result["same_identity_reconciliations"] == int(same_identity)
    assert result["indication_to_verification_s"] == ([15e-9] if same_identity else None)


def test_downstream_verifier_requires_independent_sqlite_readback():
    from downstream_eval import verify_downstream

    children = [
        {"pid": 55, "gt_starttime": 11, "expected_name": "sh", "gt_ppid": 54,
         "expected_ppid": 54, "parent_starttime": 10, "rule": "SEN-003", "t_spawn_ns": 100, "t_reap_ns": 1000},
        {"pid": 66, "gt_starttime": 22, "expected_name": "snb_proc",
         "rule": "SEN-006", "t_spawn_ns": 150, "t_reap_ns": 1100},
    ]
    obs, events, kernel, detections, nodes = [], [], [], [], {}
    saved = {"detections": [], "incidents": [], "events": [], "links": []}
    for c in children:
        pid, start, name = c["pid"], c["gt_starttime"], c["expected_name"]
        eid, did, iid, key = f"e{pid}", f"d{pid}", f"i{pid}", f"process:{pid}:{start}"
        obs.append({"kind": "proc.exec", "data": {"pid": pid, "name": name, "starttime": start}})
        events.append({"event_id": eid, "event_type": "process.created", "pid": pid, "process_name": name,
                       "metadata": {"starttime": start}})
        kernel.extend([[typ, pid, None, 180, 200, False] for typ in ("exec", "exit")])
        detections.append({"detection_id": did, "rule_id": c["rule"], "anchor_pid": pid, "event_ids": [eid]})
        nodes[key] = {"attrs": {"identity_starttime": start}}
        saved["detections"].append({"detection_id": did, "incident_id": iid, "rule_id": c["rule"]})
        saved["incidents"].append({"incident_id": iid, "anchor_key": key, "score": {"total": 20}})
        saved["events"].append({"event_id": eid, "pid": pid, "starttime": start})
        saved["links"].append([iid, eid])
    status = {"shutdown": {"state": "complete"}, "policy": {"mode": "audit", "listener_errors": 0},
              "detection": {"listener_errors": 0, "rule_errors": {}}, "incidents": {"listener_errors": 0},
              "fabric": {"pending": 0, "dropped": 0, "fanout": {"partial": 0, "failed": 0}},
              "storage": {"delivery": dict(pending=0, flush_errors=0, incident_write_errors=0,
                                           decision_write_errors=0, rejected=0)},
              "delivery": {"translation_failed": 0, "publication_failed": 0}}
    raw = {"children": children, "expected_per_rule": 1, "observations": obs, "events": events,
           "kernel": kernel, "detections": detections, "nodes": nodes, "status": status,
           "edges": [{"src": "process:54:10", "dst": "process:55:11", "relation": "spawned"}],
           "sqlite": saved, "collector_pending": 0, "executed_responses": 0}
    assert verify_downstream(raw)["passed"]
    saved["links"].clear()
    failed = verify_downstream(raw)
    assert not failed["passed"]
    assert all(not trace["checks"]["sqlite_event_link"] for trace in failed["traces"])


def test_downstream_sqlite_reader_reads_committed_file_without_writing(tmp_path):
    import sqlite3
    from downstream_eval import read_sqlite
    from sentinel.storage import Storage
    from .conftest import proc

    path = tmp_path / "native.db"
    storage = Storage(path)
    event = proc(500, 1, "fixture")
    storage.store_event(event)
    storage.flush()
    storage.close()
    old = hashlib.sha256(path.read_bytes()).digest()
    data, responses = read_sqlite(path)
    assert data["events"] == [{"event_id": event.event_id, "pid": event.pid, "starttime": 5000}]
    assert responses == 0
    assert hashlib.sha256(path.read_bytes()).digest() == old
    assert sorted(p.name for p in tmp_path.iterdir()) == ["native.db"]
    with pytest.raises(sqlite3.OperationalError):
        read_sqlite(tmp_path / "missing.db")
