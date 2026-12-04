from argparse import Namespace
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/native_validation"))
import phase3d6_native_runner as historical
import phase3d8_native_runner as runner
from phase3d8_native_aggregate import aggregate
from phase3d8_native_plan import MANIFEST, REGRESSION_V2_MANIFEST, SEED, plan
from phase3d8_resources import POLICY, audit


def resources(load=0.22, memory=5_173_100):
    return {"cpu_count": 2, "load_average": [load, 12.99, 6], "memory_available_kib": memory}


def read(path):
    return json.loads(path.read_text())


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


class Clock:
    def __init__(self):
        self.now = 0
        self.sleeps = []
        self.on_sleep = lambda: None

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds
        self.on_sleep()


class Campaign:
    def __init__(self, tmp_path, monkeypatch):
        self.repo = tmp_path / "repo"
        self.args = Namespace(out_root=tmp_path / "out", mode="full", family=None, seed=SEED,
                              max_duration=3600, command_timeout=900)
        self.clock = Clock()
        self.entry = self.repo / "tracked.py"
        manifest = self.repo / MANIFEST
        manifest.parent.mkdir(parents=True)
        self.entry.write_text("fixture")
        manifest.write_text(f"{hashlib.sha256(self.entry.read_bytes()).hexdigest()}  tracked.py\n")
        self.regression = "complete"
        self.commands = []
        self.samples_at = []
        self.environment = resources
        monkeypatch.setattr(runner.platform, "release", lambda: "6.16.8+kali-amd64")
        monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
        monkeypatch.setattr(runner, "clock_compatibility", lambda: {"compatible": True})
        monkeypatch.setattr(runner, "dependency_provenance", lambda _: {"distributions": {
            name: "fixture" for name in ("pytest", "pydantic", "PyYAML", "fastapi", "uvicorn", "httpx")}})
        monkeypatch.setattr(runner.shutil, "which", lambda _: "/usr/bin/cc")
        monkeypatch.setattr(runner, "_preflight", self.preflight)
        monkeypatch.setattr(runner, "run_bounded", self.command)
        monkeypatch.setattr(runner, "environment_resources", self.sample)

    def preflight(self, repo, out, *unused):
        for name in ("native_preflight.json", "cn_proc_preflight.json"):
            dump(out / name, {"native_candidate": True})
        return True

    def command(self, argv, timeout, log, status, cwd):
        self.commands.append(status)
        regression = status.name == "native_regression_command.json"
        self.clock.now += 601 if regression else 1
        if regression and self.regression == "complete":
            (status.parent / "native_regression.xml").write_text('<testsuite><testcase name="ok"/></testsuite>')
        state = self.regression if regression else "complete"
        result = {"status": state, "exit_code": 0 if state == "complete" else 1,
                  "elapsed_s": 601 if regression else 1, "timed_out": False}
        dump(status, result)
        return result

    def sample(self):
        assert self.commands[0].name == "native_regression_command.json"
        self.samples_at.append(self.clock.now)
        return self.environment()

    def use_samples(self, *sequence, fallback=None):
        queue = iter(sequence)
        self.environment = lambda: next(queue, fallback)

    def run(self):
        self.code, self.out = runner.execute(self.args, self.repo, clock=self.clock, sleep=self.clock.sleep)
        self.matrix = read(self.out / "plan.json")
        self.report = aggregate(self.out)
        path = self.out / "resource_recovery.json"
        self.trace = read(path) if path.exists() else None
        assert self.report == read(self.out / "acceptance.json")
        return self

    def assert_blocked(self, terminal, status, code, completed=0):
        assert self.code == code
        assert self.matrix["status"] == terminal
        assert self.report["status"] == "incomplete" and not self.report["native_verified"]
        assert len(self.commands) == 1 + completed
        assert self.report["native_workload_attempted"] is bool(completed)
        assert self.report["checks"]["N2_regression"]
        assert self.report["resource_recovery"]["valid"]
        remaining = [*self.matrix["native"][completed:], *self.matrix["synthetic"]]
        assert all(row["status"] == status and "argv" not in row for row in remaining)
        assert all(row["classification"] == "not_executed"
                   for row in self.report["runs"][completed:] + self.report["synthetic_runs"])


@pytest.fixture
def campaign(tmp_path, monkeypatch):
    return Campaign(tmp_path, monkeypatch)


def test_archived_load_would_skip_every_workload_but_cools_after_n2(campaign, monkeypatch, capsys):
    high = resources(18.94)
    monkeypatch.setattr(historical, "environment_resources", lambda: high)
    planned = plan()
    old_rows = [*planned["native"], *planned["synthetic"]]
    assert len(old_rows) == 41
    assert all(not historical.resource_gate(row, POLICY["max_children"])[0] for row in old_rows)

    campaign.use_samples(high, resources(9), resources(4.01), resources(4), fallback=resources())
    campaign.run()
    assert campaign.code == 2  # The mocked commands generated no benchmark artifacts.
    assert campaign.matrix["status"] == "campaign_recorded"
    assert campaign.samples_at[:4] == [601, 616, 631, 646]
    assert len(campaign.commands) == 42 and campaign.clock.sleeps == [15, 15, 15]
    assert campaign.trace["gates"][0]["started_s"] == 0
    assert campaign.report["resource_recovery"]["recovered_episodes"] == 1
    assert campaign.report["checks"]["resource_admission_evidence"]
    assert campaign.report["native_workload_attempted"] and not campaign.report["native_verified"]
    stdout = capsys.readouterr().out
    markers = ("environment checks", "verifying candidate files", "native preflight passed", "N2 regression started",
               "N2 regression complete in 601.0s", "resource stabilization started", "load=18.94",
               "resource stabilization ready", "native 1/39", "synthetic 1/2", "aggregating evidence",
               "generating evidence checksums", "final acceptance incomplete")
    assert [stdout.index(marker) for marker in markers] == sorted(stdout.index(marker) for marker in markers)


def test_memory_recovers_exactly_at_the_preserved_threshold(campaign):
    campaign.use_samples(resources(memory=524287), resources(memory=524288), fallback=resources())
    campaign.run()
    assert campaign.report["resource_recovery"]["recovered_episodes"] == 1
    assert campaign.clock.sleeps == [15]
    assert "512 MiB" in campaign.trace["gates"][0]["checks"][0]["reason"]


def test_persistent_pressure_stops_once_and_classifies_both_blocks(campaign):
    campaign.environment = lambda: resources(18.94)
    campaign.run()
    campaign.assert_blocked("resource_pressure_exhausted", "blocked_resource_pressure", 2)
    assert campaign.clock.sleeps == [15] * 12
    assert len(campaign.trace["gates"]) == 1
    assert campaign.report["resource_recovery"]["recovery_elapsed_s"] == 180
    assert set(campaign.report["objectives"].values()) == {"not_evaluated"}
    assert campaign.report["native_actual_loss"] == "not_evaluated"


@pytest.mark.parametrize("sample,reason", [(resources(memory=None), "MemAvailable"),
                                          ({**resources(), "load_average": None}, "load average"),
                                          ({**resources(), "cpu_count": None}, "CPU count")])
def test_missing_essential_measurement_never_waits(campaign, sample, reason):
    campaign.environment = lambda: sample
    campaign.run()
    campaign.assert_blocked("resource_precondition_failed", "blocked_resource_precondition", 3)
    assert not campaign.clock.sleeps and reason in campaign.trace["gates"][0]["reason"]


def test_peak_limit_is_permanent(campaign, monkeypatch):
    def oversized(*args):
        matrix = plan(*args)
        matrix["native"][0]["estimated_peak_children"] = POLICY["max_children"] + 1
        return matrix

    monkeypatch.setattr(runner, "plan", oversized)
    campaign.run()
    campaign.assert_blocked("resource_precondition_failed", "blocked_resource_precondition", 3)
    assert not campaign.clock.sleeps
    assert not campaign.report["checks"]["matrix_integrity"]


def test_terminal_wait_is_clipped_to_campaign_deadline(campaign):
    campaign.args.max_duration = 23
    campaign.environment = lambda: resources(20)
    campaign.run()
    campaign.assert_blocked("campaign_deadline_exhausted", "skipped_global_timeout", 2)
    assert campaign.clock.sleeps == [15, 8]
    assert campaign.report["resource_recovery"]["recovery_elapsed_s"] == 23


def test_interrupt_during_wait_is_preserved(campaign):
    def interrupt():
        raise KeyboardInterrupt

    campaign.clock.on_sleep = interrupt
    campaign.environment = lambda: resources(20)
    campaign.run()
    campaign.assert_blocked("interrupted_during_recovery", "blocked_interruption", 130)
    assert (campaign.out / "SHA256SUMS").exists()


def test_source_change_during_wait_prevents_launch(campaign):
    campaign.clock.on_sleep = lambda: campaign.entry.write_text("drift")
    campaign.environment = lambda: resources(20)
    campaign.run()
    campaign.assert_blocked("source_integrity_changed", "blocked_source_integrity", 3)
    assert not campaign.report["checks"]["source_integrity"]
    assert len(campaign.samples_at) == 1


def test_between_rows_rechecks_and_preserves_completed_rows_with_shared_budget(campaign):
    high = resources(20)
    campaign.use_samples(resources(), *([high] * 11), resources(), *([high] * 8), resources(), fallback=high)
    campaign.run()
    campaign.assert_blocked("resource_pressure_exhausted", "blocked_resource_pressure", 2, completed=3)
    assert [gate["recovery_elapsed_s"] for gate in campaign.trace["gates"]] == [0, 165, 120, 15]
    assert sum(campaign.clock.sleeps) == campaign.report["resource_recovery"]["recovery_elapsed_s"] == 300
    assert all(row["status"] == "complete" and row["source_integrity_after_run"] == "pass"
               for row in campaign.matrix["native"][:3])
    assert all(path.is_file() for path in campaign.commands)


@pytest.mark.parametrize("regression,expected_code", [("failed", 3), ("interrupted", 130)])
def test_n2_blocks_admission_when_not_successful(campaign, regression, expected_code):
    campaign.regression = regression
    campaign.run()
    assert campaign.code == expected_code and len(campaign.commands) == 1
    assert campaign.trace is None and not campaign.samples_at
    assert not campaign.report["checks"]["N2_regression"]
    assert all(row["classification"] == "not_executed"
               for row in campaign.report["runs"] + campaign.report["synthetic_runs"])


def test_offline_audit_rejects_missing_admission_altered_samples_and_timing(campaign):
    campaign.run()
    matrix, trace = campaign.matrix, campaign.trace
    assert audit(trace, matrix)["valid"]
    assert not audit(None, matrix)["valid"]
    assert not audit({**trace, "gates": []}, matrix)["valid"]
    forged = deepcopy(trace)
    forged["gates"][0]["checks"][0]["sample"] = resources(90)
    assert not audit(forged, matrix)["valid"]
    forged = deepcopy(trace)
    forged["gates"][0]["requested_wait_s"] = 301
    assert not audit(forged, matrix)["valid"]
    matrix["native"][0]["launch_elapsed_s"] = 3601
    assert not audit(trace, matrix)["valid"]
    dump(campaign.out / "plan.json", matrix)
    assert not aggregate(campaign.out)["checks"]["resource_admission_evidence"]


def test_legacy_resource_skips_remain_unexecuted_without_a_journal(tmp_path):
    matrix = plan()
    matrix.update(mode="full", status="campaign_recorded", manifest_path=REGRESSION_V2_MANIFEST)
    for row in matrix["native"] + matrix["synthetic"]:
        row.update(status="skipped_resource_limit", reason="one-minute load exceeds twice the online CPU count")
    dump(tmp_path / "plan.json", matrix)
    report = aggregate(tmp_path)
    assert report["status"] == "incomplete" and not report["native_workload_attempted"]
    assert report["resource_recovery"]["valid"] is None
    assert all(row["classification"] == "not_executed" and "load" in row["reason"]
               for row in report["runs"] + report["synthetic_runs"])
