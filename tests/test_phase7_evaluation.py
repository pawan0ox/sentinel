import json
import sys

import pytest

from scripts.phase7.analysis import analyze_campaign, detection_metrics, policy_metrics
from scripts.phase7.campaign import managed_process
from scripts.phase7.common import MANIFEST, PROTOCOL, SEAL, digest, native_eligible, paired_bounds, plan, read, verify_manifest
from scripts.phase7.controlled import datasets
from scripts.phase7.live import capture_summary, safety_failure
from scripts.phase7.workload import drive


def test_plan_is_paired_and_never_labels_wsl_rows_as_native():
    protocol = read(PROTOCOL)
    rows = plan("wsl", protocol)
    assert rows == plan("wsl", protocol)
    assert len(rows) == len({row["run_id"] for row in rows}) == 80
    assert {row["profile"] for row in rows} == {"alone", "polling", "context-polling", "managed-polling"}
    for level in protocol["wsl_levels"]:
        for block in range(5):
            assert len({r["seed"] for r in rows if r["level"] == level and r["block"] == block}) == 1
    assert len(plan("native", protocol)) == 60


def test_native_qualification_rejects_wsl_root_and_nonlocal_storage():
    assert native_eligible("Linux", "6.16.kali", 1000, "ext4")
    assert not native_eligible("Linux", "6.16.microsoft", 1000, "ext4")
    assert not native_eligible("Linux", "6.16.kali", 0, "ext4")
    assert not native_eligible("Linux", "6.16.kali", 1000, "vboxsf")


def test_ground_truth_requires_pid_start_and_distinguishes_duplicates():
    expected = [{"pid": 10, "starttime": 20, "class": "short"}, {"pid": 11, "starttime": 21, "class": "long"}]
    known = {"pid": 10, "starttime": 20, "kind": "process.created", "exact": True, "source": "process_events"}
    result = capture_summary(expected, [known, known, known | {"starttime": None}, known | {"pid": 11}])
    assert result["classes"]["short"]["process.created"] == {"captured": 1, "duplicates": 1}
    assert result["classes"]["long"]["process.created"]["captured"] == 0
    assert result["noncredit_pid_matches"] == 2
    with pytest.raises(ValueError, match="duplicate"):
        capture_summary([*expected, expected[0]], [])


def test_harmless_workload_owns_outputs_and_cleans_watched_files(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    drive(tmp_path, "light", 82001)
    line, = (tmp_path / "truth.jsonl").read_text().splitlines()
    truth = json.loads(line)
    assert len(truth["children"]) == 8 and len({row["pid"] for row in truth["children"]}) == 8
    assert sum(row["class"] == "short" for row in truth["children"]) == 6
    assert all(row["starttime"] > 0 for row in truth["children"])
    assert not list(watched.iterdir())


def test_missing_and_duplicate_run_inventory():
    protocol = read(PROTOCOL)
    raw = {"mode": "wsl", "protocol_sha256": digest(PROTOCOL), "smoke_only": False, "rows": [], "sustained": [],
           "environment": {}, "fault": None, "native_controls": None, "source_intact": True, "source_hashes": {}, "abort": None}
    summary = analyze_campaign(raw)
    assert summary["complete"] == 0 and not summary["engineering_pass"]
    case = plan("wsl", protocol)[0] | {"result": None, "status": "failed", "exit": 2}
    with pytest.raises(ValueError, match="duplicate"):
        analyze_campaign(raw | {"rows": [case, case]})
    with pytest.raises(ValueError, match="protocol"):
        analyze_campaign(raw | {"protocol_sha256": "invalid"})


def test_invalid_completed_timing_rejected():
    row = plan("wsl", read(PROTOCOL))[0]
    from scripts.phase7.analysis import reduce_trial
    for value in (-1, 0, float("nan"), True):
        trial = row | {"status": "complete", "result": {"ok": True, "active": {
            "elapsed_s": value, "worker_cpu_s": 0, "workload_cpu_s": 0, "workload_peak_rss_kib": 1, "sampling_thread_cpu_s": 0}}}
        with pytest.raises(ValueError, match="numerical"):
            reduce_trial(trial)


def test_binary_metrics_never_use_ambiguous_as_true_negative():
    labels = (("ambiguous", []), ("benign", []), ("suspicious", ["SEN-103"]), ("suspicious", []))
    rows = [{"label": label, "rules": alerts, "duplicate_exact_signature": 0, "excess_alerts": 0,
             "input_receipts": 1, "unique_receipts": 1, "api_verified": None,
             "counts": {"events": 1, "incidents": 0, "policy_decisions": 0}}
            for label, alerts in labels]
    summary = detection_metrics(rows)
    assert summary["tn"] == 1 and summary["ambiguous_unflagged"] == 1 and summary["recall"] == 0.5
    policy = policy_metrics([{"expected": "observe", "recommended": "simulate_containment"},
                             {"expected": "simulate_containment", "recommended": "review"}])
    assert policy["unjustified_strong"] == policy["missed_justified_strong"] == policy["weak_label_denominator"] == 1


def test_safety_and_timeout_are_bounded(tmp_path):
    safe = {"sqlite_bytes": None, "rss_kib": 30_000, "descriptors": 40, "available_kib": 600_000}
    bounds = read(PROTOCOL)["safety"]
    assert safety_failure(safe, bounds) is None
    assert safety_failure(safe | {"available_kib": 100}, bounds) == "safety:available_memory"
    assert safety_failure(safe | {"rss_kib": 800_000}, bounds) == "safety:rss_kib"
    assert managed_process([sys.executable, "-c", "import time; time.sleep(10)"], tmp_path/"timeout.log", 0.1) == (None, "timeout")


def test_manifest_rejects_drift_and_traversal(tmp_path):
    (tmp_path / MANIFEST).parent.mkdir(parents=True)
    (tmp_path / SEAL).parent.mkdir(parents=True)
    file = tmp_path / "valid"
    file.write_text("known")
    manifest = tmp_path / MANIFEST
    manifest.write_text(f"{digest(file)}  valid\n")
    seal = tmp_path / SEAL
    seal.write_text(f"{digest(manifest)}  {MANIFEST}\n")
    assert verify_manifest(tmp_path)["entries"] == 1
    file.write_text("changed")
    with pytest.raises(ValueError, match="path mismatch"):
        verify_manifest(tmp_path)
    manifest.write_text(f"{digest(file)}  ../valid\n")
    seal.write_text(f"{digest(manifest)}  {MANIFEST}\n")
    with pytest.raises(ValueError, match="unsafe"):
        verify_manifest(tmp_path)


def test_fixtures_and_statistics_reproduce(tmp_path):
    first, second = tmp_path / "fixture-a", tmp_path / "fixture-b"
    datasets(first)
    datasets(second)
    for name, key, size in [("detection-fixtures.json", "scenarios", 144), ("policy-fixtures.json", "rows", 80)]:
        assert digest(first / name) == digest(second / name)
        assert len(read(first / name)[key]) == size
    assert paired_bounds([0, 1, 2, 3, 4], 90) == paired_bounds([0, 1, 2, 3, 4], 90)
    assert paired_bounds([], 90) is None
