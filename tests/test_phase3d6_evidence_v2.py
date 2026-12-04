import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/native_validation"))
import benchmark_eval as scoring
from phase3d6_native_aggregate import aggregate_experiment, aggregate_harness_run


def dump(path, name, value):
    (path / name).write_text(json.dumps(value))


def fixture(root, cmd, loss=0):
    directory = root / "runs" / f"phase3d2-native-{cmd}-fixture"
    directory.mkdir(parents=True)
    groups = {"loss": {"short_1ms": 1, "long_1s": 1}, "lifetimes": {"1ms": 1},
              "concurrent": {f"batch{size}": size for size in (10, 50, 100)}}[cmd]
    key = "batch" if cmd == "concurrent" else "lifetime"
    children = []
    for group, count in groups.items():
        for _ in range(count):
            pid = 100 + len(children)
            children.append({"pid": pid, key: group, "gt_starttime": pid,
                             "t_spawn_ns": 100, "t_popen_return_ns": 200, "t_reap_ns": 300})
    raw = {"children": children, "mode": "hybrid", "observations": []}
    score = scoring.evaluate(children, [], sleeper="/fake", harness_pid=1, group_key=key)["summary"]
    diag = {"mode": "hybrid", "event_collector": {"loss_events": loss, "loss": {
        "by_category": {"transport_enobufs": loss}, "lost_notification_count": None}}}
    dump(directory, "config.json", {
        "cmd": cmd, "experiment_id": directory.name, "methodology_version": scoring.METHODOLOGY_VERSION,
        "output_schema_version": scoring.OUTPUT_SCHEMA_VERSION, "n": 1, "lifetimes": [["1ms", 0.001]],
        "reps": 1, "batches": 1, "burst": 1, "rcvbuf": 4096, "collector_instrumentation": "off",
        "modes_requested": ["hybrid"], "source_sha256": {"test.py": "recorded"}})
    dump(directory, "workload.json", {"sleeper": "/fake", "harness_pid": 1})
    dump(directory, "env.json", {"wsl": False, "nspid_levels": 1})
    dump(directory, "execution.json", {"executed": [{"mode": "hybrid", "perf_instrumentation_active": False}]})
    dump(directory, "run_status.json", {"state": "complete", "exit_code": 0})
    dump(directory, "raw_runs.json", raw if cmd == "loss" else [raw])
    dump(directory, "diagnostics.json", diag if cmd == "loss" else [diag])
    if cmd == "loss":
        dump(directory, "loss_result.json", {"requested_rcvbuf": 4096, "effective_rcvbuf": 8192,
                                            "loss_events": loss, "summary": score})
    else:
        dump(directory, "summary.json", [{key: group, "mode": "hybrid", **metrics}
                                         for group, metrics in score.items()])
    return directory, {"output": "runs", "command": {"cmd": cmd}, "status": "complete",
                       "exit_code": 0, "validity": "valid_candidate", "source_integrity_after_run": "pass"}


@pytest.mark.parametrize("cmd,loss", [("lifetimes", 0), ("concurrent", 0), ("loss", 0), ("loss", 2)])
def test_recompute_supported_artifacts_with_optional_metrics_absent(tmp_path, cmd, loss):
    _, row = fixture(tmp_path, cmd, loss)
    result = aggregate_harness_run(row, tmp_path, {"test.py": "recorded"})
    assert result["valid"], result
    assert result["resource_measurements"][0]["harness_cpu_s"] is None
    assert result["resource_measurements"][0]["kernel_evidence"] == "unavailable"
    if cmd == "loss":
        assert result["objective_status"] == ("observed" if loss else "unobserved")


@pytest.mark.parametrize("mode", ["missing", "corrupt", "wrong_dir", "exit", "timeout", "source", "ground_truth"])
def test_invalid_artifacts_and_failed_execution(tmp_path, mode):
    directory, row = fixture(tmp_path, "loss")
    manifest = {"test.py": "recorded"}
    if mode == "missing":
        (directory / "loss_result.json").unlink()
    elif mode == "corrupt":
        (directory / "diagnostics.json").write_text("{")
    elif mode == "wrong_dir":
        row["output"] = "../wrong"
    elif mode == "exit":
        row["exit_code"] = 2
    elif mode == "timeout":
        row["timed_out"] = True
    elif mode == "source":
        manifest["test.py"] = "different"
    else:
        dump(directory, "raw_runs.json", {"children": [], "observations": []})
    assert not aggregate_harness_run(row, tmp_path, manifest)["valid"]


def test_no_false_aggregate_success_without_native_regression(tmp_path):
    _, row = fixture(tmp_path, "loss")
    dump(tmp_path, "plan.json", {"mode": "full", "native_runs": [row], "synthetic_campaigns": [],
                                "planned_native_invocation_count": 1, "planned_synthetic_campaign_count": 0,
                                "source_integrity_status": "pass", "source_manifest_sha256": "fixture"})
    dump(tmp_path, "source_integrity.json", {"status": "pass", "manifest_sha256": "fixture"})
    for name in ("native_preflight.json", "cn_proc_preflight.json"):
        dump(tmp_path, name, {"native_candidate": True})
    result = aggregate_experiment(tmp_path)
    assert result["status"] == "incomplete"
    assert result["native_pid_reuse"]["status"] == "unobserved"
