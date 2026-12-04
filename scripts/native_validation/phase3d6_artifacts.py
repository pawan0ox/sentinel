"""Read and independently evaluate the Phase 3D.2 harness's supported native evidence layouts."""
from collections import Counter
from pathlib import Path
import json

import benchmark_eval as evaluation


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def evidence_path(root, name):
    if not isinstance(name, str) or not name:
        return None
    root = root.resolve()
    path = (root / name).resolve()
    return path if path.is_relative_to(root) and path != root else None


def _objects(value):
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _number(value):
    return type(value) is int


def _ground_truth(raw, config, command):
    children = raw.get("children")
    key = "batch" if command == "concurrent" else "lifetime"
    if not _objects(children) or not children:
        raise ValueError("missing workload child records")
    if any(not _number(c.get("pid")) or c["pid"] <= 0 or
           not all(_number(c.get(t)) for t in ("t_spawn_ns", "t_popen_return_ns", "t_reap_ns")) or
           not c["t_spawn_ns"] <= c["t_popen_return_ns"] <= c["t_reap_ns"] or
           not isinstance(c.get(key), str) or
           (c.get("gt_starttime") is not None and not _number(c["gt_starttime"]))
           for c in children):
        raise ValueError("incomplete or inconsistent workload ground truth")
    groups = Counter(child[key] for child in children)
    if command == "lifetimes":
        expected = {label: config["n"] for label, _ in config["lifetimes"]}
    elif command == "concurrent":
        expected = {f"batch{size}": size * config["batches"] for size in (10, 50, 100)}
    else:
        expected = {label: config["batches"] * config["burst"] for label in ("short_1ms", "long_1s")}
        if config.get("loss_anchors"):
            expected["anchor"] = config["loss_anchors"]
    if groups != expected:
        raise ValueError("workload counts do not match configuration")
    return children, key


def read_harness(hdir: Path, plan_row, manifest=None):
    """Return independently computed metrics. Raise ValueError when mandatory evidence is absent."""
    config = read_json(hdir / "config.json")
    workload = read_json(hdir / "workload.json")
    env = read_json(hdir / "env.json")
    execution = read_json(hdir / "execution.json")
    status = read_json(hdir / "run_status.json")
    if not all(isinstance(item, dict) for item in (config, workload, env, execution, status)):
        raise ValueError("missing or corrupt configuration, environment, execution, status or workload")
    command = plan_row.get("command") or plan_row.get("configuration") or {}
    cmd = command.get("cmd")
    if config.get("cmd") != cmd or cmd not in ("lifetimes", "concurrent", "loss"):
        raise ValueError("unexpected harness command")
    if config.get("experiment_id") != hdir.name or env.get("wsl") is not False or env.get("nspid_levels") != 1:
        raise ValueError("harness directory or native environment mismatch")
    if status.get("state") != "complete" or status.get("exit_code") != 0:
        raise ValueError("harness did not complete successfully")
    if (config.get("methodology_version"), config.get("output_schema_version")) != (
            evaluation.METHODOLOGY_VERSION, evaluation.OUTPUT_SCHEMA_VERSION):
        raise ValueError("unsupported harness methodology or schema")
    if not workload.get("sleeper") or not _number(workload.get("harness_pid")):
        raise ValueError("missing independent workload identity")
    for key in ("n", "reps", "spacing", "interval", "batches", "gap", "life", "burst", "rcvbuf", "loss_anchors"):
        if key in command and config.get(key) != command[key]:
            raise ValueError(f"configuration mismatch for {key}")
    if config.get("collector_instrumentation") != command.get("instrumentation", "off"):
        raise ValueError("instrumentation configuration mismatch")
    if "seed" in plan_row and config.get("seed") != plan_row["seed"]:
        raise ValueError("seed mismatch")
    source = config.get("source_sha256")
    if manifest is not None:
        if not isinstance(source, dict) or not source or any(
                manifest.get(path) != digest for path, digest in source.items()):
            raise ValueError("harness source drift")
    raw = read_json(hdir / "raw_runs.json")
    diagnostics = read_json(hdir / "diagnostics.json")
    loss = None
    if cmd == "loss":
        loss = read_json(hdir / "loss_result.json")
        if not all(isinstance(item, dict) for item in (raw, diagnostics, loss)):
            raise ValueError("missing or corrupt loss_result.json, raw_runs.json or diagnostics.json")
        if not isinstance(loss.get("summary"), dict) or loss.get("requested_rcvbuf") != config["rcvbuf"]:
            raise ValueError("invalid loss summary or requested receive buffer")
        if not _number(loss.get("effective_rcvbuf")) or loss["effective_rcvbuf"] <= 0:
            raise ValueError("effective receive buffer unavailable")
        event_diag = diagnostics.get("event_collector")
        if (not isinstance(event_diag, dict) or not _number(loss.get("loss_events"))
                or loss["loss_events"] < 0 or loss["loss_events"] != event_diag.get("loss_events")):
            raise ValueError("missing or inconsistent loss counters")
        summaries = [{"mode": "hybrid", "lifetime": group, **row}
                     for group, row in loss["summary"].items() if isinstance(row, dict)]
        raw = [{**raw, "mode": "hybrid"}]
        diagnostics = [diagnostics]
    else:
        summaries = read_json(hdir / "summary.json")
        if not _objects(raw) or not _objects(diagnostics) or not _objects(summaries):
            raise ValueError("missing or corrupt summary.json, raw_runs.json or diagnostics.json")

    modes = ["hybrid"] if cmd == "loss" else command.get("modes", config.get("modes_requested", []))
    repetitions = range(config["reps"]) if cmd == "lifetimes" else range(1)
    expected_runs = Counter((rep, mode) for rep in repetitions for mode in modes)
    if not expected_runs or Counter((r.get("rep", 0), r.get("mode")) for r in raw) != expected_runs:
        raise ValueError("raw repetitions or modes do not match plan")
    if Counter((r.get("rep", 0), r.get("mode")) for r in diagnostics) != expected_runs:
        raise ValueError("diagnostic repetitions or modes do not match plan")
    executed = execution.get("executed")
    if (not _objects(executed) or Counter(item.get("mode") for item in executed)
            != Counter(item["mode"] for item in raw)):
        raise ValueError("missing or inconsistent effective mode instrumentation")
    for item in executed:
        expected_instrumentation = None if item["mode"] == "polling" else config["collector_instrumentation"] == "on"
        if "perf_instrumentation_active" not in item or item["perf_instrumentation_active"] is not expected_instrumentation:
            raise ValueError("effective instrumentation differs from configured state")
    resource_rows = read_json(hdir / "per_child_and_resources.json")
    metrics = []
    stored = {(r.get("rep", 0), r.get("mode"), r.get("batch", r.get("lifetime"))): r for r in summaries}
    fields = ("generated", "creation_captured", "creation_captured_exact", "creation_captured_conditional",
              "exit_captured", "exit_captured_exact", "missing_creation", "missing_exit", "duplicate_creations",
              "duplicate_exits", "availability", "correctness", "full_metadata")
    for item in raw:
        children, key = _ground_truth(item, config, cmd)
        observations = item.get("observations")
        kernel = item.get("kernel_events_for_children")
        if not _objects(observations) or (kernel is not None and not isinstance(kernel, list)):
            raise ValueError("missing or malformed observations or kernel notification records")
        rep, mode = item.get("rep", 0), item["mode"]
        scores = evaluation.evaluate(children, observations, sleeper=workload["sleeper"],
                                     harness_pid=workload["harness_pid"], group_key=key, kernel_events=kernel,
                                     kernel_mode="disabled" if mode == "polling" else "enabled")
        for group, summary in scores["summary"].items():
            reported = stored.pop((rep, mode, group), None)
            if reported is None or any(reported.get(k) != summary[k] for k in fields):
                raise ValueError(f"saved lifecycle summary disagrees with raw evidence for {rep}/{mode}/{group}")
            metrics.append({"rep": rep, "mode": mode, "workload": group, **summary})
        diag = next(d for d in diagnostics if (d.get("rep", 0), d.get("mode")) == (rep, mode))
        if mode != "polling" and not isinstance(diag.get("event_collector"), dict):
            raise ValueError("missing event collector diagnostics")
        resource = next((r for r in resource_rows if r.get("rep") == rep and r.get("mode") == mode), {}) \
            if _objects(resource_rows) else {}
        diag["recomputed"] = {
            "generated": len(children),
            "children_with_known_starttime": sum(c.get("gt_starttime") is not None for c in children),
            "kernel_evidence": scores["kernel_evidence"],
            "observation_match_counts": scores["match_counts"],
            "incorrect_lifecycle_merges": None,
            "recovery_duration_s": None,
            "loss_trace": item.get("loss_trace"),
            "verification_trace": item.get("verification_trace"),
            "socket_before": item.get("socket_before"), "socket_after": item.get("socket_after"),
            "harness_cpu_s": item.get("harness_cpu_s", resource.get("harness_cpu_s")),
            "maxrss_kb_after": item.get("maxrss_kb_after", resource.get("maxrss_kb_after")),
            "poll_wall_ms_p50": resource.get("poll_wall_ms_p50"),
            "poll_wall_ms_max": resource.get("poll_wall_ms_max"),
        }
    if stored or len(summaries) != len(metrics):
        raise ValueError("unexpected or duplicate summary rows")
    return config, env, metrics, diagnostics, raw, loss
