"""Independently validate final Phase 3 native run artifacts and classify objectives."""
from collections import Counter, defaultdict
import hashlib
import statistics
import sqlite3
from pathlib import Path
import xml.etree.ElementTree as ET

from downstream_eval import read_sqlite, verify_downstream
from phase3d6_artifacts import evidence_path, read_json
from phase3d6_native_aggregate import aggregate_fault_results, aggregate_harness_run
from phase3d8_native_plan import FAMILIES, MANIFEST, PREVIOUS_MANIFEST, REGRESSION_V2_MANIFEST, SCHEMA, plan
from phase3d8_resources import STOP_STATUSES, audit as audit_resources


def _command_passed(status):
    return (isinstance(status, dict) and status.get("status") == "complete"
            and status.get("exit_code") == 0 and status.get("timed_out") is False)


def _junit(path):
    try:
        root = ET.parse(path).getroot()
        cases = list(root.iter("testcase"))
    except (OSError, ET.ParseError):
        return None
    failed = [case.attrib.get("name") for case in cases if case.find("failure") is not None
              or case.find("error") is not None]
    skipped = [{"test": case.attrib.get("name"), "reason": case.find("skipped").attrib.get("message")}
               for case in cases if case.find("skipped") is not None]
    return {"collected": len(cases), "passed": len(cases) - len(failed) - len(skipped),
            "failed": failed, "skipped": skipped}


def regression_passed(regression, command):
    return bool(regression and regression["passed"] > 0 and not regression["failed"]
                and _command_passed(command)
                and all("original harness backup" in (s["reason"] or "") for s in regression["skipped"]))


def _provenance(path):
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows = dict((name, digest) for digest, name in (
            line.split(maxsplit=1) for line in path.read_text().splitlines() if line))
        return digest, rows
    except (OSError, ValueError):
        return None, None


def _valid_workload_artifacts(exp, row, manifest):
    out = evidence_path(exp, row["output"])
    cmd = row["command"]["cmd"]
    paths = sorted(out.glob(f"phase3d2-native-{cmd}-*")) if out else []
    if len(paths) != 1 or not paths[0].resolve().is_relative_to(out):
        raise ValueError("missing or ambiguous harness directory")
    folder = paths[0]
    config = read_json(folder / "config.json")
    status = read_json(folder / "run_status.json")
    environment = read_json(folder / "env.json")
    sources = config["source_sha256"]
    if (environment["wsl"] is not False or environment["nspid_levels"] != 1 or not sources
            or any(manifest.get(name) != h for name, h in sources.items())
            or any(config.get(k) != v for k, v in row["command"].items() if k != "instrumentation")
            or config["collector_instrumentation"] != row["command"]["instrumentation"]
            or config["seed"] != row["seed"] or config["experiment_id"] != folder.name):
        raise ValueError("inconsistent harness provenance")
    if status["state"] not in ("complete", "finished_nonzero"):
        raise ValueError("harness did not complete")
    return folder


def _stability(raw, row):
    cfg = row["command"]
    samples = raw["samples"]
    children = raw["children"]
    status = raw["status"]
    diag = raw["final_collector"]
    if raw["schema"] != "phase3d8-stability-v1" or raw["configured_duration_s"] != cfg["duration"]:
        raise ValueError("unsupported stability artifact")
    if len(children) != row["process_count"] or len(samples) != cfg["duration"] // 2 or not all(
            type(c.get("pid")) is int and type(c.get("t_reap_ns")) is int for c in children):
        raise ValueError("incomplete stability workload or samples")
    checks = {
        "duration": samples[-1]["elapsed_s"] >= cfg["duration"] * 0.95,
        "rss_within_ceiling": all(type(s["rss_kib"]) is int and 0 < s["rss_kib"] <= 384 * 1024 for s in samples),
        "cpu_measured": all(s["usage"]["cpu_s"] >= 0 for s in samples),
        "track_and_queue_within_bounds": all(s["tracks"] <= s["track_capacity"] and s["queue"]["consistent"]
                                             and s["queue"]["high_water"] <= s["queue"]["capacity"] for s in samples),
        "registry_within_bounds": all(s["registry"]["entries"] <= 100_000 and
                                      s["registry"]["pid_index_entries"] <= s["registry"]["pid_index_capacity"]
                                      for s in samples),
        "runtime_within_bounds": all(s["fabric"]["pending"] <= s["fabric"]["max_buffer"]
                                     and s["storage"]["pending"] <= s["storage"]["max_pending"] for s in samples),
        "no_observed_delivery_losses": diag["queue"]["dropped"] == diag["queue"]["after_drain"]["claim_failed"] == 0
        and status["fabric"]["dropped"] == status["fabric"]["fanout"]["failed"] == status["fabric"]["fanout"]["partial"] == 0,
        "shutdown_and_drain": raw["shutdown_completed"] and diag["queue"]["depth"] == status["fabric"]["pending"]
        == status["storage"]["delivery"]["pending"] == status["loop_errors"] == 0,
        "safe_configuration": status["policy"]["mode"] == "audit" and diag["perf"]["enabled"] is False,
    }
    return {"passed": all(checks.values()), "checks": checks, "samples": samples,
            "final": status, "harness_peak_rss_kib": max(s["rss_kib"] for s in samples) if all(
                type(s["rss_kib"]) is int for s in samples) else None}


NOT_EXECUTED = {"planned", "skipped_resource_limit", *STOP_STATUSES.values()}


def _aggregate_row(exp, row, manifest, campaign_status):
    execution = row.get("status")
    result = {"family": row["family"], "index": row["index"], "repetition": row["repetition"],
              "execution": execution, "evidence_valid": False, "objective": "unavailable"}
    if execution in NOT_EXECUTED:
        reason = row.get("reason") or campaign_status
        return {**result, "classification": "not_executed", "objective": "not_evaluated", "reason": reason}
    if execution == "source_drift_before_run":
        return {**result, "classification": "source_drift", "objective": "not_evaluated",
                "reason": "pre-run source verification failed, workload did not execute"}
    if row.get("source_integrity_after_run") == "fail":
        return {**result, "classification": "source_drift", "reason": "post-run source verification failed"}
    completed_n8_failure = row["family"] == "N8" and row.get("exit_code") == 2
    if execution in ("timeout", "interrupted") or (execution == "failed" and not completed_n8_failure):
        return {**result, "classification": "execution_incomplete", "reason": execution}
    if execution == "running":
        return {**result, "classification": "execution_incomplete", "reason": "no terminal workload record"}
    if not manifest or row.get("source_integrity_after_run") != "pass":
        return {**result, "classification": "missing_evidence", "reason": "missing source verification for attempted workload"}
    directory = evidence_path(exp, row.get("output"))
    if directory is None or not any(directory.glob(f"phase3d2-native-{row['command']['cmd']}-*")):
        return {**result, "classification": "missing_evidence", "reason": "workload artifacts are absent"}
    if row["family"] not in ("N8", "N9"):
        measured = aggregate_harness_run(row, exp, manifest)
        objective = measured["objective_status"]
        classification = "invalid_evidence" if not measured["valid"] else (
            "objective_unobserved" if objective == "unobserved" else "valid_evidence")
        return {**result, "evidence_valid": measured["valid"], "evidence": measured,
                "objective": objective, "classification": classification}
    try:
        # N8 returns 2 for an observed objective failure with complete evidence.
        if row.get("timed_out") or row.get("exit_code") not in ((0, 2) if row["family"] == "N8" else (0,)):
            raise ValueError("workload timed out or failed to execute")
        folder = _valid_workload_artifacts(exp, row, manifest)
        if row["family"] == "N8":
            raw = read_json(folder / "downstream_raw.json")
            if raw["expected_per_rule"] != row["command"]["n"]:
                raise ValueError("downstream child count configuration mismatch")
            database = folder / "sentinel.db"
            persisted, executed = read_sqlite(database)
            if raw["sqlite"] != persisted or raw["executed_responses"] != executed:
                raise ValueError("downstream readback disagrees with archived SQLite")
            evidence = verify_downstream(raw)
            if evidence != read_json(folder / "summary.json"):
                raise ValueError("downstream summary disagrees with independent evidence")
        else:
            evidence = _stability(read_json(folder / "stability.json"), row)
    except (KeyError, ValueError, TypeError, IndexError, sqlite3.DatabaseError) as exc:
        return {**result, "classification": "invalid_evidence", "reason": str(exc)}
    return {**result, "evidence_valid": True, "objective": "achieved" if evidence["passed"] else "failed",
            "classification": "valid_evidence" if evidence["passed"] else "objective_failed", "evidence": evidence}


def _n6(exp, row):
    evidence = row["evidence"]
    metrics = evidence["resource_measurements"][0]
    loss = [event for event in metrics.get("loss_trace") or [] if event["category"] == "transport_enobufs"]
    verification = metrics.get("verification_trace")
    raw = read_json(exp / evidence["harness_dir"] / "raw_runs.json")
    anchors = {(c["pid"], c["gt_starttime"]): c for c in raw["children"]
               if c["lifetime"] == "anchor" and c.get("gt_starttime") is not None}
    times = []
    for check in verification or []:
        identity = (check["pid"], check["track_starttime"])
        anchor = anchors.get(identity)
        if not anchor or not check["verified"] or check["result_starttime"] != identity[1] or check["state"] == "Z":
            continue
        markers = [event["at_ns"] for event in loss if event["epoch"] == check["target_epoch"]
                   and anchor["t_popen_return_ns"] <= event["at_ns"] <= check["at_ns"] <= anchor["t_reap_ns"]]
        if markers:
            times.append((check["at_ns"] - max(markers)) / 1e9)
    return {"index": row["index"], "requested_rcvbuf": evidence["loss"]["requested_rcvbuf"],
            "effective_rcvbuf": evidence["loss"]["effective_rcvbuf"],
            "transport_objective": evidence["objective_status"], "enobufs_trace_count": len(loss),
            "same_identity_reconciliations": len(times) if isinstance(verification, list) else None,
            "indication_to_verification_s": times or None, "historical_reconstruction": False}


def _observed_reuse(exp, rows):
    pids = defaultdict(set)
    for row in rows:
        if row["family"] not in ("N3", "N4", "N6", "N10") or not row["evidence_valid"]:
            continue
        raw = read_json(exp / row["evidence"]["harness_dir"] / "raw_runs.json")
        for group in raw if isinstance(raw, list) else [raw]:
            for c in group["children"]:
                if type(c.get("gt_starttime")) is int:
                    pids[c["pid"]].add(c["gt_starttime"])
    return {str(pid): sorted(starts) for pid, starts in pids.items() if len(starts) > 1}


def aggregate(exp: Path) -> dict:
    metadata = read_json(exp / "plan.json")
    if not isinstance(metadata, dict) or metadata.get("schema") != SCHEMA:
        return {"status": "incomplete", "reason": "missing or malformed final plan", "native_verified": False}
    try:
        return _aggregate(exp, metadata)
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        return {"status": "incomplete", "reason": f"malformed final evidence: {exc}", "native_verified": False}


def _aggregate(exp, metadata):
    expected = plan(metadata["seed"], metadata["selected_families"])
    rows = metadata["native"]
    synthetic_rows = metadata["synthetic"]
    task_keys = ("family", "index", "repetition", "command", "output", "seed",
                 "estimated_peak_children", "process_count", "timeout_s")
    synthetic_keys = ("name", "output", "timeout_s")
    shapes_match = ([[r[k] for k in task_keys] for r in rows] ==
                    [[r[k] for k in task_keys] for r in expected["native"]] and
                    [[r[k] for k in synthetic_keys] for r in synthetic_rows] ==
                    [[r[k] for k in synthetic_keys] for r in expected["synthetic"]])
    manifest_path = metadata.get("manifest_path", PREVIOUS_MANIFEST)
    if manifest_path not in (MANIFEST, REGRESSION_V2_MANIFEST, PREVIOUS_MANIFEST):
        raise ValueError("unknown candidate manifest path")
    digest, manifest = _provenance(exp / Path(manifest_path).name)
    source = read_json(exp / "source_integrity.json")
    source_after = read_json(exp / "source_after.json")
    source_ok = bool(manifest) and all(isinstance(s, dict) and s.get("status") == "pass" and
                                      s.get("manifest_sha256") == digest and s.get("files_checked") == len(manifest)
                                      for s in (source, source_after))
    preflight = read_json(exp / "native_preflight.json")
    connector = read_json(exp / "cn_proc_preflight.json")
    clocks = read_json(exp / "time_namespace.json")
    dependencies = read_json(exp / "dependencies.json")
    packages = ("pytest", "pydantic", "PyYAML", "fastapi", "uvicorn", "httpx")
    dependency_ok = (isinstance(dependencies, dict) and bool(dependencies.get("compiler")) and
                     all((dependencies.get("distributions") or {}).get(name) for name in packages))
    env_ok = all(isinstance(p, dict) and p.get("native_candidate") is True for p in (preflight, connector)) and (
        isinstance(clocks, dict) and clocks.get("compatible") is True)
    regression = _junit(exp / "native_regression.xml")
    regression_command = read_json(exp / "native_regression_command.json")
    regression_ok = regression_passed(regression, regression_command)
    campaign_status = metadata.get("status", "unknown")
    if campaign_status == "source_integrity_changed" or any(
            row.get("source_integrity_after_run") == "fail" for row in rows + synthetic_rows):
        source_ok = False
    if campaign_status == "planned" and metadata.get("mode") == "full":
        if isinstance(regression_command, dict):
            campaign_status = "unfinalized_regression"
        elif env_ok:
            campaign_status = "unfinalized_after_preflight"
    runs = [_aggregate_row(exp, row, manifest, campaign_status) for row in rows]
    grouped = {family: [r for r in runs if r["family"] == family] for family in FAMILIES}
    required = ("N3", "N4", "N6", "N8", "N9", "N10")
    native_counts = {group: sum(r["evidence_valid"] for r in grouped[group]) for group in required}
    evidence_ok = {group: bool(grouped[group]) and native_counts[group] == len(grouped[group]) for group in required}
    controls = aggregate_fault_results(exp / "synthetic/collector/phase3d6_fault_results.json")
    control_truth = controls.get("ground_truth_evaluation") or {}
    downstream_tests = _junit(exp / "synthetic/downstream/report.xml")
    synthetic = {row["name"]: row for row in synthetic_rows}

    def synthetic_done(name, command):
        row = synthetic.get(name, {})
        return (_command_passed(row) and row.get("source_integrity_after_run") == "pass"
                and _command_passed(read_json(exp / command)))

    collector_controls = (synthetic_done("collector-fault-campaign", "synthetic/collector/command.json")
                          and controls.get("valid") is True and controls.get("scenario_count", 0) >= 25
                          and control_truth.get("fabricated_lifecycle_observations") == 0
                          and control_truth.get("wrong_exact_identity_attributions") == 0)
    downstream_controls = (synthetic_done("downstream-fault-tests", "synthetic/downstream/command.json")
                           and downstream_tests and downstream_tests["passed"] >= 10
                           and not downstream_tests["failed"] and not downstream_tests["skipped"])
    synthetic_results = []
    for row in synthetic_rows:
        execution = row["status"]
        passed_control = collector_controls if row["name"] == "collector-fault-campaign" else downstream_controls
        classification = ("not_executed" if execution in NOT_EXECUTED else "valid_evidence" if passed_control
                          else "execution_incomplete" if execution in ("running", "timeout", "interrupted")
                          else "invalid_or_failed_evidence")
        synthetic_results.append({"name": row["name"], "execution": execution, "classification": classification,
                                  "reason": row.get("reason") or (campaign_status if execution in NOT_EXECUTED else None)})
    if manifest_path == MANIFEST:
        resource_report = audit_resources(read_json(exp / "resource_recovery.json"), metadata)
    else:
        resource_report = {"valid": None, "reason": "historical runner used immediate resource gates"}
    n6 = [_n6(exp, row) for row in grouped["N6"] if row["evidence_valid"]]
    recovered = any((r["same_identity_reconciliations"] or 0) > 0 for r in n6)
    actual_loss = any(r["transport_objective"] == "observed" for r in n6)
    reuse = _observed_reuse(exp, runs)

    def capture_ok(family):
        return evidence_ok[family] and all(
            not any(m["duplicate_creations"] or m["duplicate_exits"] for m in r["evidence"]["modes"])
            and all((m["observation_match_counts"].get("known_mismatch") or 0) == 0
                    for m in r["evidence"]["resource_measurements"])
            and any(m["mode"] == "hybrid" and (m["creation_captured_exact"]["num"] or 0) > 0
                    and (m["exit_captured"]["num"] or 0) > 0 for m in r["evidence"]["modes"])
            for r in grouped[family])

    metadata_ok = evidence_ok["N3"] and all(
        any(m["workload"] == "2s" and m["mode"] == "hybrid" and
            (m["correctness"]["starttime"]["num"] or 0) > 0 and (m["correctness"]["exe"]["num"] or 0) > 0
            for m in r["evidence"]["modes"]) for r in grouped["N3"])
    per_instrumentation = defaultdict(list)
    for r in grouped["N10"]:
        if r["evidence_valid"]:
            resources = r["evidence"]["resource_measurements"]
            if not all(type(metric["harness_cpu_s"]) in (int, float) for metric in resources):
                continue
            per_instrumentation[r["evidence"]["instrumentation"]].append(sum(m["harness_cpu_s"] for m in resources))
    overhead_ok = evidence_ok["N10"] and all(len(per_instrumentation[mode]) == 5 for mode in ("off", "on"))
    checks = {
        "N1_environment_and_clocks": bool(env_ok),
        "source_integrity": source_ok, "matrix_integrity": shapes_match, "dependency_provenance": dependency_ok,
        "N2_regression": bool(regression_ok),
        "N3_sequential_lifecycle": capture_ok("N3"), "N4_concurrent_lifecycle": capture_ok("N4"),
        "N5_metadata": metadata_ok, "N6_transport_and_reconciliation": evidence_ok["N6"] and
        bool(collector_controls) and actual_loss and recovered,
        "N7_pid_reuse_controls_and_ordering": bool(collector_controls),
        "N8_downstream_and_persistence": evidence_ok["N8"] and bool(downstream_controls) and
        all(r["objective"] == "achieved" for r in grouped["N8"]),
        "N9_stability_and_shutdown": evidence_ok["N9"] and all(r["objective"] == "achieved" for r in grouped["N9"]),
        "N10_instrumentation_overhead": overhead_ok,
    }
    if manifest_path == MANIFEST:
        checks["resource_admission_evidence"] = resource_report["valid"] is True
    complete_plan = metadata.get("mode") == "full" and set(metadata["selected_families"]) == set(FAMILIES)
    attempted = bool(env_ok and metadata.get("native_verification_performed") is True)
    passed = (complete_plan and attempted and all(checks.values()) and
              (manifest_path != MANIFEST or campaign_status == "campaign_recorded"))
    objectives = {
        "N3": "achieved" if checks["N3_sequential_lifecycle"] else "failed" if evidence_ok["N3"] else "incomplete",
        "N4": "achieved" if checks["N4_concurrent_lifecycle"] else "failed" if evidence_ok["N4"] else "incomplete",
        "N5": "achieved" if metadata_ok else "failed" if evidence_ok["N3"] else "incomplete",
        "N6": "achieved" if checks["N6_transport_and_reconciliation"] else
        "unobserved" if evidence_ok["N6"] and collector_controls else "incomplete",
        "N7_native_reuse": "observed" if reuse else "unobserved",
        "N8": "achieved" if checks["N8_downstream_and_persistence"] else
        "failed" if any(r["objective"] == "failed" for r in grouped["N8"]) else "incomplete",
        "N9": "achieved" if checks["N9_stability_and_shutdown"] else
        "failed" if any(r["objective"] == "failed" for r in grouped["N9"]) else "incomplete",
        "N10": "achieved" if overhead_ok else "incomplete",
    }
    for family in tuple(objectives):
        workload_family = {"N5": "N3", "N7_native_reuse": "N6"}.get(family, family)
        if grouped[workload_family] and all(r["classification"] == "not_executed" for r in grouped[workload_family]):
            objectives[family] = "not_evaluated"
    loss_state = "not_evaluated" if not n6 else "unobserved"
    reuse_state = "not_evaluated" if not any(r["evidence_valid"] for r in runs) else "unobserved"
    executed_controls = {r["name"] for r in synthetic_results if r["classification"] != "not_executed"}
    measured_failure = ("failed" in objectives.values() or bool(regression and regression["failed"])
                        or ("collector-fault-campaign" in executed_controls and controls.get("status") == "fail")
                        or ("downstream-fault-tests" in executed_controls and bool(downstream_tests and downstream_tests["failed"])))
    return {"schema": "phase3d8-native-acceptance-v3", "campaign_status": campaign_status,
            "status": "pass" if passed else
            "fail" if measured_failure else "incomplete",
            "native_verified": passed, "native_workload_attempted": attempted, "checks": checks, "objectives": objectives,
            "valid_native_rows_by_family": native_counts, "manifest_sha256": digest, "regression": regression,
            "native_pid_reuse": "observed" if reuse else reuse_state, "native_pid_reuse_pairs": reuse,
            "loss_and_reconciliation": n6, "native_actual_loss": "observed" if actual_loss else loss_state,
            "native_identity_recovery": "observed" if recovered else loss_state,
            "historical_reconstruction": "unsupported", "long_soak": "not_run",
            "instrumentation_outer_cpu_s": {mode: {"samples": values, "median": statistics.median(values)}
                                             for mode, values in per_instrumentation.items() if values},
            "controlled_collector": controls, "controlled_downstream": downstream_tests, "runs": runs,
            "synthetic_runs": synthetic_results, "resource_recovery": resource_report,
            "environment": preflight, "time_namespace": clocks}
