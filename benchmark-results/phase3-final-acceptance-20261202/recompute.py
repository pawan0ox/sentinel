"""Offline quantitative cross-check of the Phase 3 native acceptance archive."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import xml.etree.ElementTree as ET

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts/native_validation"))
from benchmark_eval import evaluate, match_kernel_events, match_observations, percentiles
from downstream_eval import read_sqlite, verify_downstream


def load(path):
    with path.open() as stream:
        return json.load(stream)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def verify_inventory(inventory, base):
    entries = {}
    for line in inventory.read_text().splitlines():
        value, filename = line.split("  ", 1)
        path = (base / filename).resolve()
        assert path.is_relative_to(base.resolve()) and path not in entries
        assert digest(path) == value, path
        entries[path] = value
    return entries


def tests(path):
    root = ET.parse(path)
    cases = list(root.iter("testcase"))
    failures = [x.get("name") for x in cases if x.find("failure") is not None or x.find("error") is not None]
    skips = {x.get("name"): x.find("skipped").get("message") for x in cases if x.find("skipped") is not None}
    assert not failures and len(cases) == len({(x.get("classname"), x.get("name")) for x in cases})
    return {"collected": len(cases), "passed": len(cases) - len(skips), "skipped": skips, "failed": failures}


def case(command):
    assert command["status"] == "complete" and command["exit_code"] == 0 and not command["timed_out"]


def admission(matrix, journal):
    policy = dict(max_children=100, minimum_mem_available_kib=524288, load_per_online_cpu=2,
                  poll_interval_s=15, max_episode_s=180, max_cumulative_s=300)
    assert journal["policy"] == matrix["resource_policy"] == policy
    assert journal["campaign_budget_s"] == matrix["max_duration_s"] == 3600
    total = 0
    for row, gate in zip(matrix["native"] + matrix["synthetic"], journal["gates"], strict=True):
        assert row["output"] == gate["output"] and gate["outcome"] == "ready"
        assert gate["started_s"] <= gate["checks"][0]["at_s"] <= gate["checks"][-1]["at_s"] <= gate["ended_s"]
        assert gate["ended_s"] <= row["launch_elapsed_s"] < 3600
        assert row.get("estimated_peak_children", 0) <= policy["max_children"]
        for i, check in enumerate(gate["checks"]):
            sample = check["sample"]
            assert sample["cpu_count"] == 4
            meets_limits = sample["memory_available_kib"] >= 524288 and sample["load_average"][0] <= 8
            assert meets_limits is (i == len(gate["checks"]) - 1)
            assert check["decision"] == ("ready" if meets_limits else "pressure")
        assert row["resource_preflight"] == gate["checks"][-1]["sample"]
        assert gate["recovery_elapsed_s"] <= 180
        total += gate["recovery_elapsed_s"]
    assert total <= 300
    first = journal["gates"][0]
    assert abs(total - (first["ended_s"] - first["checks"][0]["at_s"])) < 1e-6
    return {"gates": len(journal["gates"]), "total_elapsed_s": total, "elapsed_requested_s": first["requested_wait_s"],
            "first_gate": first, "first_launch_s": matrix["native"][0]["launch_elapsed_s"],
            "last_launch_s": matrix["synthetic"][-1]["launch_elapsed_s"]}


def aggregate_lifecycle(by_group, raw, group_key, workload, family):
    children = raw["children"]
    mode = raw["mode"]
    scored = evaluate(children, raw["observations"], sleeper=workload["sleeper"],
                      harness_pid=workload["harness_pid"], group_key=group_key,
                      kernel_events=raw["kernel_events_for_children"],
                      kernel_mode="disabled" if mode == "polling" else "enabled")
    for group, scores in scored["summary"].items():
        record = by_group[family, mode, group]
        for key in ("generated", "missing_creation", "missing_exit", "duplicate_creations", "duplicate_exits"):
            record[key] += scores[key]
        for key in ("creation_captured", "creation_captured_exact", "creation_captured_conditional",
                    "exit_captured", "exit_captured_exact", "full_metadata"):
            record[key] += scores[key]["num"]
        record["known_ground_truth_starttime"] += sum(
            item["gt_starttime_available"] for item in scored["per_child"] if item["group"] == group)
        for key in ("fork", "exec", "exit"):
            n = scores[f"kernel_{key}_captured"]["num"]
            record[f"kernel_{key}"] = None if n is None else (record[f"kernel_{key}"] + n)
        for field, stats in scores["availability"].items():
            for status in ("present", "not_recorded", "unavailable", "empty_uncertain"):
                record[f"{field}_{status}"] += stats[status]
        for field, stats in scores["correctness"].items():
            record[f"{field}_correct"] += stats["num"]
            record[f"{field}_eligible"] += stats["den"]
    return scored["match_counts"], scored["kernel_match_counts"]


def native_loss(raw, diagnostics, config, result, index):
    markers = [event for event in raw["loss_trace"] if event["category"] == "transport_enobufs"]
    assert len(markers) == diagnostics["loss"]["by_category"]["transport_enobufs"]
    anchors = {(c["pid"], c["gt_starttime"]): c for c in raw["children"]
               if c["lifetime"] == "anchor" and c["gt_starttime"] is not None}
    verified = []
    for check in raw["verification_trace"]:
        identity = check["pid"], check["track_starttime"]
        child = anchors.get(identity)
        if child is None or check["verified"] is not True or check["outcome"] != "ok":
            continue
        if check["result_starttime"] != identity[1] or check["state"] in (None, "Z", "X", "x"):
            continue
        relevant = [e["at_ns"] for e in markers if e["epoch"] == check["target_epoch"]
                    and child["t_popen_return_ns"] <= e["at_ns"] <= check["at_ns"] <= child["t_reap_ns"]]
        if relevant:
            verified.append({"pid": identity[0], "starttime": identity[1], "epoch": check["target_epoch"],
                             "latency_ms": (check["at_ns"] - max(relevant)) / 1e6})
    children = raw["children"]
    events, _ = match_kernel_events(children, raw["kernel_events_for_children"])
    observations, _, _ = match_observations(children, raw["observations"])
    poll_only = Counter()
    for i, child in enumerate(children):
        if not events[i]["exec"] and any(
                kind == "exact" and o["collector"] == "process" for kind, o in observations[i]["creation"]):
            poll_only[child["lifetime"]] += 1
    assert config["rcvbuf"] == result["requested_rcvbuf"]
    first, last = raw["socket_before"], raw["socket_after"]
    assert first["inode"] == last["inode"] and first["socket_generation"] == last["socket_generation"]
    assert first["rcvbuf_effective"] == last["rcvbuf_effective"] == result["effective_rcvbuf"]
    return dict(index=index, requested=config["rcvbuf"], effective=result["effective_rcvbuf"],
                enobufs=len(markers), same_identity_checks=len(verified),
                distinct_live_anchors=len({(v["pid"], v["starttime"]) for v in verified}),
                observed_advisory_discontinuities=diagnostics["sequence"]["discontinuities"],
                estimated_unobserved_sequence_numbers=diagnostics["sequence"]["unobserved_sequence_numbers"],
                socket_drop_counter_delta=last["drops"] - first["drops"],
                recovered_via_independent_poller_creations=sum(
                    any(o["pid"] == c["pid"] and o.get("starttime") == c["gt_starttime"]
                        and o["collector"] == "process" and o["kind"] == "proc.exec" for o in raw["observations"])
                    for c in anchors.values()),
                exact_poll_creations_without_recorded_kernel_exec=dict(poll_only), verifications=verified)


def synthetic(full, manifest):
    root = full / "synthetic/collector"
    entries = verify_inventory(root / "phase3d6_fault_results.sha256", root)
    assert len(entries) == 1
    raw = load(root / "phase3d6_fault_results.json")
    assert raw["status"] == "pass" and raw["failure_count"] == 0 and len(raw["results"]) == 50
    assert all(manifest[name] == value for name, value in raw["source_sha256"].items())
    evidence = set()
    truth_count = 0
    computed = Counter()
    for row in raw["results"]:
        path = root / row["evidence"]
        assert path not in evidence and load(path) == row and row["status"] == "pass"
        evidence.add(path)
        truth = path.with_suffix(".ground_truth.json")
        if truth.exists():
            assert load(truth) == row["ground_truth"]
            evidence.add(truth)
            truth_count += 1
        computed.update({k: v for k, v in row.get("evaluation", {}).items()
                         if k in ("fabricated_lifecycle_observations", "wrong_exact_identity_attributions",
                                  "exact_identity_observations", "conditional_or_pid_only_observations")})
        observed = row.get("observed")
        observed = observed if isinstance(observed, dict) else {}
        for q in (row.get("queue"), observed.get("queue")):
            if q:
                computed["intentional_queue_drops"] += q["dropped"]
                break
    assert evidence == set((root / "scenarios").glob("*.json"))
    t = tests(full / "synthetic/downstream/report.xml")
    assert t["collected"] == t["passed"] == 17
    return dict(collector_scenarios=len(raw["results"]), collector_truth_sidecars=truth_count,
                collector_failed=0, collector_invalid=0, collector_counts=dict(computed), downstream_tests=t)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("session", type=Path, help="Verified extracted session directory")
    parser.add_argument("independent", type=Path, help="Supported runner's independently generated acceptance JSON")
    parser.add_argument("output", type=Path, help="New quantitative JSON path")
    args = parser.parse_args()
    session = args.session.resolve()
    full = session / "results/phase3d8-20261202T125957Z-czt3dpdm"
    plan = session / "results/phase3d8-20261202T125937Z-lyo9hkea"
    tables = {}
    for name, dirpath in [("native", full), ("plan_only", plan), ("kali_backup", session / "kali-backup")]:
        inventory = dirpath / "SHA256SUMS" if name != "kali_backup" else session / "kali-backup.sha256"
        entries = verify_inventory(inventory, dirpath)
        assert set(entries) == {p for p in dirpath.rglob("*") if p.is_file() and p != inventory}
        tables[name] = len(entries)
    original, independent = load(full / "acceptance.json"), load(args.independent)
    path = independent["controlled_collector"]["source"]
    assert path.endswith("/synthetic/collector/phase3d6_fault_results.json")
    independent["controlled_collector"]["source"] = original["controlled_collector"]["source"]
    assert independent == original and independent["status"] == "pass"
    assert independent["schema"] == "phase3d8-native-acceptance-v3"
    assert independent["campaign_status"] == "campaign_recorded"
    assert independent["native_verified"] and independent["native_workload_attempted"] and all(independent["checks"].values())

    tested = full / "phase3d8_resource_recovery_candidate_manifest.sha256"
    manifest = {name: value for value, name in (line.split("  ", 1) for line in tested.read_text().splitlines())}
    assert len(manifest) == 147
    tested_digest, manifest_path = (session / "candidate.sha256").read_text().strip().split("  ", 1)
    assert digest(tested) == tested_digest == digest(REPO / manifest_path)
    before, after = load(full / "source_integrity.json"), load(full / "source_after.json")
    assert before == after and before["status"] == "pass" and before["files_checked"] == 147
    assert before["manifest_sha256"] == tested_digest and not before["failures"]
    transfer = (session / "transfer.list").read_text().splitlines()
    absent = (session / "previously-absent.txt").read_text().splitlines()
    assert len(transfer) == len(set(transfer)) == 148 and set(transfer) == {*manifest, manifest_path}
    backed = {p.relative_to(session / "kali-backup").as_posix() for p in (session / "kali-backup").rglob("*") if p.is_file()}
    assert len(absent) == 5 and not (set(absent) & backed) and set(transfer) == {*absent, *backed}
    for name in ("source-verification.log", "kali-source-verification.log"):
        assert [line.removesuffix(": OK") for line in (session / name).read_text().splitlines()] == [manifest_path, *manifest]
    log = (session / "runner.log").read_text().splitlines()
    runner = json.loads(log[-1])
    assert runner["exit_code"] == int((session / "runner.exit").read_text()) == 0
    assert runner["output"].endswith(full.name)
    log_capture = session / "tee.exit"
    capture_code = int(log_capture.read_text()) if log_capture.is_file() else None
    assert capture_code in (None, 0)
    assert json.loads((session / "plan-only.log").read_text().splitlines()[-1])["output"].endswith(plan.name)
    assert (session / "plan.verified").read_text().strip().endswith(plan.name)

    regression = tests(full / "native_regression.xml")
    assert regression["collected"] == 800 and regression["passed"] == 799
    assert regression["skipped"] == {"test_f5_legacy_equivalence_with_original_evaluator":
                                     "original harness backup not present on this host"}
    regression_cmd = load(full / "native_regression_command.json")
    case(regression_cmd)
    regression["command_duration_s"] = regression_cmd["elapsed_s"]
    environment = load(full / "native_preflight.json")["environment"]
    assert environment["native_pid_namespace"] and environment["cpu_count"] == 4
    assert (environment["distribution"], environment["kernel"], environment["python"]) == (
        "Kali GNU/Linux Rolling", "6.16.8+kali-amd64", "3.14.7")
    connector = load(full / "cn_proc_preflight.json")
    assert connector["native_candidate"] and connector["diagnostics"]["namespace_compatible"]
    assert connector["env"]["euid"] != 0 and connector["env"]["nspid_levels"] == 1
    clocks = load(full / "time_namespace.json")
    assert clocks["compatible"] and clocks["offsets"] == {"monotonic": [0, 0], "boottime": [0, 0]}
    dependencies = load(full / "dependencies.json")
    assert dependencies["compiler"] and dependencies["python_version"] == environment["python"]
    assert all(dependencies["distributions"][k] for k in ("pytest", "pydantic", "PyYAML", "fastapi", "uvicorn", "httpx"))
    for name in ("native_preflight_command.json", "cn_proc_preflight_command.json"):
        case(load(full / name))
    matrix, planned = (load(d / "plan.json") for d in (full, plan))
    assert matrix["seed"] == planned["seed"] == 20261202
    assert matrix["selected_families"] == planned["selected_families"] == [f"N{i}" for i in range(1, 11)]
    for block in ("native", "synthetic"):
        for old, row in zip(planned[block], matrix[block], strict=True):
            assert old["status"] == "planned"
            assert all(row[k] == v for k, v in old.items() if k != "status")
            case(row)
            assert row["source_integrity_after_run"] == "pass"
            command = load(full / row["output"] / "command.json")
            case(command)
            assert command["argv"] == row["argv"] and command["elapsed_s"] == row["elapsed_s"]
    recovery = admission(matrix, load(full / "resource_recovery.json"))
    by_group, match_by_mode = defaultdict(Counter), defaultdict(Counter)
    loss, downstream, stability = [], [], {}
    cpu = defaultdict(list)
    counts, outer = Counter(), Counter()
    for row in matrix["native"]:
        family, index = row["family"], row["index"]
        outer[family] += 1
        folder, = sorted((full / row["output"]).glob("phase3d2-native-*"))
        conf, env = (load(folder / n) for n in ("config.json", "env.json"))
        assert env["cpu_count"] == 4 and env["uid"] == env["euid"] == 1000 and env["wsl"] is False
        assert env["nspid_levels"] == 1 and conf["seed"] == row["seed"]
        assert conf["source_sha256"] and all(manifest[n] == h for n, h in conf["source_sha256"].items())
        for key, value in row["command"].items():
            assert conf[{"instrumentation": "collector_instrumentation", "modes": "modes_requested"}.get(key, key)] == value
        if family in ("N3", "N4", "N6", "N10"):
            actual = load(folder / "execution.json")["executed"]
            expected_modes = row["command"].get("modes", ["hybrid"])
            assert Counter(m["mode"] for m in actual) == Counter(expected_modes)
            assert all(m["perf_instrumentation_active"] is (conf["collector_instrumentation"] == "on")
                       for m in actual if m["mode"] != "polling")
        if family == "N8":
            raw = load(folder / "downstream_raw.json")
            counts[family] += len(raw["children"])
            scores = verify_downstream(raw)
            persisted, responses = read_sqlite(folder / "sentinel.db")
            assert scores == load(folder / "summary.json") and scores["passed"]
            assert persisted == raw["sqlite"] and responses == raw["executed_responses"] == 0
            downstream.append(dict(index=index, children=len(raw["children"]), checks=scores["checks"],
                                   rules=dict(Counter(s["rule"] for s in scores["traces"])),
                                   detections=len(persisted["detections"]), incidents=len(persisted["incidents"]),
                                   score_totals=sorted({i["score"]["total"] for i in persisted["incidents"]})))
        elif family == "N9":
            raw = load(folder / "stability.json")
            counts[family] += len(raw["children"])
            ss, final, collector = raw["samples"], raw["status"], raw["final_collector"]
            stability = dict(index=index, children=len(raw["children"]), samples=len(ss),
                             configured_duration_s=raw["configured_duration_s"], elapsed_s=ss[-1]["elapsed_s"],
                             tracked_high_water=max(s["tracks"] for s in ss),
                             queue_high_water=collector["queue"]["high_water"],
                             registry_high_water=max(s["registry"]["entries"] for s in ss),
                             max_sample_rss_kib=max(s["rss_kib"] for s in ss), cpu_s=ss[-1]["usage"]["cpu_s"],
                             fabric=final["fabric"]["fanout"], known_queue_drops=collector["queue"]["dropped"],
                             storage=final["storage"]["delivery"], shutdown=final["shutdown"])
            assert raw["shutdown_completed"] and stability["shutdown"]["state"] == "complete"
        else:
            raw, workload = (load(folder / n) for n in ("raw_runs.json", "workload.json"))
            block = [{"mode": "hybrid", **raw}] if family == "N6" else raw
            counts[family] += sum(len(r["children"]) for r in block)
            if family == "N6":
                loss.append(native_loss(raw, load(folder / "diagnostics.json")["event_collector"],
                                        conf, load(folder / "loss_result.json"), index))
            if family == "N10":
                resources = load(folder / "per_child_and_resources.json")
                assert set(r["mode"] for r in resources) == {"events", "hybrid"}
                cpu[conf["collector_instrumentation"]].append(sum(r["harness_cpu_s"] for r in resources))
            for item in block:
                obs, kernel = aggregate_lifecycle(by_group, item, "batch" if family == "N4" else "lifetime",
                                                  workload, family)
                match_by_mode[family, item["mode"]].update(obs)
                if kernel:
                    match_by_mode[family, item["mode"]].update({f"kernel_{k}": v for k, v in kernel.items()})
    assert dict(outer) == original["valid_native_rows_by_family"]
    assert {r["index"]: (r["enobufs"], r["same_identity_checks"]) for r in loss if r["enobufs"]} == {
        5: (3, 6), 11: (4, 12), 19: (4, 7), 23: (4, 6), 31: (3, 6),
    }
    reported_loss = {r["index"]: r for r in original["loss_and_reconciliation"]}
    for row in loss:
        reported = reported_loss[row["index"]]
        assert row["enobufs"] == reported["enobufs_trace_count"]
        assert row["same_identity_checks"] == reported["same_identity_reconciliations"]
    assert len(cpu["off"]) == len(cpu["on"]) == 5
    for mode, samples in cpu.items():
        assert samples == original["instrumentation_outer_cpu_s"][mode]["samples"]
    controls = synthetic(full, manifest)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(dict(inventories=tables, transfer={"entries": len(transfer), "backup": len(backed), "absent": absent},
                       native_runner_exit=runner["exit_code"], independent_log_capture_exit=capture_code,
                       native_regression=regression, environment=environment, time_namespace=clocks,
                       dependencies=dependencies, recovery=recovery, native_workload_counts=dict(counts),
                       native_rows=dict(outer), planned_workload_estimate=matrix["scheduled_workload_creations"],
                       lifecycle=[dict(family=f, mode=m, workload=g, **r) for (f, m, g), r in sorted(by_group.items())],
                       observation_classes=[dict(family=f, mode=m, **r) for (f, m), r in sorted(match_by_mode.items())],
                       loss=loss, recovery_latency_ms=percentiles([v["latency_ms"] for r in loss for v in r["verifications"]]),
                       synthetic=controls, downstream=downstream, stability=stability,
                       instrumentation={"samples": dict(cpu), "medians": {m: median(v) for m, v in cpu.items()},
                                        "relative_median_change": median(cpu["on"]) / median(cpu["off"]) - 1}),
                  stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
