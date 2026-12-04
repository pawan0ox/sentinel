"""Recompute Phase 7 results from the sealed public projection and development outputs."""

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import random
from statistics import mean, median


ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "benchmark-results/phase7-development-20261203"
MANIFEST = ROOT / "scripts/native_validation/phase7_evaluation_candidate_20261203.sha256"
PROTOCOL = ROOT / "scripts/phase7/protocol.json"
CANDIDATE = "4a684ddf14a07bac81c941309878b8f9224df0123a2aabf38221ff4b9c29d37e"
PRIVATE_INVENTORY = "a49f3be262b4aafef0d0827f48bb933ec510537b0995421f04a0dbb2e9440cd5"
LIFECYCLES = {"created": "process.created", "exited": "process.exited"}
ZERO_AUDIT = ("response_workflows", "recorded_host_actions")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text())


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def index(path):
    pairs = [line.split("  ", 1) for line in path.read_text().splitlines()]
    entries = {name: checksum for checksum, name in pairs}
    require(len(entries) == len(pairs), f"duplicate entries in {path.name}")
    return entries


def export(folder):
    files = {"SHA256SUMS", "review-status.json", "summary.json"}
    require({p.name for p in folder.iterdir()} == files, "unexpected export inventory")
    require(all((folder / name).is_file() and not (folder / name).is_symlink() for name in files),
            "non-regular export file")
    checks = index(folder / "SHA256SUMS")
    require(checks == {name: sha(folder / name) for name in files - {"SHA256SUMS"}}, "bad export digest")
    status = read(folder / "review-status.json")
    require(status["candidate_manifest_sha256"] == CANDIDATE and status["private_inventory_sha256"] == PRIVATE_INVENTORY,
            "unexpected candidate or native inventory seal")
    require(status["exit"] == 0 and status["postrun_source_verified"] is True and status["mandatory_campaign_pass"] is True,
            "native wrapper did not report complete success")
    return read(folder / "summary.json"), checks | {"SHA256SUMS": sha(folder / "SHA256SUMS")}


def fixture_counts(config, level, rounds):
    return {kind: n for kind in ("short", "long") if (n := config["levels"][level][kind] * rounds)}


def checked_row(row, config, rounds):
    name, profile = row["run_id"], row["profile"]
    limits = config["safety"]
    is_sustained = rounds > 1
    duration = row["active"]["elapsed_s"]
    required = rounds * config["sustained"]["cadence_seconds"] if is_sustained else 0
    require(row["status"] == "complete" and row["exit"] == 0 and row["supervisor_condition"] is None,
            f"non-completed row: {name}")
    require(required <= duration <= required + limits["trial_timeout_seconds"] and duration > 0 and row["samples"] > 0,
            f"invalid timing or sample count: {name}")
    require(all(type(value) in (int, float) and math.isfinite(value) and value >= 0
                for key, value in row["active"].items() if key != "normalized_during_active" or value is not None),
            f"invalid active measures: {name}")
    work = row["workload"]
    truth = fixture_counts(config, row["level"], rounds)
    require(work["rounds"] == rounds and work["classes"] == truth and len(work["checksums"]) == rounds,
            f"wrong workload denominator: {name}")
    require(all((m is None and kind not in truth) or (m is not None and m["n"] == truth[kind] and m["min"] > 0)
                for kind, m in work["launch_to_reap_s"].items()), f"bad lifetime measures: {name}")
    samples = row["summaries"]
    for metric in ("rss_kib", "descriptors", "sqlite_bytes"):
        if samples[metric] is not None:
            require(0 <= samples[metric]["min"] <= samples[metric]["max"] <= limits[metric], f"{metric}: {name}")
    if is_sustained:
        require(row["timeline_5s"] and all(sample["available_kib"] >= limits["min_available_kib"]
                                         for sample in row["timeline_5s"]), f"sustained memory floor: {name}")
    configured = row["configuration"]
    profile_context = profile.startswith(("context-", "managed-"))
    uses_cnproc = profile in ("events", "hybrid", "context-hybrid", "managed-hybrid")
    c = configured["collectors"]
    require(c["process"]["enabled"] == (profile != "events") and c["process_events"]["enabled"] == uses_cnproc
            and c["poll_interval_seconds"] == config["poll_seconds"] and c["file"]["enabled"]
            and c["file"]["paths"] == ["<owned-watch-directory>"] and not c["network"]["enabled"] and not c["usb"]["enabled"]
            and configured["policy"]["evidence"]["enabled"] == profile_context
            and configured["detection"]["behaviour"]["enabled"] == profile_context
            and configured["policy"]["enforcement"]["mode"] == "audit" and configured["api"]["host"] == "127.0.0.1"
            and configured["storage"]["path"] == "<private-db>", f"profile/configuration mismatch: {name}")
    readback, api = row["readback"], row["api"]
    if profile == "alone":
        require(readback is None and api is None and "status_counters" not in row, f"unexpected monitor: {name}")
        return
    require(readback["integrity"] is True and all(readback["counts"][k] == 0 for k in ZERO_AUDIT), f"audit/SQLite: {name}")
    require(is_sustained or row["initial_store_events"] == 0, f"trial did not start with fresh storage: {name}")
    result = row["status_counters"]
    require(result["shutdown"] == {"state": "complete", "collector_pending": 0, "fabric_pending": 0, "storage_pending": 0},
            f"shutdown: {name}")
    require(result["fabric_pending"] == result["loop_errors"] == result["storage"]["pending"] == 0,
            f"runtime or pending-work error: {name}")
    delivery, fanout, storage = (result[key] for key in ("delivery", "fanout", "storage"))
    require(delivery["translation_failed"] == delivery["publication_failed"] == storage["incident_write_errors"]
            == storage["decision_write_errors"] == storage["flush_errors"] == 0, f"delivery failure: {name}")
    require(delivery["publication_admitted"] == sum(fanout.values()) + result["fabric_dropped"]
            and result["fabric_dropped"] == delivery["fabric_dropped_before_fanout"]
            and readback["counts"]["events"] - row["initial_store_events"] == storage["written"],
            f"inconsistent publication/fan-out/store counts: {name}")
    connector = row["connector"]
    require(connector["namespace_compatible"] is (True if uses_cnproc else None), f"CN_PROC profile mismatch: {name}")
    if profile.startswith("managed-"):
        require(api["cycles"] > 0 and api["errors"] == 0 and api["requests"] == 4 * api["cycles"]
                and api["latency_ms"]["n"] == api["requests"], f"invalid managed API counts: {name}")
    else:
        require(api is None, f"unexpected API activity: {name}")
    owned = readback["owned_capture"]
    require(type(owned["noncredit_pid_matches"]) is int and owned["noncredit_pid_matches"] >= 0, f"invalid identity counter: {name}")
    for kind, counts in owned["classes"].items():
        require(counts["eligible"] == truth.get(kind, 0), f"bad exact-capture denominator: {name}")
        for event in LIFECYCLES.values():
            hit = counts[event]
            require(type(hit["captured"]) is int and 0 <= hit["captured"] <= counts["eligible"]
                    and type(hit["duplicates"]) is int and hit["duplicates"] >= 0
                    and (hit["captured"] or not hit["duplicates"]), f"invalid exact capture count: {name}")
    for event in LIFECYCLES.values():
        total = sum(counts[event]["captured"] + counts[event]["duplicates"] for counts in owned["classes"].values())
        require(total == sum(n for k, n in owned["exact_receipts_by_source_and_kind"].items() if k.endswith("/" + event)),
                f"inconsistent exact source counts: {name}")


def capture(rows):
    result = {}
    for row in rows:
        data = row["readback"]
        if data is None:
            continue
        profile = result.setdefault(row["level"], {}).setdefault(row["profile"], {})
        for kind, owned in data["owned_capture"]["classes"].items():
            c = profile.setdefault(kind, Counter())
            c["eligible"] += owned["eligible"]
            for label, event in LIFECYCLES.items():
                c[f"exact_{label}"] += owned[event]["captured"]
                c[f"unobserved_{label}"] += owned["eligible"] - owned[event]["captured"]
                c[f"duplicate_{label}"] += owned[event]["duplicates"]
    for cell in result.values():
        for profile in cell.values():
            for c in profile.values():
                c["extra_exact_receipts"] = c["duplicate_created"] + c["duplicate_exited"]
                for kind in LIFECYCLES:
                    c[f"{kind}_fraction"] = c[f"exact_{kind}"] / c["eligible"] if c["eligible"] else None
    return result


def matched_capture_gain(rows, profile, level, event):
    by_key = {(r["block"], r["profile"]): r for r in rows if r["level"] == level}
    def fraction(row):
        c = row["readback"]["owned_capture"]["classes"]["short"]
        return c[event]["captured"] / c["eligible"]
    return 100 * median([fraction(r) - fraction(by_key[b, "polling"]) for (b, p), r in by_key.items() if p == profile])


def distribution(values):
    if not values:
        return None
    middle = median(values)
    return {"n": len(values), "median": middle, "mean": mean(values), "min": min(values), "max": max(values),
            "mad": median([abs(value - middle) for value in values])}


def groups(rows, config):
    result = {}
    for row in rows:
        result.setdefault(row["level"], {}).setdefault(row["profile"], []).append(row)
    metrics = {}
    for level, profiles in result.items():
        metrics[level] = {}
        for profile, group in profiles.items():
            base = {r["block"]: r for r in profiles["alone"]}
            control = {r["block"]: r for r in profiles[next(p for p in profiles if p.startswith("context-"))]}
            active = [r["active"] for r in group]
            pairs = [(r, base[r["block"]]) for r in group]
            require(all(a["seed"] == b["seed"] and a["workload"]["checksums"] == b["workload"]["checksums"] for a, b in pairs),
                    f"unmatched workload at {level}/{profile}")
            delta = [(a["active"]["elapsed_s"] - b["active"]["elapsed_s"], b["active"]["elapsed_s"]) for a, b in pairs]
            differences = [1000 * diff for diff, _ in delta]
            rng = random.Random(config["bootstrap_seed"])
            boot = sorted(median(rng.choices(differences, k=len(differences))) for _ in range(4000))
            stats = {key: distribution([r[key] for r in active]) for key in ("elapsed_s", "worker_cpu_s", "workload_cpu_s",
                                                                             "sampling_thread_cpu_s")}
            for key, measure in (("sampled_rss_peak_kib", "rss_kib"), ("sqlite_peak_bytes", "sqlite_bytes"),
                                 ("sampled_loop_peak_ms", "loop_ms"), ("sampled_connector_peak", "connector_pending"),
                                 ("sampled_fabric_peak", "fabric_pending"), ("sampled_storage_peak", "storage_pending")):
                stats[key] = distribution([r["summaries"][measure]["max"] for r in group if r["summaries"][measure] is not None])
            stats.update(paired_ms=differences, paired_ms_median=distribution(differences),
                         paired_percent=distribution([100 * diff / baseline for diff, baseline in delta]),
                         paired_ms_bootstrap_exploratory=[boot[100], boot[3899]],
                         normalized_per_s=distribution([r["normalized_during_active"] / r["elapsed_s"] for r in active
                                                        if r["normalized_during_active"] is not None]),
                         per_trial_api_median_ms=distribution([r["api"]["latency_ms"]["median"] for r in group if r["api"]]),
                         shutdown_s=distribution([r["shutdown_s"] for r in group if r["shutdown_s"] is not None]))
            if profile.startswith("managed-"):
                stats["managed_minus_context_cpu_ms"] = distribution([
                    (r["active"]["worker_cpu_s"] - control[r["block"]]["active"]["worker_cpu_s"]) * 1000 for r in group])
                stats["managed_minus_context_wall_ms"] = distribution([
                    (r["active"]["elapsed_s"] - control[r["block"]]["active"]["elapsed_s"]) * 1000 for r in group])
            metrics[level][profile] = stats
    return metrics


def replay(data, config):
    mode = data["mode"]
    require(data["protocol_sha256"] == sha(PROTOCOL) and data["schema"] == "sentinel-phase7-summary-v1", "protocol or schema mismatch")
    archived = index(MANIFEST)
    require(sha(MANIFEST) == CANDIDATE and len(archived) == 244, "historical candidate mismatch")
    source_paths = {p.relative_to(ROOT).as_posix() for p in (ROOT / "sentinel").rglob("*.py")}
    source_paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT / "scripts/phase7").glob("*.py"))
    source_paths.update(("requirements.txt", "config/phase6-local.yaml", "scripts/phase7/protocol.json"))
    require(data["source_hashes"] == {name: archived[name] for name in source_paths}, "native/WSL source hash coverage or mismatch")
    require(all(sha(ROOT / name) == checksum for name, checksum in data["source_hashes"].items()), "current analyzed source drift")
    env = data["environment"]
    require(env["system"] == "Linux" and env["affinity_cpus"] > 0, "unsupported environment")
    require((env["filesystem"] == "ext4" and "microsoft" not in env["kernel"].lower()) if mode == "native"
            else "microsoft" in env["kernel"].lower(), "environment regime mismatch")
    plan = read(DEV / f"{mode}-plan.json")
    rows = data["rows"]
    expected = plan["rows"]
    keys = ("run_id", "profile", "level", "seed", "block")
    actual = [{k: row[k] for k in keys} for row in rows]
    require(len({r["run_id"] for r in actual}) == len(actual) and actual == expected, "native/WSL plan inventory or order mismatch")
    require(len(rows) == data["complete"] == data["coverage"] and data["inventory_complete"] is True and data["abort"] is None,
            "campaign incomplete or aborted")
    for row in rows:
        checked_row(row, config, rounds=1)
    segments = data["sustained"]
    require(len(segments) == 2, "missing sustained segments")
    rounds = config["sustained"][f"{mode}_seconds"] // (2 * config["sustained"]["cadence_seconds"])
    for i, row in enumerate(segments):
        require(row["level"] == "moderate" and row["run_id"] == f"sustained-{i}" and row["seed"] == config["order_seed"] + 1000 + i
                and row["profile"] == ("managed-hybrid" if mode == "native" else "managed-polling"), "sustained run identity")
        checked_row(row, config, rounds)
    require(segments[0]["initial_store_events"] == 0 and segments[1]["initial_store_events"] == segments[0]["readback"]["counts"]["events"]
            and data["restart_continuity"] is True, "restart lost the first segment")
    fault = data["fault"]
    require(fault["exit_code"] == fault["failed"] == 0 and fault["condition"] is None and fault["status"] == "pass" and fault["cases"] == 25
            and len(fault["sha256"]) == 64, "synthetic fault controls failed or missing")
    if mode == "native":
        require(data["native_controls"] == {"condition": None, "exit_code": 0}, "native targeted controls failed")
    computed_capture = capture(rows)
    for level, cell in data["capture"].items():
        for profile, by_kind in cell.items():
            for kind, values in by_kind.items():
                require(values == {k: computed_capture[level][profile][kind][k] for k in values}, "archived capture summary differs")
    metrics = groups(rows, config)
    for level, cell in data["statistics"].items():
        for profile, values in cell.items():
            require(values == {k: metrics[level][profile][k] for k in values}, "archived performance summary differs")
    gains = ({level: {p: {kind: matched_capture_gain(rows, p, level, event) for kind, event in LIFECYCLES.items()}
                      for p in ("events", "hybrid")} for level in config["native_levels"]} if mode == "native" else {})
    h2_passes = [all(gains[level][p]["created"] >= config["practical_thresholds"]["capture_gain_pp"] for level in gains)
                 for p in ("events", "hybrid")] if gains else []
    h2 = ("supported" if all(h2_passes) else "partially_supported" if any(h2_passes) else "unsupported") if gains else "inconclusive"
    managed = [next(cell for p, cell in metrics[level].items() if p.startswith("managed-")) for level in ("moderate", "elevated")]
    limits = config["practical_thresholds"]
    h5 = {"positive_median_observed": any(one["paired_percent"]["median"] > 0 for one in managed),
          "within_wall_limit": all(one["paired_percent"]["median"] <= limits["median_wall_overhead_percent"] for one in managed),
          "within_rss_limit": all(one["sampled_rss_peak_kib"]["max"] <= limits["profile_sampled_rss_kib"] for one in managed)}
    canonical_h5 = ("supported" if all(h5.values()) else "unsupported" if not h5["within_wall_limit"] and not h5["within_rss_limit"]
                    else "partially_supported")
    h6 = "supported" if mode == "native" else "partially_supported"
    require(data["hypotheses"] == {"H2": h2, "H5": canonical_h5, "H6": h6} and data["engineering_pass"] is True,
            "archived verdict differs from recomputed supported projections")
    return {"environment": env, "rows": len(rows), "checked_source_entries": len(source_paths), "capture": computed_capture,
            "median_capture_gain_pp": gains, "statistics": metrics, "native_controls": data["native_controls"], "fault": fault,
            "sustained": [{k: r[k] for k in ("run_id", "active", "initial_store_events", "readback", "workload", "summaries",
                                              "api", "shutdown_s", "status_counters", "connector")} for r in segments],
            "hypotheses": {"H2": h2, "H5_canonical": canonical_h5, "H5_criteria": h5, "H6": h6}}


def controlled():
    data = read(DEV / "controlled-results.json")
    fixtures = DEV / "fixtures"
    canonical = read(DEV / "controlled-analysis.json")
    det = {r["scenario_id"]: r["label"] for r in read(fixtures / "detection-fixtures.json")["scenarios"]}
    fixture_policy = read(fixtures / "policy-fixtures.json")["rows"]
    pol = {r["scenario_id"]: r["expected"] for r in fixture_policy}
    require(data["fixture_sha256"] == {p.name: sha(p) for p in fixtures.iterdir()}, "controlled input digest mismatch")
    result = {"detection": {}, "policy": {}}
    for profile in ("legacy", "contextual"):
        box = data["detector"][profile]
        rows = box["rows"]
        require(len(rows) == len(det) == 144 and {r["scenario_id"]: r["label"] for r in rows} == det and box["deterministic"],
                "invalid frozen detector cohort")
        require(all(all(r["checks"].values()) and r["api_verified"] is not False and r["counts"]["response_workflows"] == 0 for r in rows),
                "controlled detector gate")
        c = Counter((r["label"], bool(r["rules"])) for r in rows)
        tp, fn, fp, tn = (c[label, flagged] for label, flagged in (("suspicious", True), ("suspicious", False), ("benign", True), ("benign", False)))
        values = {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": tp / (tp + fp), "recall": tp / (tp + fn),
                  "f1": (2 * tp) / (2 * tp + fp + fn), "fpr": fp / (fp + tn), "fnr": fn / (fn + tp),
                  "ambiguous_flagged": c["ambiguous", True], "ambiguous_unflagged": c["ambiguous", False],
                  "duplicates": sum(r["duplicate_exact_signature"] for r in rows), "excess_alerts": sum(r["excess_alerts"] for r in rows)}
        require(all(canonical["detection"][profile][k] == v for k, v in values.items()), "controlled detector aggregate discrepancy")
        result["detection"][profile] = values
        box = data["policy"][profile]
        rows = box["rows"]
        require(len(rows) == len(pol) == 80 and {r["scenario_id"]: r["expected"] for r in rows} == pol
                and box["deterministic"] and all(r["audit_safe"] for r in rows), "invalid frozen policy cohort")
        ok = sum(r["expected"] == r["recommended"] for r in rows)
        strong = "simulate_containment"
        misses = sum(r["expected"] == strong and r["recommended"] != strong for r in rows)
        errs = Counter(r["template"] for r in rows if r["expected"] != strong and r["recommended"] == strong)
        denom = sum(r["expected"] != strong for r in rows)
        values = {"correct": ok, "count": len(rows), "unjustified_strong": sum(errs.values()), "weak_label_denominator": denom,
                  "missed_justified_strong": misses}
        require(all(canonical["policy"][profile][k] == v for k, v in values.items()), "controlled recommendation aggregate discrepancy")
        result["policy"][profile] = values | {"unjustified_by_template": dict(errs), "accuracy": ok / len(rows)}
    threshold = read(PROTOCOL)["practical_thresholds"]
    d, q = result["detection"], result["policy"]
    h3 = (d["legacy"]["fpr"] - d["contextual"]["fpr"]) * 100 >= threshold["false_positive_reduction_pp"] and d["legacy"]["recall"] > d["contextual"]["recall"]
    h4 = ((q["legacy"]["unjustified_strong"] - q["contextual"]["unjustified_strong"]) / q["legacy"]["weak_label_denominator"] * 100
          >= threshold["strong_recommendation_reduction_pp"] and q["contextual"]["missed_justified_strong"] <= q["legacy"]["missed_justified_strong"])
    require(h3 and h4 and canonical["H3"] == canonical["H4"] == "supported", "controlled hypothesis discrepancy")
    return result | {"H3": "supported", "H4": "supported"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    native, hashes = export(args.export)
    cfg = read(PROTOCOL)
    result = {"schema": "sentinel-phase7-closure-review-v1", "export_sha256": hashes,
              "native": replay(native, cfg), "wsl": replay(read(DEV / "wsl-summary.json"), cfg), "controlled": controlled()}
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
