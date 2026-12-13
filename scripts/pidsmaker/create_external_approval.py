#!/usr/bin/env python3
"""Create a separate PIDSMaker external human-approval sidecar.

The source Parquet corpus is read-only. This tool never edits local Sentinel
session review files. Approval requires an explicit human confirmation flag.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq


def sha256_paths(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.name.encode("utf-8"))
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def atomic_write(path: Path, value: dict[str, Any], force: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        raise FileExistsError(
            str(path) + " already exists; choose another output directory or use --force"
        )
    fd, temp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def numeric_sort(values: set[str]) -> list[str]:
    return sorted(values, key=lambda value: (0, int(value)) if value.isdigit() else (1, value))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a PIDSMaker external approval sidecar after human confirmation."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("~/sentinel-data/external/PROVENANCE_BENIGN").expanduser(),
        help="Original read-only PROVENANCE_BENIGN Parquet directory",
    )
    parser.add_argument(
        "--recommendation",
        type=Path,
        default=Path("~/sentinel-data/external/pidsmaker-review-recommendation.json").expanduser(),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(
            "~/sentinel-data/external/PROVENANCE_BENIGN-review/21_browser.sh"
        ).expanduser(),
    )
    parser.add_argument("--reviewer", required=True)
    parser.add_argument(
        "--confirm-browser-workload-benign",
        action="store_true",
        help=(
            "Confirm that the 21_browser.sh workload and its expected browser, "
            "download, DNS/TLS, and synthetic-profile actions were intentional and benign."
        ),
    )
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if not args.confirm_browser_workload_benign:
        parser.error(
            "No approval created. Add --confirm-browser-workload-benign only after "
            "personally confirming the workload was expected and benign."
        )
    reviewer = args.reviewer.strip()
    if not reviewer:
        parser.error("--reviewer cannot be empty")

    source = args.source.expanduser().resolve()
    recommendation_path = args.recommendation.expanduser().resolve()
    recommendation_bytes = recommendation_path.read_bytes()
    recommendation = json.loads(recommendation_bytes)

    if recommendation.get("schema_version") != 1:
        raise SystemExit("Unsupported recommendation schema version")
    if recommendation.get("source", {}).get("dataset") != "PROVENANCE_BENIGN":
        raise SystemExit("Recommendation is not for PROVENANCE_BENIGN")
    if recommendation.get("scenario_scope", {}).get("root_process_id") != "proc_15471":
        raise SystemExit("Unexpected scenario root; expected proc_15471")
    policy = recommendation.get("policy", {})
    if policy.get("approved_benign") is not False or policy.get("automatic_approval") is not False:
        raise SystemExit("Recommendation is not in an unapproved state")

    decisions = recommendation["decisions"]
    candidate_list = decisions["candidate_benign_pending_human_confirmation_event_uuids"]
    candidates = set(map(str, candidate_list))
    held = {
        str(event_id)
        for process in decisions["hold_attribution_review"]
        for event_id in process["event_uuids"]
    }
    unsupported = set(map(str, decisions["exclude_unsupported_event_uuids"]))
    outside = set(map(str, decisions["outside_this_scenario_unreviewed_event_uuids"]))

    if len(candidates) != len(candidate_list):
        raise SystemExit("Candidate event UUIDs contain duplicates")
    partitions = [candidates, held, unsupported, outside]
    for index, left in enumerate(partitions):
        for right in partitions[index + 1:]:
            if left & right:
                raise SystemExit("Review partitions overlap; refusing approval")
    accounted = sum(len(part) for part in partitions)
    expected = int(recommendation["source"]["event_count"])
    if accounted != expected:
        raise SystemExit(
            "Review partitions account for " + str(accounted) +
            " events, expected " + str(expected)
        )
    if len(candidates) != int(
        recommendation["recommendation_summary"]["candidate_benign_pending_human_confirmation"]
    ):
        raise SystemExit("Candidate count does not match recommendation summary")

    manifest_path = source / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit("Source manifest is missing: " + str(manifest_path))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("database") != "PROVENANCE_BENIGN":
        raise SystemExit("Source manifest is not PROVENANCE_BENIGN")

    event_parts = sorted((source / "event_table").glob("*.parquet"))
    if not event_parts:
        raise SystemExit("No event_table Parquet parts found")
    event_table = pq.read_table([str(path) for path in event_parts], columns=["event_uuid"])
    source_ids = [str(value) for value in event_table.column("event_uuid").to_pylist()]
    if len(source_ids) != expected:
        raise SystemExit(
            "Source event count mismatch: " + str(len(source_ids)) +
            " rows, expected " + str(expected)
        )
    if len(set(source_ids)) != len(source_ids):
        raise SystemExit("Source event UUIDs are not unique")
    all_review_ids = set().union(*partitions)
    missing = all_review_ids - set(source_ids)
    if missing:
        raise SystemExit(
            str(len(missing)) + " review IDs are absent from source; examples: " +
            repr(numeric_sort(missing)[:10])
        )

    source_files = [manifest_path]
    for table_name in ("event_table", "subject_node_table", "file_node_table", "netflow_node_table"):
        parts = sorted((source / table_name).glob("*.parquet"))
        if not parts:
            raise SystemExit("Missing Parquet files for " + table_name)
        source_files.extend(parts)

    now = datetime.now(timezone.utc).isoformat()
    source_hash = sha256_paths(source_files)
    recommendation_hash = hashlib.sha256(recommendation_bytes).hexdigest()
    approvals = {
        "schema_version": 1,
        "artifact_type": "PIDSMaker external human approval sidecar",
        "source_dataset": "PROVENANCE_BENIGN",
        "source_event_count": expected,
        "scenario": {
            "root_process_id": "proc_15471",
            "root_command": "21_browser.sh",
            "lineage": "EVENT_CLONE and PROC-to-PROC EVENT_EXECUTE descendants",
            "scenario_event_count": int(recommendation["scenario_scope"]["scenario_event_count"]),
        },
        "review": {
            "decision": "approved_benign",
            "reviewer": reviewer,
            "reviewed_at": now,
            "basis": (
                "Human confirmation that the identified 21_browser.sh browser workload, "
                "including headless browsing, screenshot generation, workspace downloads, "
                "DNS/TLS checks, and synthetic browser-profile generation, was intentional "
                "and benign."
            ),
            "scope_limit": (
                "Approval applies only to the exact event UUIDs listed here. It does not "
                "approve held, unsupported, or outside-scenario events."
            ),
        },
        "provenance": {
            "source_directory": str(source),
            "source_sha256": source_hash,
            "recommendation_file": str(recommendation_path),
            "recommendation_sha256": recommendation_hash,
        },
        "approved_benign_event_ids": numeric_sort(candidates),
    }
    review_record = {
        "schema_version": 1,
        "artifact_type": "PIDSMaker external human review record",
        "source_dataset": "PROVENANCE_BENIGN",
        "reviewer": reviewer,
        "reviewed_at": now,
        "scenario_root": "proc_15471",
        "counts": {
            "source_events": expected,
            "approved_benign": len(candidates),
            "hold_attribution_review": len(held),
            "excluded_unsupported_by_current_importer": len(unsupported),
            "outside_scenario_unreviewed": len(outside),
        },
        "held_event_ids": numeric_sort(held),
        "unsupported_event_ids": numeric_sort(unsupported),
        "outside_scenario_event_ids": numeric_sort(outside),
        "notes": (
            "Outside-scenario events are unreviewed, not classified as malicious. "
            "Unsupported relations are excluded from the current importer, not assigned "
            "a benign or malicious label."
        ),
    }

    output_dir = args.output_dir.expanduser().resolve()
    atomic_write(output_dir / "approvals.json", approvals, args.force)
    atomic_write(output_dir / "review-record.json", review_record, args.force)

    print("External approval sidecar created:", output_dir / "approvals.json")
    print("Review record created:", output_dir / "review-record.json")
    print("Approved benign event UUIDs:", format(len(candidates), ","))
    print("Held for attribution review:", format(len(held), ","))
    print("Unsupported by current importer:", format(len(unsupported), ","))
    print("Outside scenario; unreviewed:", format(len(outside), ","))
    print("Source UUIDs verified:", format(len(source_ids), ","))
    print("Source files SHA-256:", source_hash)
    print("Original Parquet files and local-session sidecars were not modified.")


if __name__ == "__main__":
    main()
