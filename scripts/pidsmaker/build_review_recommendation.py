#!/usr/bin/env python3
"""Build a human-review recommendation for PIDSMaker PROVENANCE_BENIGN.

This script reads the original Parquet corpus without modifying it. It follows
the process family rooted at proc_15471 (21_browser.sh), using both clone and
PROC-to-PROC execute relationships. It writes recommendations only; it never
approves events.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq


SUPPORTED_RELATIONS = {
    ("EVENT_READ", "FILE", "PROC"),
    ("EVENT_WRITE", "PROC", "FILE"),
    ("EVENT_CLONE", "PROC", "PROC"),
    ("EVENT_EXECUTE", "FILE", "PROC"),
    ("EVENT_CONNECT", "PROC", "SOCK"),
    ("EVENT_CONNECT", "PROC", "FILE"),
    ("EVENT_SENDMSG", "PROC", "SOCK"),
    ("EVENT_SENDTO", "PROC", "SOCK"),
    ("EVENT_RECVMSG", "SOCK", "PROC"),
    ("EVENT_RECVFROM", "SOCK", "PROC"),
}


def read_rows(root: Path, table_name: str) -> list[dict[str, Any]]:
    table_path = root / table_name
    if not table_path.is_dir():
        raise ValueError("Missing Parquet table directory: " + str(table_path))
    files = sorted(table_path.glob("*.parquet"))
    if not files:
        raise ValueError("No Parquet parts found in: " + str(table_path))
    return pq.read_table([str(path) for path in files]).to_pylist()


def sort_ids(values: set[str]) -> list[str]:
    return sorted(values, key=lambda value: (0, int(value)) if value.isdigit() else (1, value))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("~/sentinel-data/external/PROVENANCE_BENIGN").expanduser(),
    )
    parser.add_argument("--root-process", default="proc_15471")
    parser.add_argument("--root-command", default="21_browser.sh")
    parser.add_argument(
        "--hold-process",
        action="append",
        default=["proc_28630", "proc_28845"],
        help="Process IDs to hold for attribution review; may be repeated.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("~/sentinel-data/external/pidsmaker-review-recommendation.json").expanduser(),
    )
    args = parser.parse_args()

    root = args.source.expanduser().resolve()
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("database") != "PROVENANCE_BENIGN":
        raise SystemExit("Manifest database is not PROVENANCE_BENIGN")

    events = read_rows(root, "event_table")
    subjects_rows = read_rows(root, "subject_node_table")
    files_rows = read_rows(root, "file_node_table")
    sockets_rows = read_rows(root, "netflow_node_table")

    entities: dict[str, str] = {}
    subjects: dict[str, dict[str, Any]] = {}
    for kind, rows in (("PROC", subjects_rows), ("FILE", files_rows), ("SOCK", sockets_rows)):
        for row in rows:
            entity_id = row.get("node_uuid")
            if not isinstance(entity_id, str) or not entity_id:
                raise SystemExit(kind + " row has invalid node_uuid")
            if entity_id in entities:
                raise SystemExit("Duplicate entity ID: " + entity_id)
            entities[entity_id] = kind
            if kind == "PROC":
                subjects[entity_id] = row

    event_ids: set[str] = set()
    children: dict[str, set[str]] = defaultdict(set)
    event_records: list[dict[str, Any]] = []
    for row in events:
        event_id = str(row.get("event_uuid", ""))
        if not event_id or event_id in event_ids:
            raise SystemExit("Missing or duplicate event_uuid: " + repr(event_id))
        event_ids.add(event_id)
        src, dst = row.get("src_node"), row.get("dst_node")
        if src not in entities or dst not in entities:
            raise SystemExit("Unknown endpoint in event " + event_id)
        src_kind, dst_kind = entities[src], entities[dst]
        operation = str(row.get("operation") or "UNKNOWN")
        if operation in ("EVENT_CLONE", "EVENT_EXECUTE") and src_kind == dst_kind == "PROC":
            children[src].add(dst)
        event_records.append({
            "event_uuid": event_id,
            "src": src,
            "dst": dst,
            "operation": operation,
            "src_kind": src_kind,
            "dst_kind": dst_kind,
        })

    root_id = args.root_process
    if root_id not in subjects:
        matches = [
            entity_id for entity_id, row in subjects.items()
            if row.get("path") == "bash" and row.get("cmd") == args.root_command
        ]
        if len(matches) != 1:
            raise SystemExit("Could not uniquely identify scenario root: " + repr(matches))
        root_id = matches[0]

    family = {root_id}
    stack = [root_id]
    while stack:
        parent = stack.pop()
        for child in children[parent]:
            if child not in family:
                family.add(child)
                stack.append(child)

    family_events = [
        row for row in event_records
        if row["src"] in family or row["dst"] in family
    ]
    family_ids = {row["event_uuid"] for row in family_events}

    unsupported_ids = {
        row["event_uuid"] for row in family_events
        if (row["operation"], row["src_kind"], row["dst_kind"]) not in SUPPORTED_RELATIONS
    }

    hold_processes = set(args.hold_process)
    unknown_holds = hold_processes - set(subjects)
    if unknown_holds:
        raise SystemExit("Hold process IDs not found in subject table: " + repr(sorted(unknown_holds)))
    hold_rows = [
        row for row in family_events
        if row["src"] in hold_processes or row["dst"] in hold_processes
    ]
    hold_ids = {row["event_uuid"] for row in hold_rows} - unsupported_ids

    candidate_ids = family_ids - unsupported_ids - hold_ids
    outside_ids = event_ids - family_ids

    if candidate_ids & hold_ids or candidate_ids & unsupported_ids or candidate_ids & outside_ids:
        raise SystemExit("Review partitions overlap")
    if len(candidate_ids) + len(hold_ids) + len(unsupported_ids) + len(outside_ids) != len(events):
        raise SystemExit("Review partitions do not account for all source events")

    def op_counts(ids: set[str]) -> dict[str, int]:
        counter = Counter(
            row["operation"] for row in event_records if row["event_uuid"] in ids
        )
        return dict(sorted(counter.items()))

    hold_details = []
    for process_id in sorted(hold_processes):
        row = subjects[process_id]
        related = {
            event["event_uuid"] for event in hold_rows
            if event["src"] == process_id or event["dst"] == process_id
        } - unsupported_ids
        hold_details.append({
            "process_id": process_id,
            "executable_path": row.get("path"),
            "command": row.get("cmd"),
            "reason": (
                "Held for manual attribution review. Process command and associated "
                "events require contextual confirmation before benign approval."
            ),
            "event_count_held": len(related),
            "event_uuids": sort_ids(related),
        })

    output = {
        "schema_version": 1,
        "artifact_type": "PIDSMaker external review recommendation; not an approval file",
        "source": {
            "dataset": "PROVENANCE_BENIGN",
            "source_directory": str(root),
            "source_manifest": str(manifest_path),
            "event_count": len(events),
            "entity_counts": {
                "subjects": len(subjects_rows),
                "files": len(files_rows),
                "network_flows": len(sockets_rows),
            },
        },
        "scenario_scope": {
            "root_process_id": root_id,
            "root_process": "bash | " + args.root_command,
            "lineage": "Descendant closure over EVENT_CLONE and PROC-to-PROC EVENT_EXECUTE",
            "process_count": len(family),
            "scenario_event_count": len(family_ids),
        },
        "recommendation_summary": {
            "candidate_benign_pending_human_confirmation": len(candidate_ids),
            "hold_attribution_review": len(hold_ids),
            "exclude_unsupported_by_current_importer": len(unsupported_ids),
            "outside_this_scenario_unreviewed": len(outside_ids),
            "total_accounted_events": len(events),
            "none_approved": True,
        },
        "operation_counts": {
            "candidate_benign_pending_human_confirmation": op_counts(candidate_ids),
            "hold_attribution_review": op_counts(hold_ids),
            "exclude_unsupported_by_current_importer": op_counts(unsupported_ids),
            "outside_this_scenario_unreviewed": op_counts(outside_ids),
        },
        "decisions": {
            "candidate_benign_pending_human_confirmation_event_uuids": sort_ids(candidate_ids),
            "hold_attribution_review": hold_details,
            "exclude_unsupported_event_uuids": sort_ids(unsupported_ids),
            "outside_this_scenario_unreviewed_event_uuids": sort_ids(outside_ids),
        },
        "policy": {
            "approved_benign": False,
            "automatic_approval": False,
            "raw_source_modified": False,
            "local_session_sidecars_modified": False,
            "human_confirmation_required": True,
            "outside_scenario_events_are_not_marked_suspicious": True,
        },
    }

    output_path = args.output.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print("Review recommendation created:", output_path)
    print("Scenario root:", root_id)
    print("Process family:", len(family))
    print("Scenario events:", len(family_ids))
    print("Candidate pending confirmation:", len(candidate_ids))
    print("Hold attribution review:", len(hold_ids))
    print("Unsupported by importer:", len(unsupported_ids))
    print("Outside scenario; unreviewed:", len(outside_ids))
    print("No events were approved.")


if __name__ == "__main__":
    main()
