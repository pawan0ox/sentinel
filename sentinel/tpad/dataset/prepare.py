"""Build a conservative, read-only TPAD dataset preparation plan.

Human review is recorded in a separate review directory. Raw sessions are never
changed, copied, relabelled, or approved by this command.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .analyze import analyze_session, discover_sessions


def _aware_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _review_for(session: Path, reviews: Path) -> tuple[dict[str, Any] | None, str | None]:
    path = reviews / f"{session.name}.json"
    if not path.is_file():
        return None, "no external human-review record"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"invalid review record: {type(exc).__name__}: {exc}"
    if not isinstance(record, dict):
        return None, "review record must be a JSON object"
    if record.get("session") != session.name:
        return None, "review record session name does not match directory"
    if record.get("decision") != "approved_benign":
        return record, "human review did not approve this session as benign"
    if not isinstance(record.get("reviewer"), str) or not record["reviewer"].strip():
        return record, "reviewer is required"
    if _aware_timestamp(record.get("reviewed_at")) is None:
        return record, "reviewed_at must be a timezone-aware timestamp"
    if not isinstance(record.get("notes"), str) or not record["notes"].strip():
        return record, "review notes are required"
    return record, None


def _quality_blockers(report: dict[str, Any]) -> list[str]:
    events = report["events"]
    recorder = report["recorder"]
    usef = report["usef"]
    blockers: list[str] = []
    if report["quality"] != "complete":
        blockers.append("recorder quality is not complete")
    if events["total"] == 0:
        blockers.append("session contains no valid events")
    for key in ("malformed_rows", "missing_timestamps", "missing_event_types", "duplicate_event_ids"):
        if events.get(key, 0):
            blockers.append(f"{key} is non-zero")
    for key in ("queue_dropped", "invalid_events", "write_errors", "shutdown_discarded"):
        if int(recorder.get(key) or 0):
            blockers.append(f"recorder {key} is non-zero")
    for key in ("dropped", "dropped_incoming", "evicted", "pending"):
        value = usef.get(key)
        if value is None:
            blockers.append(f"USEF {key} counter is unavailable")
        elif int(value or 0):
            blockers.append(f"USEF {key} is non-zero")
    if int(usef.get("subscriber_errors") or 0):
        blockers.append("USEF subscriber errors are non-zero")
    fanout = usef.get("fanout") or {}
    if any(fanout.get(key) is None for key in ("complete", "partial", "failed")):
        blockers.append("USEF fanout completion counters are unavailable")
    elif int(fanout.get("partial") or 0) or int(fanout.get("failed") or 0):
        blockers.append("USEF fanout was partial or failed")
    return blockers


def prepare_dataset(
    paths: Iterable[str | Path],
    *,
    review_directory: str | Path,
    output: str | Path | None = None,
) -> dict[str, Any]:
    """Create a session-level chronological split plan; never touch raw sessions."""
    reviews = Path(review_directory).expanduser().resolve()
    sessions = discover_sessions(paths)
    rows: list[dict[str, Any]] = []
    approved: list[dict[str, Any]] = []

    for session in sessions:
        report = analyze_session(session)
        review, review_error = _review_for(session, reviews)
        collection = report["collection"]
        blockers = _quality_blockers(report)
        if collection.get("risk_category") != "acceptable":
            blockers.append("collection risk category is not acceptable")
        if collection.get("training_partition") != "benign_candidate_pending_review":
            blockers.append("collection is not labelled as a benign candidate")
        if review_error:
            blockers.append(review_error)
        date = report.get("utc_date")
        if not date:
            blockers.append("UTC collection date is unavailable")

        row = {
            "session": str(session),
            "session_name": session.name,
            "utc_date": date,
            "events_path": str(session / "events.jsonl"),
            "event_count": report["events"]["total"],
            "synthetic_event_count": report["events"]["synthetic"],
            "review": {
                "decision": review.get("decision") if review else None,
                "reviewer": review.get("reviewer") if review else None,
                "reviewed_at": review.get("reviewed_at") if review else None,
            },
            "eligible": not blockers,
            "exclusion_reasons": blockers,
            "split": None,
            "note": (
                "Synthetic-ingress rows are present in the raw stream and MUST be "
                "excluded by the eventual model loader; this plan does not rewrite events."
                if report["events"]["synthetic"] else None
            ),
        }
        rows.append(row)
        if not blockers:
            approved.append(row)

    days = sorted({row["utc_date"] for row in approved})
    split_ready = len(days) >= 3
    if split_ready:
        # Keep entire UTC days together: no overlapping windows can cross splits.
        train_end = max(1, int(len(days) * 0.60))
        validation_end = max(train_end + 1, int(len(days) * 0.80))
        validation_end = min(validation_end, len(days) - 1)
        assignments: dict[str, str] = {}
        for index, day in enumerate(days):
            assignments[day] = (
                "train" if index < train_end
                else "validation" if index < validation_end
                else "test"
            )
        for row in approved:
            row["split"] = assignments[row["utc_date"]]

    split_counts = {
        name: sum(1 for row in approved if row["split"] == name)
        for name in ("train", "validation", "test")
    }
    ready = split_ready and all(split_counts.values())
    result = {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "input_session_count": len(rows),
        "approved_benign_session_count": len(approved),
        "approved_utc_days": days,
        "chronological_split_ready": split_ready,
        "training_ready": ready,
        "split_strategy": (
            "whole UTC collection days; chronological 60/20/20 targets; no session "
            "or window is randomly divided"
        ),
        "split_day_counts": {
            name: len({row["utc_date"] for row in approved if row["split"] == name})
            for name in ("train", "validation", "test")
        },
        "split_session_counts": split_counts,
        "sessions": rows,
        "warnings": (
            [] if split_ready else [
                "Need at least three distinct UTC days among human-approved benign sessions; "
                "no train/validation/test split has been assigned."
            ]
        ),
        "safety": {
            "raw_sessions_modified": False,
            "automatic_approval": False,
            "evaluation_only_sessions_excluded": True,
            "unreviewed_sessions_excluded": True,
            "synthetic_ingress_events_excluded_by_future_loader": True,
            "overlapping_windows_kept_within_one_utc_day": True,
        },
    }
    if output is not None:
        destination = Path(output).expanduser().resolve()
        if any(destination == session or session in destination.parents for session in sessions):
            raise ValueError("preparation report output must not be placed inside a raw session directory")
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + ".tmp")
        temporary.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
        temporary.replace(destination)
        result["output"] = str(destination.resolve())
    return result


def _print_report(report: dict[str, Any]) -> None:
    print(f"Sessions inspected: {report['input_session_count']}")
    print(f"Human-approved benign sessions: {report['approved_benign_session_count']}")
    print(f"Approved UTC days: {len(report['approved_utc_days'])}")
    print(f"Chronological split ready: {report['chronological_split_ready']}")
    print(f"Training ready: {report['training_ready']}")
    for name in ("train", "validation", "test"):
        print(f"  {name}: {report['split_session_counts'][name]} sessions, "
              f"{report['split_day_counts'][name]} UTC days")
    for row in report["sessions"]:
        status = row["split"] or ("eligible, awaiting more days" if row["eligible"] else "excluded")
        print(f"\n{row['session_name']}: {status}")
        for reason in row["exclusion_reasons"]:
            print(f"  - {reason}")
        if row["note"]:
            print(f"  NOTE: {row['note']}")
    for warning in report["warnings"]:
        print(f"WARNING: {warning}")
    print("\nRaw sessions were not modified. No session was approved automatically.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prepare a conservative TPAD dataset split plan using external human reviews."
    )
    parser.add_argument("paths", nargs="+", help="session directories or dataset root")
    parser.add_argument("--reviews", required=True,
                        help="directory containing <session-directory-name>.json review records")
    parser.add_argument("--output", help="optional path for the preparation report JSON")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        report = prepare_dataset(args.paths, review_directory=args.reviews, output=args.output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TPAD dataset preparation failed: {exc}", file=sys.stderr)
        return 2
    if not report["input_session_count"]:
        print("No TPAD sessions found.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
