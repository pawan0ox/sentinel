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


def _review_for(
    session: Path, reviews: Path
) -> tuple[dict[str, Any] | None, str | tuple[str, ...] | None]:
    path = reviews / f"{session.name}.json"
    if not path.is_file():
        # Event-level review is sufficient to admit a session to the dataset
        # plan: this is acceptance for event-level review, NOT whole-session
        # benign approval. The training loader still uses exact approved IDs.
        try:
            from .review import load_event_review_selection
            selection = load_event_review_selection(str(session), str(reviews))
            approval_doc = json.loads((reviews / "approvals.json").read_text(encoding="utf-8"))
            approval = approval_doc["sessions"][session.name]
            record = {
                "session": session.name,
                "decision": "accepted_for_event_review",
                "reviewer": approval.get("reviewer"),
                "reviewed_at": approval.get("reviewed_at"),
                "notes": (
                    f"Event-level approvals validated: {len(selection.approved_event_ids)} "
                    "explicit benign event IDs; unapproved events remain excluded from "
                    "reconstruction targets."
                ),
            }
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return None, (
                "no external human-review record",
                f"no valid event-level human-review record: {exc}",
            )
    else:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return None, f"invalid review record: {type(exc).__name__}: {exc}"
    if not isinstance(record, dict):
        return None, "review record must be a JSON object"
    if record.get("session") != session.name:
        return None, "review record session name does not match directory"
    if record.get("decision") not in {
        "approved_benign",
        "accepted_for_event_review",
    }:
        return record, "human review did not accept this session for event-level review"
    if not isinstance(record.get("reviewer"), str) or not record["reviewer"].strip():
        return record, "reviewer is required"
    if _aware_timestamp(record.get("reviewed_at")) is None:
        return record, "reviewed_at must be a timezone-aware timestamp"
    if not isinstance(record.get("notes"), str) or not record["notes"].strip():
        return record, "review notes are required"
    return record, None


def _external_collection_for(session: Path, labels: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a separately stored generator label, validating it against its log."""
    path = labels / f"{session.name}.json"
    if not path.is_file():
        return None, None
    try:
        association = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(association, dict) or association.get("session") != session.name:
            return None, "external collection association has an invalid session name"
        manifest_path = Path(association["generator_manifest"]).expanduser().resolve()
        log_path = Path(association["generator_log"]).expanduser().resolve()
        if any(session == item or session in item.parents for item in (manifest_path, log_path)):
            return None, "external generator evidence must be outside the raw session directory"
        generator = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(generator, dict):
            return None, "generator manifest must be a JSON object"
        run_id = generator.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            return None, "generator manifest has no run_id"
        if generator.get("label_source") != "synthetic_scenario_design":
            return None, "generator label_source is not recognized"
        if generator.get("review_status") != "unreviewed" or generator.get("training_eligible") is not False:
            return None, "generator manifest must remain unreviewed and not training-eligible"
        if generator.get("synthetic_ingress", {}).get("enabled") is True:
            return None, "synthetic-ingress generator runs cannot label this capture"
        started = _aware_timestamp(generator.get("started_at"))
        ended = _aware_timestamp(generator.get("ended_at"))
        if started is None or ended is None or ended <= started:
            return None, "generator manifest has invalid collection timestamps"
        sentinel = json.loads((session / "manifest.json").read_text(encoding="utf-8"))
        sentinel_start = _aware_timestamp(sentinel.get("started_at"))
        sentinel_end = _aware_timestamp(sentinel.get("ended_at"))
        if sentinel_start is None or sentinel_end is None or not (
            sentinel_start <= started and ended <= sentinel_end
        ):
            return None, "generator activity interval is not contained in the Sentinel capture"
        start_record = finish_record = None
        with log_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict) or item.get("run_id") != run_id:
                    continue
                if item.get("action") == "session_started":
                    start_record = item
                elif item.get("action") == "session_finished":
                    finish_record = item
        if not start_record or not finish_record:
            return None, "generator action log lacks matching session start/finish records"
        if start_record.get("profile") != generator.get("profile") or start_record.get("risk_category") != generator.get("risk_category"):
            return None, "generator action log does not match manifest profile/risk"
        if _aware_timestamp(start_record.get("timestamp")) is None or _aware_timestamp(finish_record.get("ended_at")) != ended:
            return None, "generator action log timestamps do not match its manifest"
        if generator.get("profile") != "background" or generator.get("risk_category") != "acceptable":
            return None, "external benign-candidate association only supports acceptable background runs"
        if generator.get("training_partition") != "benign_candidate_pending_review":
            return None, "generator training partition is not a benign candidate"
        return {
            "run_id": run_id,
            "risk_category": generator["risk_category"],
            "training_partition": generator["training_partition"],
            "training_eligible": False,
            "profile": generator["profile"],
            "label_source": generator["label_source"],
            "generator_manifest": str(manifest_path),
            "generator_log": str(log_path),
            "started_at": generator["started_at"],
            "ended_at": generator["ended_at"],
            "association_source": "external_verified_generator_evidence",
        }, None
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return None, f"invalid external collection association: {type(exc).__name__}: {exc}"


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
    collection_label_directory: str | Path | None = None,
    development_two_day: bool = False,
) -> dict[str, Any]:
    """Create a session-level chronological split plan; never touch raw sessions."""
    reviews = Path(review_directory).expanduser().resolve()
    labels = Path(collection_label_directory).expanduser().resolve() if collection_label_directory else None
    sessions = discover_sessions(paths)
    rows: list[dict[str, Any]] = []
    accepted: list[dict[str, Any]] = []

    for session in sessions:
        report = analyze_session(session)
        review, review_error = _review_for(session, reviews)
        collection = report["collection"]
        association_error = None
        if not collection.get("risk_category") and labels is not None:
            collection, association_error = _external_collection_for(session, labels)
            collection = collection or report["collection"]
        blockers = _quality_blockers(report)
        if association_error:
            blockers.append(association_error)
        if collection.get("risk_category") != "acceptable":
            blockers.append("collection risk category is not acceptable")
        if collection.get("training_partition") != "benign_candidate_pending_review":
            blockers.append("collection is not labelled as a benign candidate")
        if review_error:
            if isinstance(review_error, tuple):
                blockers.extend(review_error)
            else:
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
            "collection": collection,
            "external_collection_association": bool(collection.get("association_source") == "external_verified_generator_evidence"),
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
            accepted.append(row)

    days = sorted({row["utc_date"] for row in accepted})
    split_ready = len(days) >= 3
    development_split_ready = development_two_day and len(days) == 2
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
        for row in accepted:
            row["split"] = assignments[row["utc_date"]]
    elif development_split_ready:
        assignments = {days[0]: "train", days[1]: "validation"}
        for row in accepted:
            row["split"] = assignments[row["utc_date"]]

    split_counts = {
        name: sum(1 for row in accepted if row["split"] == name)
        for name in ("train", "validation", "test")
    }
    ready = split_ready and all(split_counts.values())
    development_ready = (
        development_split_ready
        and split_counts["train"] > 0
        and split_counts["validation"] > 0
        and split_counts["test"] == 0
    )
    approved_benign_days = sorted({
        row["utc_date"] for row in accepted
        if row["review"]["decision"] == "approved_benign"
    })
    result = {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "input_session_count": len(rows),
        "accepted_session_count": len(accepted),
        "approved_benign_session_count": sum(
            1 for row in accepted
            if row["review"]["decision"] == "approved_benign"
        ),
        "accepted_utc_days": days,
        "approved_benign_utc_days": approved_benign_days,
        "approved_utc_days": days,
        "chronological_split_ready": split_ready,
        "training_ready": ready,
        "development_ready": development_ready,
        "plan_mode": "development_two_day" if development_ready else "production",
        "split_strategy": (
            "development only: first UTC day train, second UTC day validation; no test set"
            if development_ready else
            "whole UTC collection days; chronological 60/20/20 targets; no session "
            "or window is randomly divided"
        ),
        "split_day_counts": {
            name: len({row["utc_date"] for row in accepted if row["split"] == name})
            for name in ("train", "validation", "test")
        },
        "split_session_counts": split_counts,
        "sessions": rows,
        "warnings": (
            ["Development plan has no held-out test set; do not report final test metrics."]
            if development_ready else
            [] if split_ready else [
                "Need at least three distinct UTC days for the production train/validation/test split; "
                "no production split has been assigned."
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
    print(f"Accepted collection sessions: {report['accepted_session_count']}")
    print(f"Sessions with approved_benign session-level review: {report['approved_benign_session_count']}")
    print(f"Accepted UTC days: {len(report['accepted_utc_days'])}")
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
    parser.add_argument("--collection-labels", help="directory containing external <session-name>.json generator-evidence associations")
    parser.add_argument("--output", help="optional path for the preparation report JSON")
    parser.add_argument(
        "--development-two-day",
        action="store_true",
        help="create a non-final two-day train/validation plan with no test set",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        report = prepare_dataset(
            args.paths,
            review_directory=args.reviews,
            output=args.output,
            collection_label_directory=args.collection_labels,
            development_two_day=args.development_two_day,
        )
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
