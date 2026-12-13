"""Fast, streaming quality checks for TPAD dataset session directories.

This tool reads manifests and JSONL events without loading event payloads into
memory. It reports collection integrity and modelling-readiness indicators;
it never approves data for training or changes a dataset.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


PROCESS_TYPES = {"process.observed", "process.created", "process.exited"}
FILE_TYPES = {
    "file.created", "file.modified", "file.deleted", "file.renamed",
    "file.attrib", "file.accessed",
}
NETWORK_TYPES = {"network.connection", "network.listen"}
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_STRIDE_SECONDS = 10.0


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def discover_sessions(paths: Iterable[str | Path]) -> list[Path]:
    """Resolve session directories from explicit sessions or a dataset root."""
    found: set[Path] = set()
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_file() and path.name == "manifest.json":
            found.add(path.parent.resolve())
        elif path.is_dir() and (path / "manifest.json").is_file():
            found.add(path.resolve())
        elif path.is_dir():
            found.update(item.parent.resolve() for item in path.glob("*/manifest.json"))
    return sorted(found)


def _usef_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    end = ((manifest.get("upstream_usef") or {}).get("end") or {})
    fanout = end.get("fanout") or {}
    subscribers = end.get("subscribers") or []
    return {
        "published": end.get("published"),
        "dispatched": end.get("dispatched"),
        "dropped": end.get("dropped"),
        "dropped_incoming": end.get("dropped_incoming"),
        "evicted": end.get("evicted"),
        "pending": end.get("pending"),
        "fanout": fanout,
        "subscriber_errors": sum(int(item.get("errors") or 0) for item in subscribers),
        "subscriber_delivery": {
            str(item.get("name")): item.get("delivered") for item in subscribers
        },
    }


def analyze_session(
    directory: str | Path,
    *,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    stride_seconds: float = DEFAULT_STRIDE_SECONDS,
) -> dict[str, Any]:
    """Analyze one session in a single streaming pass over events.jsonl."""
    root = Path(directory).expanduser()
    manifest_path = root / "manifest.json"
    events_path = root / "events.jsonl"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"missing manifest.json: {manifest_path}")
    if not events_path.is_file():
        raise FileNotFoundError(f"missing events.jsonl: {events_path}")
    if window_seconds <= 0 or stride_seconds <= 0 or stride_seconds > window_seconds:
        raise ValueError("require window_seconds > 0 and 0 < stride_seconds <= window_seconds")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    event_types: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    ids: set[str] = set()
    duplicate_ids = 0
    malformed_lines = 0
    missing_timestamps = 0
    missing_event_types = 0
    process_events = process_attributed = 0
    file_events = file_attributed = 0
    network_events = network_attributed = 0
    synthetic_events = 0
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    populated_windows: set[int] = set()
    total_events = 0

    with events_path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("event row must be an object")
            except (json.JSONDecodeError, ValueError):
                malformed_lines += 1
                continue

            total_events += 1
            event_id = event.get("event_id")
            if isinstance(event_id, str):
                if event_id in ids:
                    duplicate_ids += 1
                else:
                    ids.add(event_id)

            kind = event.get("event_type")
            if isinstance(kind, str) and kind:
                event_types[kind] += 1
            else:
                missing_event_types += 1
                kind = "unknown"
            source = event.get("source")
            if isinstance(source, str) and source:
                sources[source] += 1
            if source == "synthetic_ingress":
                synthetic_events += 1

            attributed = event.get("pid") is not None
            if kind in PROCESS_TYPES:
                process_events += 1
                process_attributed += int(attributed)
            elif kind in FILE_TYPES:
                file_events += 1
                file_attributed += int(attributed)
            elif kind in NETWORK_TYPES:
                network_events += 1
                network_attributed += int(attributed)

            timestamp = _timestamp(event.get("timestamp"))
            if timestamp is None:
                missing_timestamps += 1
                continue
            if first_ts is None or timestamp < first_ts:
                first_ts = timestamp
            if last_ts is None or timestamp > last_ts:
                last_ts = timestamp

    duration = max(0.0, (last_ts - first_ts).total_seconds()) if first_ts and last_ts else 0.0
    candidate_windows = (
        max(0, math.floor((duration - window_seconds) / stride_seconds) + 1)
        if duration >= window_seconds else 0
    )

    # Second streaming pass only when there are enough timestamps for windows.
    # Each event can populate at most ceil(window/stride) candidate windows.
    if candidate_windows:
        with events_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                    timestamp = _timestamp(event.get("timestamp")) if isinstance(event, dict) else None
                except (json.JSONDecodeError, ValueError):
                    continue
                if timestamp is None or first_ts is None:
                    continue
                offset = (timestamp - first_ts).total_seconds()
                earliest = max(0, math.ceil((offset - window_seconds) / stride_seconds))
                latest = min(candidate_windows - 1, math.floor(offset / stride_seconds))
                for index in range(earliest, latest + 1):
                    populated_windows.add(index)

    stats = manifest.get("stats") or {}
    usef = _usef_summary(manifest)
    collection = manifest.get("collection") or {}
    start_time = _timestamp(manifest.get("started_at"))
    date_key = (start_time or first_ts).date().isoformat() if (start_time or first_ts) else None

    def rate(part: int, whole: int) -> float | None:
        return round(part / whole, 4) if whole else None

    warnings: list[str] = []
    if manifest.get("quality") != "complete":
        warnings.append("manifest does not report complete recorder quality")
    if any(int(stats.get(key) or 0) for key in (
        "queue_dropped", "invalid_events", "write_errors", "shutdown_discarded"
    )):
        warnings.append("recorder reports event loss or write errors")
    if usef["dropped"] is None:
        warnings.append("USEF end-of-session loss counters are unavailable")
    elif any(int(usef[key] or 0) for key in ("dropped", "dropped_incoming", "evicted")):
        warnings.append("USEF reports dropped or evicted events")
    if usef["subscriber_errors"]:
        warnings.append("one or more USEF subscribers reported errors")
    if malformed_lines:
        warnings.append("events.jsonl contains malformed rows")
    if duplicate_ids:
        warnings.append("duplicate event IDs detected")
    if missing_timestamps:
        warnings.append("some events have missing or invalid timestamps")
    if total_events == 0:
        warnings.append("session contains no valid event rows")
    if total_events and event_types["process.observed"] / total_events >= 0.80:
        warnings.append("process.observed dominates the session (>=80%); inspect class imbalance")
    if not file_events:
        warnings.append("no file events observed")
    if not network_events:
        warnings.append("no network events observed")
    if candidate_windows == 0:
        warnings.append(f"session is shorter than one {window_seconds:g}s modelling window")

    return {
        "session": str(root),
        "review_status": manifest.get("review_status", "unknown"),
        "quality": manifest.get("quality", "unknown"),
        "collection": {
            "run_id": collection.get("run_id"),
            "risk_category": collection.get("risk_category"),
            "training_partition": collection.get("training_partition"),
            "training_eligible": collection.get("training_eligible"),
        },
        "started_at": manifest.get("started_at"),
        "ended_at": manifest.get("ended_at"),
        "utc_date": date_key,
        "events": {
            "total": total_events,
            "synthetic": synthetic_events,
            "event_types": dict(sorted(event_types.items())),
            "sources": dict(sorted(sources.items())),
            "malformed_rows": malformed_lines,
            "missing_event_types": missing_event_types,
            "missing_timestamps": missing_timestamps,
            "duplicate_event_ids": duplicate_ids,
        },
        "attribution": {
            "process": {"events": process_events, "with_pid": process_attributed,
                        "pid_rate": rate(process_attributed, process_events)},
            "file": {"events": file_events, "with_pid": file_attributed,
                     "pid_rate": rate(file_attributed, file_events)},
            "network": {"events": network_events, "with_pid": network_attributed,
                        "pid_rate": rate(network_attributed, network_events)},
        },
        "windows": {
            "window_seconds": window_seconds,
            "stride_seconds": stride_seconds,
            "candidate_windows": candidate_windows,
            "populated_windows": len(populated_windows),
            "empty_windows": max(0, candidate_windows - len(populated_windows)),
            "population_rate": rate(len(populated_windows), candidate_windows),
        },
        "recorder": stats,
        "usef": usef,
        "collector_telemetry": manifest.get("process_telemetry"),
        "warnings": warnings,
    }


def analyze_paths(
    paths: Iterable[str | Path],
    *,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    stride_seconds: float = DEFAULT_STRIDE_SECONDS,
) -> dict[str, Any]:
    sessions = discover_sessions(paths)
    reports = [
        analyze_session(item, window_seconds=window_seconds, stride_seconds=stride_seconds)
        for item in sessions
    ]
    total = sum(report["events"]["total"] for report in reports)
    dates = sorted({report["utc_date"] for report in reports if report["utc_date"]})
    return {
        "schema_version": 1,
        "session_count": len(reports),
        "total_events": total,
        "distinct_utc_days": len(dates),
        "utc_dates": dates,
        "chronological_split_note": (
            "At least three distinct UTC collection days are recommended before "
            "a day-separated train/validation/test split."
        ),
        "chronological_split_suitable": len(dates) >= 3,
        "sessions": reports,
        "warnings": (
            ["fewer than three distinct UTC collection days; do not claim a robust chronological split"]
            if len(dates) < 3 else []
        ),
        "training_gate": (
            "analysis only: all sessions remain subject to human review; suspicious "
            "scenario partitions must not enter benign training"
        ),
    }


def _print_text(report: dict[str, Any]) -> None:
    print(f"Sessions: {report['session_count']} | events: {report['total_events']}")
    print(f"Distinct UTC days: {report['distinct_utc_days']} | "
          f"chronological split suitable: {report['chronological_split_suitable']}")
    for item in report["sessions"]:
        events = item["events"]
        print(f"\n{item['session']}")
        print(f"  {item['collection'].get('risk_category') or 'unlabelled'} | "
              f"{events['total']} events | {item['quality']} | "
              f"{item['review_status']}")
        print(f"  process/file/network: "
              f"{item['attribution']['process']['events']}/"
              f"{item['attribution']['file']['events']}/"
              f"{item['attribution']['network']['events']}")
        print(f"  windows: {item['windows']['populated_windows']}/"
              f"{item['windows']['candidate_windows']} populated")
        for warning in item["warnings"]:
            print(f"  WARNING: {warning}")
    for warning in report["warnings"]:
        print(f"WARNING: {warning}")
    print("\nNo data was modified or approved for training.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stream and summarize TPAD dataset quality without modifying data."
    )
    parser.add_argument("paths", nargs="+", help="session directories or a dataset root")
    parser.add_argument("--window-seconds", type=float, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--stride-seconds", type=float, default=DEFAULT_STRIDE_SECONDS)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        report = analyze_paths(
            args.paths, window_seconds=args.window_seconds, stride_seconds=args.stride_seconds
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TPAD dataset analysis failed: {exc}", file=sys.stderr)
        return 2
    if not report["session_count"]:
        print("No TPAD sessions found (expected manifest.json and events.jsonl).", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
