"""Conservative, read-only TPAD dataset review rules.

This module assigns review workflow states only. It never edits raw events,
never approves a benign label, and never silently drops observations.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from math import floor
from pathlib import PurePosixPath
from typing import Any, Mapping

BENIGN_CANDIDATE = "benign_candidate_pending_review"
QUARANTINED = "quarantined_excluded_from_benign_pool"
ATTRIBUTION_REVIEW = "hold_attribution_review"
MANUAL_REVIEW = "manual_review_required"

DEFAULT_GENERATOR_WORKSPACE = "/home/alchemist/sentinel-tpad-lab/benign-generator"


@dataclass(frozen=True, slots=True)
class ReviewDecision:
    event_id: str
    status: str
    reasons: tuple[str, ...]
    approved_benign: bool = False


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _session_has_valid_generator_provenance(context: Mapping[str, Any]) -> bool:
    collection = context.get("collection")
    if not isinstance(collection, Mapping):
        return False
    if collection.get("risk_category") != "acceptable":
        return False
    if collection.get("training_partition") != "benign_candidate_pending_review":
        return False
    if collection.get("training_eligible") is not False:
        return False
    if collection.get("review_status") != "unreviewed":
        return False
    run_id = collection.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        return False
    synthetic = collection.get("synthetic_ingress")
    if not isinstance(synthetic, Mapping) or synthetic.get("enabled") is not False:
        return False
    runs = collection.get("scenario_runs")
    if not isinstance(runs, list) or not runs:
        return False
    return all(
        isinstance(run, Mapping)
        and run.get("status") == "completed"
        and run.get("error") is None
        for run in runs
    )


def classify_event_for_review(
    event: Mapping[str, Any],
    *,
    session_context: Mapping[str, Any],
    generator_workspace: str = DEFAULT_GENERATOR_WORKSPACE,
) -> ReviewDecision:
    """Classify one event into a conservative review queue.

    Only file events whose target is inside the dedicated generator workspace,
    whose filename contains the collection run ID, and whose timestamp falls
    within the collection run interval of a fully completed, non-synthetic
    acceptable-risk run become benign candidates. No event is automatically approved benign.
    """
    event_id = str(event.get("event_id") or "")
    event_type = event.get("event_type")
    name = event.get("process_name")
    metadata = event.get("metadata")
    metadata = metadata if isinstance(metadata, Mapping) else {}

    if (
        isinstance(name, str)
        and name == "(sd-close)"
        and isinstance(event_type, str)
        and event_type.startswith("process.")
    ):
        return ReviewDecision(
            event_id,
            QUARANTINED,
            (
                "observed_sd_close_process_burst",
                "missing_executable_identity",
                "zombie_lifecycle_records",
            ),
        )

    if isinstance(event_type, str) and event_type.startswith("network."):
        if event.get("pid") is None or metadata.get("attribution") in (
            None,
            "unresolved",
            "none",
        ):
            return ReviewDecision(
                event_id,
                ATTRIBUTION_REVIEW,
                ("network_process_attribution_unresolved",),
            )

    if isinstance(event_type, str) and event_type.startswith("file."):
        target = event.get("target")
        collection = session_context.get("collection")
        collection = collection if isinstance(collection, Mapping) else {}
        run_id = collection.get("run_id")
        started = _timestamp(collection.get("started_at"))
        ended = _timestamp(collection.get("ended_at"))
        occurred = _timestamp(event.get("timestamp"))

        if (
            isinstance(target, str)
            and isinstance(run_id, str)
            and _session_has_valid_generator_provenance(session_context)
            and started is not None
            and ended is not None
            and occurred is not None
        ):
            root = PurePosixPath(generator_workspace)
            path = PurePosixPath(target)
            try:
                inside_workspace = path.is_absolute() and path.is_relative_to(root)
            except AttributeError:
                inside_workspace = path.is_absolute() and str(path).startswith(
                    str(root).rstrip("/") + "/"
                )
            if (
                inside_workspace
                and run_id in path.name
                and started <= occurred <= ended
            ):
                return ReviewDecision(
                    event_id,
                    BENIGN_CANDIDATE,
                    (
                        "generator_run_id_matches_filename",
                        "path_inside_dedicated_workspace",
                        "event_within_collection_run_interval",
                        "synthetic_ingress_disabled",
                    ),
                )

    return ReviewDecision(
        event_id,
        MANUAL_REVIEW,
        ("insufficient_event_level_provenance_for_benign_candidate",),
    )


def affected_epoch_aligned_windows(
    session_started_at: str,
    session_ended_at: str,
    quarantine_started_at: str,
    quarantine_ended_at: str,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
) -> tuple[dict[str, Any], ...]:
    """Return fully captured epoch-aligned windows overlapping quarantine."""
    started = _timestamp(session_started_at)
    ended = _timestamp(session_ended_at)
    q_start = _timestamp(quarantine_started_at)
    q_end = _timestamp(quarantine_ended_at)
    if None in (started, ended, q_start, q_end):
        raise ValueError("all timestamps must be timezone-aware ISO-8601 strings")
    if window_seconds <= 0 or stride_seconds <= 0 or window_seconds % stride_seconds:
        raise ValueError("invalid window/stride configuration")
    assert started is not None and ended is not None
    assert q_start is not None and q_end is not None
    first_epoch = started.timestamp() + window_seconds
    first_end = floor(first_epoch / stride_seconds) * stride_seconds
    if first_end < first_epoch:
        first_end += stride_seconds
    last_end = floor(ended.timestamp() / stride_seconds) * stride_seconds
    rows: list[dict[str, Any]] = []
    index = 0
    current = first_end
    while current <= last_end:
        end = datetime.fromtimestamp(current, tz=timezone.utc)
        start = end - timedelta(seconds=window_seconds)
        if end > q_start and start <= q_end:
            rows.append(
                {"window_index": index, "start": start.isoformat(), "end": end.isoformat()}
            )
        current += stride_seconds
        index += 1
    return tuple(rows)
