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


@dataclass(frozen=True, slots=True)
class ReviewWindowSelection:
    """Event-review-gated windows selected for benign training."""

    approved_window_indices: tuple[int, ...]
    excluded_window_indices: tuple[int, ...]
    approved_event_count: int
    unapproved_event_count: int


def load_review_window_selection(
    session_dir: str,
    sidecar_dir: str,
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
) -> ReviewWindowSelection:
    """Validate a review sidecar and select windows with explicit event approval.

    Human approvals live in sidecar_dir/approvals.json, separate from the
    generated decisions and raw collection. A non-empty window is eligible
    only when every event in its [start, end) interval is explicitly
    approved_benign. A fully captured empty window is eligible as a negative
    observation because no unreviewed event occurred in that interval. Any
    window overlapping a verified quarantine interval is excluded.
    """
    import hashlib
    import json
    from pathlib import Path

    from .loader import _parse_timestamp, _window_ends

    directory = Path(session_dir)
    sidecar = Path(sidecar_dir)
    session_name = directory.name
    events_path = directory / "events.jsonl"
    manifest_path = directory / "manifest.json"
    decisions_path = sidecar / f"{session_name}-decisions.jsonl"
    summary_path = sidecar / "review-summary.json"
    approvals_path = sidecar / "approvals.json"

    for required in (events_path, manifest_path, decisions_path, summary_path):
        if not required.is_file():
            raise ValueError(f"review integration is missing required file: {required}")

    raw_events = events_path.read_bytes()
    raw_decisions = decisions_path.read_bytes()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary_rows = {
        row.get("session_name"): row for row in summary.get("sessions", [])
        if isinstance(row, Mapping)
    }
    summary_row = summary_rows.get(session_name)
    if summary_row is None:
        raise ValueError(f"review summary has no entry for session {session_name}")
    if summary_row.get("events") != len(raw_events.splitlines()):
        raise ValueError(f"review summary event count differs from source for {session_name}")
    if hashlib.sha256(raw_events).hexdigest() != summary_row.get("source_events_sha256"):
        raise ValueError(f"source event hash differs from review summary for {session_name}")
    if hashlib.sha256(raw_decisions).hexdigest() != summary_row.get("decision_sidecar_sha256"):
        raise ValueError(f"decision sidecar hash differs from review summary for {session_name}")

    events = [
        json.loads(line)
        for line in raw_events.splitlines() if line.strip()
    ]
    decisions = [
        json.loads(line)
        for line in raw_decisions.splitlines() if line.strip()
    ]
    if len(events) != len(decisions):
        raise ValueError(f"review decision count does not match source events for {session_name}")

    event_ids: list[str] = []
    allowed_statuses = {BENIGN_CANDIDATE, QUARANTINED, ATTRIBUTION_REVIEW, MANUAL_REVIEW}
    for index, (event, decision) in enumerate(zip(events, decisions), 1):
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(f"source event {index} has no stable event_id")
        if event.get("event_id") != decision.get("event_id"):
            raise ValueError(f"review decision event_id mismatch at line {index}")
        if decision.get("line_number") != index:
            raise ValueError(f"review decision line_number mismatch at line {index}")
        if decision.get("status") not in allowed_statuses:
            raise ValueError(f"unknown or pre-approved decision status at line {index}")
        if decision.get("approved_benign") is not False:
            raise ValueError(f"generated review decisions must never auto-approve event {event_id}")
        event_ids.append(event_id)
    if len(set(event_ids)) != len(event_ids):
        raise ValueError(f"duplicate source event IDs in {session_name}")

    approval_doc: Mapping[str, Any] = {}
    if approvals_path.is_file():
        approval_doc = json.loads(approvals_path.read_text(encoding="utf-8"))
        if approval_doc.get("schema_version") != 1:
            raise ValueError("unsupported approvals.json schema_version")
    approval_sessions = approval_doc.get("sessions", {})
    if not isinstance(approval_sessions, Mapping):
        raise ValueError("approvals.json sessions must be an object")
    session_approval = approval_sessions.get(session_name, {})
    if not isinstance(session_approval, Mapping):
        raise ValueError(f"invalid approval record for {session_name}")
    approved_ids_raw = session_approval.get("approved_benign_event_ids", [])
    if not isinstance(approved_ids_raw, list) or any(
        not isinstance(item, str) or not item for item in approved_ids_raw
    ):
        raise ValueError(f"approved_benign_event_ids must be a list of event IDs for {session_name}")
    if len(set(approved_ids_raw)) != len(approved_ids_raw):
        raise ValueError(f"duplicate approved event IDs for {session_name}")
    approved_ids = set(approved_ids_raw)
    unknown_ids = approved_ids - set(event_ids)
    if unknown_ids:
        raise ValueError(f"approvals contain unknown event IDs for {session_name}")
    decision_by_id = {
        decision["event_id"]: decision
        for decision in decisions
    }
    ineligible_approvals = {
        event_id
        for event_id in approved_ids
        if decision_by_id[event_id].get("status") != BENIGN_CANDIDATE
    }
    if ineligible_approvals:
        raise ValueError(
            "approvals contain events not classified as "
            f"{BENIGN_CANDIDATE} for {session_name}"
        )
    if approved_ids:
        reviewer = session_approval.get("reviewer")
        reviewed_at = _timestamp(session_approval.get("reviewed_at"))
        if not isinstance(reviewer, str) or not reviewer.strip() or reviewed_at is None:
            raise ValueError(f"event approvals require reviewer and timezone-aware reviewed_at for {session_name}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    started = _parse_timestamp(manifest.get("started_at"), "started_at")
    ended = _parse_timestamp(manifest.get("ended_at"), "ended_at")
    ends = _window_ends(
        started, ended, window_seconds=window_seconds, stride_seconds=stride_seconds
    )

    quarantine_windows: set[int] = set()
    quarantine_path = sidecar / "quarantine.json"
    matched_quarantine = False
    if quarantine_path.is_file():
        quarantine = json.loads(quarantine_path.read_text(encoding="utf-8"))
        if quarantine.get("session_name") == session_name:
            matched_quarantine = True
            if (
                quarantine.get("window_seconds") != window_seconds
                or quarantine.get("stride_seconds") != stride_seconds
            ):
                raise ValueError(f"quarantine window configuration differs from loader for {session_name}")
            q_ids_raw = quarantine.get("event_ids", [])
            q_ids = {
                item if isinstance(item, str) else item.get("event_id")
                for item in q_ids_raw if isinstance(item, (str, Mapping))
            }
            q_ids.discard(None)
            source_by_id = {event["event_id"]: event for event in events}
            if not q_ids or not q_ids.issubset(source_by_id):
                raise ValueError(f"quarantine event IDs do not match source events for {session_name}")
            actual_q_ids = {
                event["event_id"] for event in events
                if str(event.get("event_type", "")).startswith("process.")
                and event.get("process_name") == "(sd-close)"
            }
            if q_ids != actual_q_ids:
                raise ValueError(f"quarantine IDs do not exactly match source rule for {session_name}")
            decision_by_id = {item["event_id"]: item for item in decisions}
            if any(decision_by_id[event_id].get("status") != QUARANTINED for event_id in q_ids):
                raise ValueError(f"quarantine decision statuses do not match quarantine IDs for {session_name}")
            if approved_ids & q_ids:
                raise ValueError(f"quarantined events cannot be approved benign for {session_name}")
            q_start = quarantine.get("start")
            q_end = quarantine.get("end")
            q_start_dt, q_end_dt = _timestamp(q_start), _timestamp(q_end)
            if q_start_dt is None or q_end_dt is None or q_start_dt > q_end_dt:
                raise ValueError(f"invalid quarantine interval for {session_name}")
            if any(
                (occurred := _timestamp(source_by_id[event_id].get("timestamp"))) is None
                or not q_start_dt <= occurred <= q_end_dt
                for event_id in q_ids
            ):
                raise ValueError(f"quarantine interval does not contain all quarantined events for {session_name}")
            expected = affected_epoch_aligned_windows(
                started.isoformat(), ended.isoformat(), q_start, q_end,
                window_seconds=window_seconds, stride_seconds=stride_seconds,
            )
            recorded = quarantine.get("overlapping_windows", [])
            if recorded != list(expected):
                raise ValueError(f"quarantine windows do not match loader alignment for {session_name}")
            quarantine_windows = {row["window_index"] for row in expected}
            expected_pairs = [
                index for index in range(max(0, len(ends) - 1))
                if index in quarantine_windows or index + 1 in quarantine_windows
            ]
            if quarantine.get("affected_adjacent_sequence_pair_indices") != expected_pairs:
                raise ValueError(f"quarantine sequence-pair indices do not match loader alignment for {session_name}")
    decision_quarantine_ids = {
        item["event_id"] for item in decisions if item.get("status") == QUARANTINED
    }
    if not matched_quarantine and decision_quarantine_ids:
        raise ValueError(f"quarantined decisions have no matching quarantine manifest for {session_name}")

    # Sort valid timestamps once, then advance monotonic window bounds.
    # This avoids rescanning every source event for every overlapping window.
    timed_event_ids = sorted(
        (occurred, event["event_id"])
        for event in events
        if (occurred := _timestamp(event.get("timestamp"))) is not None
    )
    window_left = 0
    window_right = 0
    approved_windows: list[int] = []
    excluded_windows: list[int] = []
    unapproved_event_ids: set[str] = set()
    for index, end in enumerate(ends):
        start = end - timedelta(seconds=window_seconds)
        while window_left < len(timed_event_ids) and timed_event_ids[window_left][0] < start:
            window_left += 1
        if window_right < window_left:
            window_right = window_left
        while window_right < len(timed_event_ids) and timed_event_ids[window_right][0] < end:
            window_right += 1
        window_events = [
            event_id for _, event_id in timed_event_ids[window_left:window_right]
        ]
        # A fully captured quiet window is a valid negative observation:
        # it contains no unreviewed event to admit. Quarantine still excludes
        # it, and any observed unapproved event keeps the window ineligible.
        if (
            index in quarantine_windows
            or any(event_id not in approved_ids for event_id in window_events)
        ):
            excluded_windows.append(index)
            unapproved_event_ids.update(
                event_id for event_id in window_events if event_id not in approved_ids
            )
        else:
            approved_windows.append(index)

    return ReviewWindowSelection(
        approved_window_indices=tuple(approved_windows),
        excluded_window_indices=tuple(excluded_windows),
        approved_event_count=len(approved_ids),
        unapproved_event_count=len(unapproved_event_ids),
    )


def _is_context_event(event: Any) -> bool:
    """Allow process lifecycle and inode-attributed network events as graph context."""
    event_type = getattr(getattr(event, "event_type", None), "value", "")
    if event_type.startswith("process."):
        return True
    return (
        event_type.startswith("network.")
        and getattr(event, "pid", None) is not None
        and getattr(event, "metadata", {}).get("attribution") == "fd_inode"
    )


@dataclass(frozen=True, slots=True)
class EventReviewSelection:
    """Verified event and window allowlists for TPAD dataset construction."""
    approved_event_ids: frozenset[str]
    context_event_ids: frozenset[str]
    quarantined_event_ids: frozenset[str]
    approved_window_indices: tuple[int, ...]
    excluded_window_indices: tuple[int, ...]
    unapproved_event_count: int


def load_event_review_selection(
    session_dir: str, sidecar_dir: str, *, window_seconds: int = 60, stride_seconds: int = 10
) -> EventReviewSelection:
    """Validate sidecars and select approved targets, graph context, and quarantined IDs."""
    import json
    from pathlib import Path
    from .loader import _read_events

    directory = Path(session_dir).expanduser().resolve()
    sidecar = Path(sidecar_dir).expanduser().resolve()
    # Reuse the strict legacy validator for hashes, line alignment, approvals,
    # and quarantine-manifest integrity. Its window result is not used here.
    window_selection = load_review_window_selection(
        str(directory), str(sidecar), window_seconds=window_seconds, stride_seconds=stride_seconds
    )
    events = _read_events(directory / "events.jsonl", 2_000_000)
    decisions = [json.loads(line) for line in (sidecar / f"{directory.name}-decisions.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    approvals = json.loads((sidecar / "approvals.json").read_text(encoding="utf-8"))
    session = approvals.get("sessions", {}).get(directory.name, {})
    approved = frozenset(session.get("approved_benign_event_ids", []))
    status = {row["event_id"]: row["status"] for row in decisions}
    quarantined = frozenset(event_id for event_id, value in status.items() if value == QUARANTINED)
    source_ids = {event.event_id for event in events}
    if not approved or not approved.issubset(source_ids):
        raise ValueError(f"session {directory.name} has no valid explicit benign approvals")
    if approved & quarantined:
        raise ValueError(f"approved and quarantined IDs overlap for {directory.name}")
    # Attributed network events enrich the graph but never become reconstruction targets.
    context = frozenset(
        event.event_id for event in events
        if event.event_id not in approved
        and event.event_id not in quarantined
        and _is_context_event(event)
    )
    return EventReviewSelection(
        approved_event_ids=approved,
        context_event_ids=context,
        quarantined_event_ids=quarantined,
        approved_window_indices=window_selection.approved_window_indices,
        excluded_window_indices=window_selection.excluded_window_indices,
        unapproved_event_count=window_selection.unapproved_event_count,
    )
