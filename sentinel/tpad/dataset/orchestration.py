"""Build split-safe TPAD training datasets without fitting or training models.

This orchestration layer consumes a human-reviewed preparation plan, loads only
approved sessions assigned to chronological splits, and builds temporal
sequence samples. It deliberately does not fit normalizers or instantiate a
model, optimizer, or training loop.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from typing import Any, Mapping

from .loader import LoadedSession, load_session
from .sequence import SplitName, TemporalSequenceSample, build_sequence_samples
from .review import load_event_review_selection


_SPLITS: tuple[SplitName, ...] = ("train", "validation", "test")


class TrainingDatasetError(ValueError):
    """Raised when a preparation plan cannot safely produce split datasets."""


@dataclass(frozen=True, slots=True)
class SplitDataset:
    """Loaded sessions and adjacent-window samples for one chronological split."""

    name: SplitName
    utc_days: tuple[str, ...]
    sessions: tuple[LoadedSession, ...]
    samples: tuple[TemporalSequenceSample, ...]
    reviewed_window_count: int = 0
    excluded_review_window_count: int = 0
    approved_event_count: int = 0
    unapproved_event_count: int = 0
    context_event_count: int = 0
    quarantined_event_count: int = 0

    @property
    def session_count(self) -> int:
        return len(self.sessions)

    @property
    def sample_count(self) -> int:
        return len(self.samples)


@dataclass(frozen=True, slots=True)
class TrainingDatasetBundle:
    """Train/validation/test data assembled without fitting or training."""

    train: SplitDataset
    validation: SplitDataset
    test: SplitDataset
    plan_session_count: int
    excluded_session_count: int

    def split(self, name: SplitName) -> SplitDataset:
        if name not in _SPLITS:
            raise ValueError(f"unknown split: {name}")
        return getattr(self, name)


def _required_text(row: Mapping[str, Any], key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TrainingDatasetError(f"session row requires a non-empty {key}")
    return value


def _validate_plan(plan: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int, bool]:
    development = plan.get("development_ready") is True
    if plan.get("training_ready") is not True and not development:
        raise TrainingDatasetError(
            "preparation plan is neither production-ready nor explicitly development-ready"
        )
    if development:
        if plan.get("training_ready") is not False:
            raise TrainingDatasetError("development plan must not be marked training-ready")
        if plan.get("plan_mode") != "development_two_day":
            raise TrainingDatasetError("development plan mode marker is invalid")
        split_day_counts = plan.get("split_day_counts")
        if not isinstance(split_day_counts, Mapping) or split_day_counts.get("test") != 0:
            raise TrainingDatasetError("development plan must not contain a test split")
        if split_day_counts.get("train") != 1 or split_day_counts.get("validation") != 1:
            raise TrainingDatasetError(
                "development plan must contain exactly one train and one validation UTC day"
            )
    safety = plan.get("safety")
    if not isinstance(safety, Mapping):
        raise TrainingDatasetError("preparation plan is missing its safety section")
    required_safety = {
        "raw_sessions_modified": False,
        "automatic_approval": False,
        "evaluation_only_sessions_excluded": True,
        "unreviewed_sessions_excluded": True,
        "overlapping_windows_kept_within_one_utc_day": True,
    }
    for key, expected in required_safety.items():
        if safety.get(key) is not expected:
            raise TrainingDatasetError(f"preparation plan safety check failed: {key}")

    rows = plan.get("sessions")
    if not isinstance(rows, list):
        raise TrainingDatasetError("preparation plan sessions must be a list")

    eligible: list[dict[str, Any]] = []
    excluded = 0
    seen_names: set[str] = set()
    day_to_split: dict[str, str] = {}
    split_days: dict[str, set[str]] = {name: set() for name in _SPLITS}

    for raw in rows:
        if not isinstance(raw, Mapping):
            raise TrainingDatasetError("each preparation session row must be an object")
        name = _required_text(raw, "session_name")
        if name in seen_names:
            raise TrainingDatasetError(f"duplicate session in preparation plan: {name}")
        seen_names.add(name)

        if raw.get("eligible") is not True:
            if raw.get("split") is not None:
                raise TrainingDatasetError(
                    f"ineligible session {name} must not have a split assignment"
                )
            excluded += 1
            continue

        split = raw.get("split")
        if split not in _SPLITS:
            raise TrainingDatasetError(f"eligible session {name} has no valid split")
        day = _required_text(raw, "utc_date")
        try:
            date.fromisoformat(day)
        except ValueError as exc:
            raise TrainingDatasetError(f"invalid UTC date for session {name}") from exc

        # The preparation plan's collection label and external review are the
        # authority. Recheck the explicit fields needed by this loader.
        collection = raw.get("collection")
        review = raw.get("review")
        if not isinstance(collection, Mapping) or collection.get("risk_category") != "acceptable":
            raise TrainingDatasetError(f"session {name} is not an acceptable-risk collection")
        if collection.get("training_partition") != "benign_candidate_pending_review":
            raise TrainingDatasetError(f"session {name} is not a benign training candidate")
        if not isinstance(review, Mapping) or review.get("decision") not in {
            "approved_benign",
            "accepted_for_event_review",
        }:
            raise TrainingDatasetError(
                f"session {name} lacks an accepted session-level review"
            )
        if raw.get("synthetic_event_count", 0) != 0:
            raise TrainingDatasetError(
                f"session {name} contains synthetic-ingress events; refusing to mix them "
                "into the benign training dataset"
            )

        previous = day_to_split.setdefault(day, split)
        if previous != split:
            raise TrainingDatasetError(
                f"UTC day {day} is assigned to multiple splits ({previous}, {split})"
            )
        split_days[split].add(day)
        eligible.append(dict(raw))

    required_splits = ("train", "validation") if development else _SPLITS
    for name in required_splits:
        if not split_days[name]:
            raise TrainingDatasetError(f"preparation plan has no approved UTC days in {name}")
    if development:
        if split_days["test"]:
            raise TrainingDatasetError("development plan must not contain a test split")
        if len(split_days["train"]) != 1 or len(split_days["validation"]) != 1:
            raise TrainingDatasetError(
                "development plan must contain exactly one train and one validation UTC day"
            )

    return eligible, excluded, development


def build_training_dataset(
    plan: Mapping[str, Any],
    *,
    review_sidecar_dir: str | Path | None = None,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
    retain_graph_windows: bool = True,
) -> TrainingDatasetBundle:
    """Load the exact sessions in a ready plan and assemble split-safe samples.

    No session is discovered implicitly: only explicit plan rows are used.
    Only event IDs explicitly approved in approvals.json enter the temporal
    buffer and reconstruction targets. Non-quarantined process events may
    establish process identity as context, while quarantined events are
    excluded from both paths. Quiet windows are retained for next-window
    prediction. Raw sessions and review sidecars remain read-only. This
    function does not fit normalizers or execute training.
    """
    if not isinstance(plan, Mapping):
        raise TypeError("plan must be a mapping")
    review_sidecar_dir = review_sidecar_dir or plan.get("review_sidecar_dir")
    if not isinstance(review_sidecar_dir, (str, Path)) or not str(review_sidecar_dir).strip():
        raise TrainingDatasetError(
            "review_sidecar_dir is required; event-level approvals must not be bypassed"
        )
    review_root = Path(review_sidecar_dir).expanduser().resolve()
    if not review_root.is_dir():
        raise TrainingDatasetError(f"review sidecar directory does not exist: {review_root}")
    eligible_rows, excluded_count, development = _validate_plan(plan)

    grouped_sessions: dict[str, list[LoadedSession]] = {name: [] for name in _SPLITS}
    grouped_samples: dict[str, list[TemporalSequenceSample]] = {name: [] for name in _SPLITS}
    grouped_days: dict[str, set[str]] = {name: set() for name in _SPLITS}
    reviewed_window_counts = {name: 0 for name in _SPLITS}
    excluded_window_counts = {name: 0 for name in _SPLITS}
    approved_event_counts = {name: 0 for name in _SPLITS}
    unapproved_event_counts = {name: 0 for name in _SPLITS}
    context_event_counts = {name: 0 for name in _SPLITS}
    quarantined_event_counts = {name: 0 for name in _SPLITS}
    seen_paths: set[Path] = set()

    for row in eligible_rows:
        name = row["session_name"]
        split: SplitName = row["split"]
        session_path = Path(_required_text(row, "session")).expanduser().resolve()
        if session_path in seen_paths:
            raise TrainingDatasetError(f"duplicate session path in preparation plan: {session_path}")
        seen_paths.add(session_path)
        if session_path.name != name:
            raise TrainingDatasetError(
                f"session directory name does not match plan entry {name}"
            )

        try:
            selection = load_event_review_selection(
                str(session_path), str(review_root),
                window_seconds=window_seconds, stride_seconds=stride_seconds,
            )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise TrainingDatasetError(
                f"no windows whose contributing events are explicitly approved; "
                f"event-level review validation failed for session {name}: {exc}"
            ) from exc

        loaded = load_session(
            session_path,
            window_seconds=window_seconds,
            stride_seconds=stride_seconds,
            max_events=max_events,
            max_windows=max_windows,
            require_complete_quality=True,
            approved_event_ids=selection.approved_event_ids,
            context_event_ids=selection.context_event_ids,
            quarantined_event_ids=selection.quarantined_event_ids,
            retain_graph_windows=retain_graph_windows,
        )
        if loaded.started_at.date().isoformat() != row["utc_date"]:
            raise TrainingDatasetError(
                f"session {name} manifest UTC start date does not match its plan"
            )
        if loaded.started_at.date() != loaded.ended_at.date():
            raise TrainingDatasetError(
                f"session {name} spans UTC dates and cannot be assigned safely"
            )

        approved_event_counts[split] += len(selection.approved_event_ids)
        context_event_counts[split] += len(selection.context_event_ids)
        quarantined_event_counts[split] += len(selection.quarantined_event_ids)
        unapproved_event_counts[split] += selection.unapproved_event_count
        # Keep all chronological windows, including quiet windows. Graph inputs
        # contain approved event edges only; process context never enters the
        # temporal event buffer or reconstruction targets.
        approved_window_indices = set(selection.approved_window_indices)
        approved_window_count = len(approved_window_indices)
        reviewed_window_counts[split] += approved_window_count
        excluded_window_counts[split] += len(selection.excluded_window_indices)
        grouped_sessions[split].append(loaded)
        sequence_report = build_sequence_samples(
            loaded, stride_seconds=float(stride_seconds), split=split
        )
        # A sequence sample is eligible for training only when its current
        # window contains at least one explicitly approved event. Its next
        # window may be quiet: that is a valid temporal prediction target.
        # Context-only observations remain in current graph inputs, but cannot
        # make a window eligible or turn it into a benign training example.
        approved_window_starts = {
            loaded.features[index].start
            for index in approved_window_indices
            if 0 <= index < len(loaded.features)
        }
        eligible_samples = tuple(
            sample for sample in sequence_report.samples
            if sample.current_start in approved_window_starts
            and sample.target_start in approved_window_starts
        )
        if not eligible_samples:
            raise TrainingDatasetError(
                f"session {name} has no windows whose contributing events are "
                "explicitly approved for training"
            )
        grouped_samples[split].extend(eligible_samples)

        grouped_days[split].add(row["utc_date"])

    datasets: dict[str, SplitDataset] = {}
    for name in _SPLITS:
        samples = tuple(grouped_samples[name])
        if not samples:
            if development and name == "test":
                datasets[name] = SplitDataset(
                    name="test", utc_days=(), sessions=(), samples=()
                )
                continue
            raise TrainingDatasetError(
                f"{name} split contains no adjacent-window sequence samples"
            )
        datasets[name] = SplitDataset(
            name=name,  # type: ignore[arg-type]
            utc_days=tuple(sorted(grouped_days[name])),
            sessions=tuple(grouped_sessions[name]),
            samples=samples,
            reviewed_window_count=reviewed_window_counts[name],
            excluded_review_window_count=excluded_window_counts[name],
            approved_event_count=approved_event_counts[name],
            unapproved_event_count=unapproved_event_counts[name],
            context_event_count=context_event_counts[name],
            quarantined_event_count=quarantined_event_counts[name],
        )

    return TrainingDatasetBundle(
        train=datasets["train"],
        validation=datasets["validation"],
        test=datasets["test"],
        plan_session_count=len(plan["sessions"]),
        excluded_session_count=excluded_count,
    )
