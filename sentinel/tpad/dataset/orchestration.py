"""Build split-safe TPAD training datasets without fitting or training models.

This orchestration layer consumes a human-reviewed preparation plan, loads only
approved sessions assigned to chronological splits, and builds temporal
sequence samples. It deliberately does not fit normalizers or instantiate a
model, optimizer, or training loop.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Mapping

from .loader import LoadedSession, load_session
from .sequence import SplitName, TemporalSequenceSample, build_sequence_samples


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


def _validate_plan(plan: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int]:
    if plan.get("training_ready") is not True:
        raise TrainingDatasetError(
            "preparation plan is not training-ready; require approved benign sessions "
            "across non-empty train/validation/test UTC-day splits"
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
        if not isinstance(review, Mapping) or review.get("decision") != "approved_benign":
            raise TrainingDatasetError(f"session {name} lacks an approved-benign review")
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

    for name in _SPLITS:
        if not split_days[name]:
            raise TrainingDatasetError(f"preparation plan has no approved UTC days in {name}")

    return eligible, excluded


def build_training_dataset(
    plan: Mapping[str, Any],
    *,
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
) -> TrainingDatasetBundle:
    """Load the exact sessions in a ready plan and assemble split-safe samples.

    No session is discovered implicitly: only explicit plan rows are used.
    Raw sessions are read-only. This function does not fit feature normalizers,
    construct model objects, or execute training.
    """
    if not isinstance(plan, Mapping):
        raise TypeError("plan must be a mapping")
    eligible_rows, excluded_count = _validate_plan(plan)

    grouped_sessions: dict[str, list[LoadedSession]] = {name: [] for name in _SPLITS}
    grouped_samples: dict[str, list[TemporalSequenceSample]] = {name: [] for name in _SPLITS}
    grouped_days: dict[str, set[str]] = {name: set() for name in _SPLITS}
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

        loaded = load_session(
            session_path,
            window_seconds=window_seconds,
            stride_seconds=stride_seconds,
            max_events=max_events,
            max_windows=max_windows,
            require_complete_quality=True,
        )
        if loaded.started_at.date().isoformat() != row["utc_date"]:
            raise TrainingDatasetError(
                f"session {name} manifest UTC start date does not match its plan"
            )
        if loaded.started_at.date() != loaded.ended_at.date():
            raise TrainingDatasetError(
                f"session {name} spans UTC dates and cannot be assigned safely"
            )

        sequence_report = build_sequence_samples(
            loaded, stride_seconds=float(stride_seconds), split=split
        )
        grouped_sessions[split].append(loaded)
        grouped_samples[split].extend(sequence_report.samples)
        grouped_days[split].add(row["utc_date"])

    datasets: dict[str, SplitDataset] = {}
    for name in _SPLITS:
        samples = tuple(grouped_samples[name])
        if not samples:
            raise TrainingDatasetError(
                f"{name} split contains no adjacent-window sequence samples"
            )
        datasets[name] = SplitDataset(
            name=name,  # type: ignore[arg-type]
            utc_days=tuple(sorted(grouped_days[name])),
            sessions=tuple(grouped_sessions[name]),
            samples=samples,
        )

    return TrainingDatasetBundle(
        train=datasets["train"],
        validation=datasets["validation"],
        test=datasets["test"],
        plan_session_count=len(plan["sessions"]),
        excluded_session_count=excluded_count,
    )
