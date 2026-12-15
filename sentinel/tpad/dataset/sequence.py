"""Leakage-aware next-window sequence samples for TPAD.

Samples pair adjacent, stride-aligned windows from one loaded session. Pairs
never cross a UTC day boundary, and quiet/empty target windows are retained.
This module does not assign labels, splits, or training eligibility.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Literal

from .loader import LoadedSession
from ..features import TemporalWindowFeatures
from ..model_input import GraphModelInput


SplitName = Literal["train", "validation", "test"]


@dataclass(frozen=True, slots=True)
class TemporalSequenceSample:
    """One current-window to next-window prediction example."""

    session_name: str
    split: SplitName | None
    current_start: datetime
    current_end: datetime
    target_start: datetime
    target_end: datetime
    current_features: TemporalWindowFeatures
    target_features: TemporalWindowFeatures
    current_input: GraphModelInput
    target_input: GraphModelInput


@dataclass(frozen=True, slots=True)
class SequenceBuildReport:
    """Samples and explicit counts for pairs excluded at day boundaries."""

    session_name: str
    samples: tuple[TemporalSequenceSample, ...]
    skipped_utc_day_boundary: int

    @property
    def sample_count(self) -> int:
        return len(self.samples)


def build_sequence_samples(
    session: LoadedSession,
    *,
    stride_seconds: float = 10.0,
    split: SplitName | None = None,
) -> SequenceBuildReport:
    """Pair adjacent windows from exactly one session without crossing UTC days.

    A pair is eligible only when both windows have the configured stride
    between their starts, their feature/model-input timestamps agree, and the
    target window ends on the same UTC date as the current window. The latter
    prevents next-window targets from crossing a UTC-day split boundary.

    Empty windows are valid inputs and targets; they are not silently dropped.
    """
    if stride_seconds <= 0:
        raise ValueError("stride_seconds must be > 0")
    if split not in (None, "train", "validation", "test"):
        raise ValueError("split must be train, validation, test, or None")

    # The preparation plan assigns a whole session to the UTC date of its
    # capture start. A session spanning dates could therefore overlap a later
    # split day; fail closed rather than silently weakening day separation.
    if session.started_at.date() != session.ended_at.date():
        raise ValueError("session spans UTC dates and cannot be safely assigned by a day-based split")

    count = len(session.features)
    if len(session.model_inputs) != count:
        raise ValueError("loaded session features and model inputs must align")
    if session.windows and len(session.windows) != count:
        raise ValueError("retained graph windows, features, and model inputs must align")
    if count < 2:
        return SequenceBuildReport(session_name=session.session_name, samples=(),
                                   skipped_utc_day_boundary=0)

    expected_stride = timedelta(seconds=stride_seconds)
    samples: list[TemporalSequenceSample] = []
    skipped_day = 0

    for index in range(count - 1):
        current_features = session.features[index]
        target_features = session.features[index + 1]
        current_input = session.model_inputs[index]
        target_input = session.model_inputs[index + 1]
        current_start, current_end = current_features.start, current_features.end
        target_start, target_end = target_features.start, target_features.end

        # Use each window's end timestamp as its chronological day anchor.
        if current_end.date() != target_end.date():
            skipped_day += 1
            continue

        if target_start - current_start != expected_stride:
            raise ValueError(
                f"windows {index} and {index + 1} are not separated by "
                f"the configured {stride_seconds:g}s stride"
            )
        for label, item, start, end in (
            ("current model input", current_input, current_start, current_end),
            ("target model input", target_input, target_start, target_end),
        ):
            if item.start != start or item.end != end:
                raise ValueError(f"{label} timestamps do not match their feature window")

        # The target graph is not an input to next-window feature prediction.
        # For a quiet target window, expose an empty graph rather than carrying
        # forward historical/context nodes as if they were new target activity.
        if target_features.system.as_dict()["event_count"] == 0:
            target_input = replace(
                target_input,
                node_keys=(),
                node_features=(),
                edge_index=(),
                edge_features=(),
                process_node_indices=MappingProxyType({}),
                edge_target_mask=(),
                node_target_mask=(),
            )

        samples.append(TemporalSequenceSample(
            session_name=session.session_name,
            split=split,
            current_start=current_start,
            current_end=current_end,
            target_start=target_start,
            target_end=target_end,
            current_features=current_features,
            target_features=target_features,
            current_input=current_input,
            target_input=target_input,
        ))

    return SequenceBuildReport(
        session_name=session.session_name,
        samples=tuple(samples),
        skipped_utc_day_boundary=skipped_day,
    )
