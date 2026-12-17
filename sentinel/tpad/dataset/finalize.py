"""Finalize a reviewed TPAD dataset for a selected training mode.

This module assembles, normalizes, and validates data only. It never starts
optimization, writes checkpoints, changes raw sessions, or changes reviews.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .normalization import NormalizedDatasetBundle, normalize_training_dataset
from .orchestration import TrainingDatasetBundle, build_training_dataset


@dataclass(frozen=True, slots=True)
class FinalizedTrainingDataset:
    raw: TrainingDatasetBundle
    normalized: NormalizedDatasetBundle
    report: Mapping[str, Any]


def _split_report(split) -> dict[str, Any]:
    window_count = sum(len(session.features) for session in split.sessions)
    node_count = sum(len(sample.current_input.node_keys) for sample in split.samples)
    edge_count = sum(len(sample.current_input.edge_features) for sample in split.samples)
    attributed = sum(
        int(vector.as_dict()["aggregate_count"])
        for session in split.sessions for feature in session.features
        for vector in feature.processes.values()
    )
    approved_aggregates = sum(
        int(feature.system.as_dict()["aggregate_count"])
        for session in split.sessions for feature in session.features
    )
    return {
        "sessions": split.session_count,
        "sequence_samples": split.sample_count,
        "windows": window_count,
        "approved_event_aggregates": approved_aggregates,
        "process_attributed_aggregates": attributed,
        "graph_nodes_in_current_samples": node_count,
        "graph_edges_in_current_samples": edge_count,
        "approved_events": split.approved_event_count,
        "context_events": split.context_event_count,
        "quarantined_events": split.quarantined_event_count,
        "unapproved_events": split.unapproved_event_count,
    }


def finalize_training_dataset(
    plan: Mapping[str, Any],
    *,
    review_sidecar_dir: str | Path,
    mode: str = "system",
    window_seconds: int = 60,
    stride_seconds: int = 10,
    max_events: int = 2_000_000,
    max_windows: int = 100_000,
) -> FinalizedTrainingDataset:
    """Build and validate a normalized dataset without training a model.

    System mode supports approved events without reliable process attribution.
    Process mode requires actual process feature vectors. A two-day development
    plan is allowed but explicitly reported as lacking a held-out test set.
    """
    if mode not in {"system", "process"}:
        raise ValueError("mode must be system or process")

    raw = build_training_dataset(
        plan, review_sidecar_dir=review_sidecar_dir,
        window_seconds=window_seconds, stride_seconds=stride_seconds,
        max_events=max_events, max_windows=max_windows,
        retain_graph_windows=False,
    )
    if not raw.train.samples:
        raise ValueError("finalization requires at least one training sequence sample")
    if not raw.validation.samples:
        raise ValueError("finalization requires at least one validation sequence sample")

    normalized = normalize_training_dataset(raw, mode=mode)
    schemas = {
        (sample.current_input.node_feature_names, sample.current_input.edge_feature_names)
        for split in (raw.train, raw.validation, raw.test)
        for sample in split.samples
    }
    if len(schemas) > 1:
        raise ValueError("graph feature schema differs across dataset samples")

    train_nodes = sum(len(sample.current_input.node_keys) for sample in raw.train.samples)
    validation_nodes = sum(len(sample.current_input.node_keys) for sample in raw.validation.samples)
    if train_nodes == 0 or validation_nodes == 0:
        raise ValueError(
            "system-level graph context is empty in train or validation; check process-context replay"
        )

    warnings = []
    if not raw.test.samples:
        warnings.append(
            "No held-out test samples: development-only; do not report final generalization metrics."
        )
    if mode == "system":
        warnings.append("System-level mode intentionally omits process-specific forecasts.")

    report = {
        "status": "finalized_for_training",
        "training_started": False,
        "mode": mode,
        "window_seconds": window_seconds,
        "stride_seconds": stride_seconds,
        "normalizer_state": normalized.normalizer_state(),
        "splits": {
            "train": _split_report(raw.train),
            "validation": _split_report(raw.validation),
            "test": _split_report(raw.test),
        },
        "warnings": warnings,
        "safety": {
            "raw_sessions_modified": False,
            "review_sidecars_modified": False,
            "automatic_approval": False,
            "only_explicitly_approved_events_are_targets": True,
            "context_events_are_not_targets": True,
            "quarantined_events_excluded": True,
            "normalizers_fit_on_train_only": True,
            "test_split_used_for_fitting": False,
            "model_training_started": False,
        },
    }
    return FinalizedTrainingDataset(raw=raw, normalized=normalized, report=report)
