#!/usr/bin/env python3
"""Report TPAD relation, confidence, and edge-time target distributions.

Rebuilds the same explicitly reviewed two-day system-mode development dataset
used by scripts/train_tpad_development.py. Counts are edge occurrences across
overlapping windows, not unique underlying events. Historical context edges
are counted separately and are never included as reconstruction targets.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from sentinel.tpad.dataset.prepare import prepare_dataset
from sentinel.tpad.dataset.finalize import finalize_training_dataset
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS

ROOT = Path.home() / "sentinel-data/tpad"
REVIEWS = Path.home() / "sentinel-data/tpad-review-sidecar"
SESSIONS = [
    ROOT / "20261207T054357Z-388ed375",
    ROOT / "20261208T062426Z-c81d980c",
]
WINDOW_SECONDS = 60
STRIDE_SECONDS = 10


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def summarize_offsets(values: list[float]) -> dict[str, float | None]:
    return {
        "min": min(values) if values else None,
        "p50": percentile(values, 0.50),
        "p90": percentile(values, 0.90),
        "p99": percentile(values, 0.99),
        "max": max(values) if values else None,
        "mean": sum(values) / len(values) if values else None,
    }


def analyze_split(split: Any) -> dict[str, Any]:
    relation_counts: Counter[str] = Counter()
    confidence_counts: Counter[str] = Counter()
    valid_offsets: list[float] = []
    historical_context_edges = 0
    current_target_edges = 0
    empty_target_windows = 0
    total_windows = 0

    for sample in split.samples:
        graph = sample.current_input
        total_windows += 1
        try:
            time_index = graph.edge_feature_names.index("edge_time_offset_seconds")
            relation_indices = [
                graph.edge_feature_names.index(f"relation__{name}")
                for name in EDGE_RELATIONS
            ]
            confidence_indices = [
                graph.edge_feature_names.index(f"confidence__{name}")
                for name in CONFIDENCES
            ]
        except ValueError as exc:
            raise RuntimeError(
                f"Unexpected edge feature schema in {split.name} split: {exc}"
            ) from exc

        window_duration = (graph.end - graph.start).total_seconds()
        if window_duration <= 0:
            raise RuntimeError("Encountered a graph window with non-positive duration")

        window_targets = 0
        for row in graph.edge_features:
            offset = float(row[time_index])
            if offset < 0.0:
                historical_context_edges += 1
                continue
            if offset >= window_duration:
                # Future/out-of-window rows are not valid targets either.
                continue

            relation_values = [float(row[index]) for index in relation_indices]
            confidence_values = [float(row[index]) for index in confidence_indices]
            if not relation_values or max(relation_values) <= 0.0:
                raise RuntimeError("Current-window edge has no active relation indicator")
            if not confidence_values or max(confidence_values) <= 0.0:
                raise RuntimeError("Current-window edge has no active confidence indicator")

            relation_counts[EDGE_RELATIONS[relation_values.index(max(relation_values))]] += 1
            confidence_counts[CONFIDENCES[confidence_values.index(max(confidence_values))]] += 1
            valid_offsets.append(offset)
            current_target_edges += 1
            window_targets += 1

        if window_targets == 0:
            empty_target_windows += 1

    def distribution(counts: Counter[str], labels: tuple[str, ...]) -> dict[str, Any]:
        total = sum(counts.values())
        return {
            label: {
                "count": counts.get(label, 0),
                "percentage": (100.0 * counts.get(label, 0) / total) if total else 0.0,
            }
            for label in labels
        }

    relation_total = sum(relation_counts.values())
    confidence_total = sum(confidence_counts.values())
    if relation_total != current_target_edges or confidence_total != current_target_edges:
        raise RuntimeError("Relation/confidence target totals do not match current-window edges")

    return {
        "window_count": total_windows,
        "current_window_reconstruction_edge_occurrences": current_target_edges,
        "historical_context_edge_occurrences_excluded_from_targets": historical_context_edges,
        "empty_target_window_count": empty_target_windows,
        "relation_target_count": relation_total,
        "confidence_target_count": confidence_total,
        "relation_distribution": distribution(relation_counts, EDGE_RELATIONS),
        "confidence_distribution": distribution(confidence_counts, CONFIDENCES),
        "valid_edge_time_offset_seconds": summarize_offsets(valid_offsets),
    }


def print_distribution(title: str, distribution: dict[str, Any]) -> None:
    print(f"\n{title}")
    print(f"{'Class':<24} {'Count':>12} {'Percent':>12}")
    print("-" * 50)
    for name, values in distribution.items():
        print(f"{name:<24} {values['count']:>12,} {values['percentage']:>11.3f}%")


def main() -> None:
    for path in (*SESSIONS, REVIEWS):
        if not path.is_dir():
            raise FileNotFoundError(f"Required reviewed dataset path is missing: {path}")

    print("Preparing the same reviewed two-day system-mode dataset...")
    plan = prepare_dataset(
        SESSIONS,
        review_directory=REVIEWS,
        development_two_day=True,
    )
    finalized = finalize_training_dataset(
        plan,
        review_sidecar_dir=REVIEWS,
        mode="system",
        window_seconds=WINDOW_SECONDS,
        stride_seconds=STRIDE_SECONDS,
    )
    dataset = finalized.normalized

    results = {
        "status": "completed",
        "diagnostic": "tpad_relation_confidence_distribution",
        "mode": dataset.mode,
        "window_seconds": WINDOW_SECONDS,
        "stride_seconds": STRIDE_SECONDS,
        "counting_unit": (
            "edge occurrences across overlapping temporal windows; not unique events"
        ),
        "target_definition": (
            "Only edges with 0 <= edge_time_offset_seconds < window duration "
            "are reconstruction targets. Historical context edges remain graph "
            "encoder inputs but are excluded from relation/confidence/time targets."
        ),
        "train": analyze_split(dataset.train),
        "validation": analyze_split(dataset.validation),
        "test": analyze_split(dataset.test),
        "test_split_used_for_model_selection": False,
    }

    print("\nTPAD RELATION / CONFIDENCE DISTRIBUTION DIAGNOSTICS")
    print("Mode:", results["mode"])
    print("Counting unit:", results["counting_unit"])
    for split_name in ("train", "validation"):
        split_result = results[split_name]
        print(f"\n=== {split_name.upper()} ===")
        print("Windows:", split_result["window_count"])
        print("Current-window target edge occurrences:",
              f"{split_result['current_window_reconstruction_edge_occurrences']:,}")
        print("Historical context edges excluded from targets:",
              f"{split_result['historical_context_edge_occurrences_excluded_from_targets']:,}")
        print("Windows with no current-window edge targets:",
              split_result["empty_target_window_count"])
        print_distribution("Relation targets", split_result["relation_distribution"])
        print_distribution("Confidence targets", split_result["confidence_distribution"])
        print("Valid edge-time offsets (seconds):",
              json.dumps(split_result["valid_edge_time_offset_seconds"], sort_keys=True))

    output = Path("artifacts/tpad/dev_distribution_diagnostics.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("\nJSON report:", output)
    print("Diagnostics completed. Counts are window-level occurrences, not unique events.")


if __name__ == "__main__":
    main()
