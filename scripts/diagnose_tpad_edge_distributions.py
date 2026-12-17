#!/usr/bin/env python3
"""Report TPAD edge distributions for current targets and historical context.

Counts are edge occurrences across overlapping windows, not unique events.
Historical context edges remain encoder inputs but are excluded from current
window relation/confidence/time reconstruction targets.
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


def class_name(row: tuple[float, ...], indices: list[int],
               labels: tuple[str, ...], description: str) -> str:
    values = [float(row[index]) for index in indices]
    if not values or max(values) <= 0.0:
        raise RuntimeError(f"Edge has no active {description} indicator")
    if sum(value > 0.0 for value in values) != 1:
        raise RuntimeError(f"Edge has multiple active {description} indicators")
    return labels[values.index(max(values))]


def distribution(counts: Counter[str], labels: tuple[str, ...]) -> dict[str, Any]:
    total = sum(counts.values())
    return {
        label: {
            "count": counts.get(label, 0),
            "percentage": (100.0 * counts.get(label, 0) / total) if total else 0.0,
        }
        for label in labels
    }


def analyze_split(split: Any) -> dict[str, Any]:
    target_relations: Counter[str] = Counter()
    target_confidences: Counter[str] = Counter()
    historical_relations: Counter[str] = Counter()
    historical_confidences: Counter[str] = Counter()
    all_relations: Counter[str] = Counter()
    all_confidences: Counter[str] = Counter()
    valid_offsets: list[float] = []
    historical_context_edges = 0
    current_target_edges = 0
    future_or_out_of_window_edges = 0
    current_context_only_edges = 0
    current_context_only_relations: Counter[str] = Counter()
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
        explicit_target_mask = graph.edge_target_mask
        if explicit_target_mask is not None and len(explicit_target_mask) != len(graph.edge_features):
            raise RuntimeError("Edge target mask does not align with graph edge features")
        if window_duration <= 0:
            raise RuntimeError("Encountered a graph window with non-positive duration")

        window_targets = 0
        for edge_index, row in enumerate(graph.edge_features):
            offset = float(row[time_index])
            relation = class_name(row, relation_indices, EDGE_RELATIONS, "relation")
            confidence = class_name(row, confidence_indices, CONFIDENCES, "confidence")
            all_relations[relation] += 1
            all_confidences[confidence] += 1

            if offset < 0.0:
                historical_context_edges += 1
                historical_relations[relation] += 1
                historical_confidences[confidence] += 1
                continue
            if offset >= window_duration:
                future_or_out_of_window_edges += 1
                continue

            # Missing review metadata must never imply benign approval.
            # Match the production objective's fail-closed supervision policy.
            is_target = (
                explicit_target_mask[edge_index]
                if explicit_target_mask is not None else False
            )
            if not is_target:
                current_context_only_edges += 1
                current_context_only_relations[relation] += 1
                continue
            target_relations[relation] += 1
            target_confidences[confidence] += 1
            valid_offsets.append(offset)
            current_target_edges += 1
            window_targets += 1

        if window_targets == 0:
            empty_target_windows += 1

    if sum(target_relations.values()) != current_target_edges:
        raise RuntimeError("Relation target total does not match current-window edge count")
    if sum(target_confidences.values()) != current_target_edges:
        raise RuntimeError("Confidence target total does not match current-window edge count")
    if sum(historical_relations.values()) != historical_context_edges:
        raise RuntimeError("Historical relation total does not match historical edge count")
    if sum(historical_confidences.values()) != historical_context_edges:
        raise RuntimeError("Historical confidence total does not match historical edge count")

    return {
        "window_count": total_windows,
        "all_graph_edge_occurrences": sum(all_relations.values()),
        "current_window_reconstruction_edge_occurrences": current_target_edges,
        "historical_context_edge_occurrences_excluded_from_targets": historical_context_edges,
        "future_or_out_of_window_edge_occurrences": future_or_out_of_window_edges,
        "current_window_context_only_edge_occurrences_excluded_from_targets": current_context_only_edges,
        "current_window_context_only_relation_distribution": distribution(current_context_only_relations, EDGE_RELATIONS),
        "empty_target_window_count": empty_target_windows,
        "all_graph_relation_distribution": distribution(all_relations, EDGE_RELATIONS),
        "all_graph_confidence_distribution": distribution(all_confidences, CONFIDENCES),
        "historical_context_relation_distribution": distribution(historical_relations, EDGE_RELATIONS),
        "historical_context_confidence_distribution": distribution(historical_confidences, CONFIDENCES),
        "relation_target_distribution": distribution(target_relations, EDGE_RELATIONS),
        "confidence_target_distribution": distribution(target_confidences, CONFIDENCES),
        "valid_edge_time_offset_seconds": summarize_offsets(valid_offsets),
    }


def print_distribution(title: str, values: dict[str, Any]) -> None:
    print(f"\n{title}")
    print(f"{'Class':<24} {'Count':>12} {'Percent':>12}")
    print("-" * 50)
    for name, item in values.items():
        print(f"{name:<24} {item['count']:>12,} {item['percentage']:>11.3f}%")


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
        "diagnostic": "tpad_relation_confidence_distribution_v3",
        "mode": dataset.mode,
        "window_seconds": WINDOW_SECONDS,
        "stride_seconds": STRIDE_SECONDS,
        "counting_unit": "edge occurrences across overlapping windows; not unique events",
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

    print("\nTPAD EDGE DISTRIBUTION DIAGNOSTICS (TARGETS VS CONTEXT)")
    print("Mode:", dataset.mode)
    for split_name in ("train", "validation"):
        item = results[split_name]
        print(f"\n=== {split_name.upper()} ===")
        print("Windows:", item["window_count"])
        print("All graph edge occurrences:", f"{item['all_graph_edge_occurrences']:,}")
        print("Current-window target edges:",
              f"{item['current_window_reconstruction_edge_occurrences']:,}")
        print("Historical context edges:",
              f"{item['historical_context_edge_occurrences_excluded_from_targets']:,}")
        print("Future/out-of-window edges:", item["future_or_out_of_window_edge_occurrences"])
        print("Current-window context-only edges:", item["current_window_context_only_edge_occurrences_excluded_from_targets"])
        print("Windows without current-window targets:", item["empty_target_window_count"])
        print_distribution("All graph relation distribution", item["all_graph_relation_distribution"])
        print_distribution("Historical context relation distribution", item["historical_context_relation_distribution"])
        print_distribution("Current-window context-only relation distribution", item["current_window_context_only_relation_distribution"])
        print_distribution("Approved current-window relation target distribution", item["relation_target_distribution"])
        print_distribution("All graph confidence distribution", item["all_graph_confidence_distribution"])
        print_distribution("Historical context confidence distribution", item["historical_context_confidence_distribution"])
        print_distribution("Current-window confidence target distribution", item["confidence_target_distribution"])
        print("Valid target edge-time offsets (seconds):",
              json.dumps(item["valid_edge_time_offset_seconds"], sort_keys=True))

    output = Path("artifacts/tpad/dev_distribution_diagnostics_v3.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("\nJSON report:", output)
    print("Diagnostics completed. Counts are window-level occurrences, not unique events.")


if __name__ == "__main__":
    main()
