#!/usr/bin/env python3
"""Run a bounded one-epoch TPAD development experiment on reviewed sessions.

This is deliberately a small development experiment, not a final benchmark.
It uses 32 evenly spaced training samples and 32 validation samples, CPU,
batch_size=1, and never reads the test split.
"""
from __future__ import annotations

import json
import resource
import time
from pathlib import Path

import torch

from sentinel.tpad.memory_training import train_tpad_memory_safe
from sentinel.tpad.dataset.prepare import prepare_dataset
from sentinel.tpad.dataset.finalize import finalize_training_dataset
from sentinel.tpad.decoder import (
    EdgeAttributeDecoder,
    EdgeRelationDecoder,
    NodeFeatureDecoder,
)
from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS
from sentinel.tpad.objective import CombinedTPADObjective
from sentinel.tpad.temporal import TemporalFeaturePredictor
from sentinel.tpad.training import TrainingConfig


def main() -> None:
    torch.set_num_threads(2)

    root = Path.home() / "sentinel-data/tpad"
    reviews = Path.home() / "sentinel-data/tpad-review-sidecar"
    sessions = [
        root / "20261207T054357Z-388ed375",
        root / "20261208T062426Z-c81d980c",
    ]

    for path in (*sessions, reviews):
        if not path.is_dir():
            raise FileNotFoundError(f"Required dataset path is missing: {path}")

    checkpoint = Path("artifacts/tpad/dev_one_epoch.pt")
    report_path = Path("artifacts/tpad/dev_one_epoch_metrics.json")

    print("Preparing explicitly reviewed two-day development dataset...", flush=True)
    plan = prepare_dataset(
        sessions,
        review_directory=reviews,
        development_two_day=True,
    )
    finalized = finalize_training_dataset(
        plan,
        review_sidecar_dir=reviews,
        mode="system",
        window_seconds=60,
        stride_seconds=10,
    )
    dataset = finalized.normalized

    if not dataset.train.samples or not dataset.validation.samples:
        raise RuntimeError("Training and validation splits must both be non-empty")

    first = dataset.train.samples[0]
    graph = first.current_input
    node_names = graph.node_feature_names
    node_dim = len(node_names)
    edge_dim = len(graph.edge_feature_names)
    system_dim = len(first.current_features.system.names)

    # Only node-kind one-hot columns are binary. All count/measurement
    # columns, including edge-confidence counts, use numeric reconstruction.
    from sentinel.tpad import node_binary_feature_mask

    binary_mask = torch.tensor(
        node_binary_feature_mask(node_names), dtype=torch.bool
    )

    # Fit graph numeric scales on training split only.
    count = 0
    sums = [0.0] * node_dim
    sums_sq = [0.0] * node_dim
    for sample in dataset.train.samples:
        for row in sample.current_input.node_features:
            count += 1
            for column, value in enumerate(row):
                if not binary_mask[column]:
                    sums[column] += value
                    sums_sq[column] += value * value

    if count == 0:
        raise RuntimeError("No training graph nodes available for scale fitting")

    scales = []
    for column in range(node_dim):
        if binary_mask[column]:
            scales.append(1.0)
        else:
            mean = sums[column] / count
            variance = max(0.0, sums_sq[column] / count - mean * mean)
            std = variance ** 0.5
            scales.append(std if std > 1e-8 else 1.0)
    node_scales = torch.tensor(scales, dtype=torch.float32)

    latent_dim = 32
    hidden_dim = 64
    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=node_dim,
        edge_input_dim=edge_dim,
        hidden_dim=hidden_dim,
        output_dim=latent_dim,
        dropout=0.1,
    )
    objective = CombinedTPADObjective(
        encoder=encoder,
        node_decoder=NodeFeatureDecoder(
            latent_dim, node_dim, hidden_dim=hidden_dim
        ),
        relation_decoder=EdgeRelationDecoder(
            latent_dim, len(EDGE_RELATIONS), hidden_dim=hidden_dim
        ),
        edge_attribute_decoder=EdgeAttributeDecoder(
            latent_dim, len(CONFIDENCES), hidden_dim=hidden_dim
        ),
        temporal_predictor=TemporalFeaturePredictor(
            latent_dim=latent_dim,
            system_feature_dim=system_dim,
            process_feature_dim=1,
            hidden_dim=hidden_dim,
            dropout=0.1,
        ),
        node_binary_mask=binary_mask,
        node_numeric_scale=node_scales,
        edge_time_scale_seconds=60.0,
    )

    config = TrainingConfig(
        seed=42,
        device="cpu",
        epochs=1,
        batch_size=1,
        learning_rate=1e-3,
        weight_decay=1e-5,
        shuffle=True,
        deterministic=True,
        patience=1,
        checkpoint_path=checkpoint,
    )

    print("\nDATASET", flush=True)
    print("Mode:", dataset.mode)
    print("Train split samples available:", len(dataset.train.samples))
    print("Validation split samples available:", len(dataset.validation.samples))
    print("Test split samples:", len(dataset.test.samples))
    print("Graph schema:", node_dim, "node /", edge_dim, "edge")
    print("System feature dimensions:", system_dim)
    print("Model parameters:", sum(p.numel() for p in objective.parameters()))
    print("Experiment cap: 32 train + 32 validation samples")
    print("Optimizer batch size: 1 graph")
    print("Epochs: 1")
    print("Device: CPU")
    print("\nStarting bounded one-epoch experiment...", flush=True)

    started = time.perf_counter()
    history = train_tpad_memory_safe(
        objective,
        dataset,
        config,
        max_train_samples=32,
        max_validation_samples=32,
    )
    elapsed = time.perf_counter() - started

    epoch = history.epochs[0]
    report = {
        "status": "completed",
        "experiment_type": "bounded_one_epoch_development",
        "mode": dataset.mode,
        "train_samples_used": 32 if len(dataset.train.samples) >= 32 else len(dataset.train.samples),
        "validation_samples_used": 32 if len(dataset.validation.samples) >= 32 else len(dataset.validation.samples),
        "epochs_completed": len(history.epochs),
        "device": history.device,
        "elapsed_seconds": elapsed,
        "best_epoch": history.best_epoch,
        "best_validation_loss": history.best_validation_loss,
        "train_metrics": dict(epoch.train),
        "validation_metrics": dict(epoch.validation),
        "checkpoint": str(checkpoint),
        "test_split_used": False,
        "claims": "Development smoke experiment only; not a generalization or detection-performance result.",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\nONE-EPOCH EXPERIMENT RESULTS", flush=True)
    print("Training metrics:", dict(epoch.train))
    print("Validation metrics:", dict(epoch.validation))
    print("Best validation loss:", history.best_validation_loss)
    print("Elapsed seconds:", round(elapsed, 2))
    print("Checkpoint:", checkpoint)
    print("Metrics report:", report_path)
    print("Peak RSS (KiB):", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    print("\nEXPERIMENT COMPLETED. This is not a final model evaluation.", flush=True)


if __name__ == "__main__":
    main()
