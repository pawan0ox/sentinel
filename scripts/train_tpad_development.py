#!/usr/bin/env python3
"""Run a bounded multi-epoch TPAD development experiment on reviewed sessions.

Uses deterministic, evenly spaced samples from the reviewed two-day development
dataset. The finalized dataset remains in memory; the trainer bounds additional
optimizer/autograd memory by processing one graph at a time. This is not a
final benchmark and does not read the test split.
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
    seed = 42
    torch.set_num_threads(2)
    # Seed before model construction so parameter initialization is reproducible.
    torch.manual_seed(seed)

    root = Path.home() / "sentinel-data/tpad"
    reviews = Path.home() / "sentinel-data/tpad-review-sidecar"
    sessions = [
        root / "20261207T054357Z-388ed375",
        root / "20261208T062426Z-c81d980c",
    ]

    for path in (*sessions, reviews):
        if not path.is_dir():
            raise FileNotFoundError(f"Required dataset path is missing: {path}")

    checkpoint = Path("artifacts/tpad/dev_multiepoch.pt")
    report_path = Path("artifacts/tpad/dev_multiepoch_metrics.json")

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

    from sentinel.tpad import node_binary_feature_mask

    binary_mask = torch.tensor(
        node_binary_feature_mask(node_names), dtype=torch.bool
    )

    # Fit numeric graph scales on the training split only.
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

    max_train_samples = 128
    max_validation_samples = 64
    config = TrainingConfig(
        seed=seed,
        device="cpu",
        epochs=10,
        batch_size=1,
        learning_rate=1e-3,
        weight_decay=1e-5,
        shuffle=True,
        deterministic=True,
        patience=3,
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
    print(f"Experiment cap: {max_train_samples} train + {max_validation_samples} validation samples")
    print("Optimizer batch size: 1 graph")
    print("Maximum epochs: 10 (early stopping patience: 3)")
    print("Device: CPU")
    print("\nStarting bounded multi-epoch development experiment...", flush=True)

    started = time.perf_counter()
    history = train_tpad_memory_safe(
        objective,
        dataset,
        config,
        max_train_samples=max_train_samples,
        max_validation_samples=max_validation_samples,
    )
    elapsed = time.perf_counter() - started

    report = {
        "status": "completed",
        "experiment_type": "bounded_multiepoch_development",
        "mode": dataset.mode,
        "train_samples_used": min(max_train_samples, len(dataset.train.samples)),
        "validation_samples_used": min(max_validation_samples, len(dataset.validation.samples)),
        "epochs_completed": len(history.epochs),
        "best_epoch": history.best_epoch,
        "best_validation_loss": history.best_validation_loss,
        "stopped_early": history.stopped_early,
        "device": history.device,
        "elapsed_seconds": elapsed,
        "epoch_metrics": [
            {
                "epoch": epoch.epoch,
                "train": dict(epoch.train),
                "validation": dict(epoch.validation),
            }
            for epoch in history.epochs
        ],
        "checkpoint": str(checkpoint),
        "test_split_used": False,
        "claims": (
            "Development experiment only. Two-day split, no held-out test split; "
            "not a generalization or detection-performance result."
        ),
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\nMULTI-EPOCH DEVELOPMENT RESULTS", flush=True)
    for epoch in history.epochs:
        print(
            f"Epoch {epoch.epoch}: "
            f"train={epoch.train['total']:.6f}, "
            f"validation={epoch.validation['total']:.6f}, "
            f"edge_time_val={epoch.validation['graph_edge_time']:.6f}, "
            f"relation_val={epoch.validation['graph_edge_relation']:.6f}, "
            f"confidence_val={epoch.validation['graph_edge_confidence']:.6f}, "
            f"temporal_val={epoch.validation['temporal_prediction']:.6f}",
            flush=True,
        )
    print("Best epoch:", history.best_epoch)
    print("Best validation loss:", history.best_validation_loss)
    print("Stopped early:", history.stopped_early)
    print("Training elapsed seconds:", round(elapsed, 2))
    print("Checkpoint:", checkpoint)
    print("Metrics report:", report_path)
    print("Peak RSS (KiB):", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    print("\nEXPERIMENT COMPLETED. This is not a final model evaluation.", flush=True)


if __name__ == "__main__":
    main()
