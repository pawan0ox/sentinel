"""Tests for the standalone labelled TPAD activity generator."""
import json
import socket

import pytest

from sentinel.tpad.dataset.benign_activity import (
    BenignActivityGenerator,
    PROFILE_INTERVALS,
    PROFILE_LABELS,
    SCENARIOS,
)
from sentinel.schema import EventType
from sentinel.synthetic_ingress import SyntheticIngressServer


def test_file_lifecycle_is_scoped_to_generator_workspace(tmp_path):
    workspace = tmp_path / "benign-generator"
    generator = BenignActivityGenerator(workspace=workspace, log_dir=tmp_path / "logs", seed=7)

    generator._file_create()
    created = next(iter(generator._owned_files))
    generator._file_modify()
    generator._file_rename()
    renamed = next(iter(generator._owned_files))
    assert renamed != created
    assert renamed.exists()
    generator._file_delete()

    assert not generator._owned_files
    assert not renamed.exists()
    assert generator.counts == {
        "file_created": 1, "file_modified": 1, "file_renamed": 1, "file_deleted": 1,
    }


def test_log_directory_is_separate_from_workspace(tmp_path):
    workspace = tmp_path / "benign-generator"
    log_dir = tmp_path / "logs"
    generator = BenignActivityGenerator(workspace=workspace, log_dir=log_dir)
    generator._file_create()
    generator._file_delete()
    assert generator.workspace == workspace.resolve()
    assert generator.log_dir == log_dir.resolve()
    assert generator.workspace != generator.log_dir


def test_workspace_must_not_be_home_or_filesystem_root():
    with pytest.raises(ValueError, match="dedicated subdirectory"):
        BenignActivityGenerator(workspace="/")


def test_log_directory_must_be_separate_from_watched_workspace(tmp_path):
    workspace = tmp_path / "benign-generator"
    with pytest.raises(ValueError, match="separate directories"):
        BenignActivityGenerator(workspace=workspace, log_dir=workspace / "logs")


def test_profiles_have_distinct_cadences():
    assert PROFILE_INTERVALS["validation"][1] < PROFILE_INTERVALS["background"][0]


@pytest.mark.parametrize(
    ("profile", "category", "partition"),
    [
        ("background", "acceptable", "benign_candidate_pending_review"),
        ("low_suspicion", "low_suspicion", "evaluation_only"),
        ("medium_suspicion", "medium_suspicion", "evaluation_only"),
        ("high_suspicion", "high_suspicion", "evaluation_only"),
    ],
)
def test_profiles_have_explicit_risk_and_training_labels(profile, category, partition):
    assert PROFILE_LABELS[profile] == (category, partition)
    assert SCENARIOS[profile]
    assert all(scenario.startswith(category.split("_")[0]) for scenario in SCENARIOS[profile])


def test_same_seed_reproduces_scenario_selection(tmp_path):
    first = BenignActivityGenerator(workspace=tmp_path / "w1", log_dir=tmp_path / "l1",
                                     profile="medium_suspicion", seed=99)
    second = BenignActivityGenerator(workspace=tmp_path / "w2", log_dir=tmp_path / "l2",
                                      profile="medium_suspicion", seed=99)
    assert [first.rng.choice(SCENARIOS[first.profile]) for _ in range(10)] == [
        second.rng.choice(SCENARIOS[second.profile]) for _ in range(10)
    ]


def test_generated_files_and_decoys_are_scoped_to_workspace(tmp_path):
    workspace = tmp_path / "lab"
    generator = BenignActivityGenerator(workspace=workspace, log_dir=tmp_path / "logs",
                                        profile="high_suspicion", seed=1)
    generator._file_create(suffix=".service.txt", content="SIMULATION ONLY")
    path = next(iter(generator._owned_files))
    assert path.parent == workspace.resolve()
    assert "SIMULATION ONLY" in path.read_text()
    assert not (tmp_path / "outside.service").exists()


def test_label_manifest_keeps_suspicious_data_out_of_benign_training(tmp_path):
    generator = BenignActivityGenerator(workspace=tmp_path / "lab", log_dir=tmp_path / "logs",
                                        profile="high_suspicion", seed=42)
    label = generator._label_manifest("start", "planned-end")
    assert label["risk_category"] == "high_suspicion"
    assert label["training_partition"] == "evaluation_only"
    assert label["training_eligible"] is False
    assert label["review_status"] == "unreviewed"
    assert label["scenario_ids"] == list(SCENARIOS["high_suspicion"])


@pytest.mark.parametrize("profile", ["background", "low_suspicion", "medium_suspicion", "high_suspicion"])
def test_every_declared_scenario_has_a_specific_operation(tmp_path, profile):
    generator = BenignActivityGenerator(
        workspace=tmp_path / "lab", log_dir=tmp_path / "logs",
        profile=profile, seed=123,
    )
    for scenario_id in SCENARIOS[profile]:
        operation = generator._scenario_operation(scenario_id)
        assert callable(operation)



def test_generator_sends_synthetic_events_through_live_ingress(tmp_path):
    socket_path = tmp_path / "sentinel.sock"
    received = []
    server = SyntheticIngressServer(socket_path, lambda event: received.append(event) is None)
    server.start()
    generator = BenignActivityGenerator(
        workspace=tmp_path / "workspace", log_dir=tmp_path / "logs",
        profile="low_suspicion", seed=7, synthetic_socket=socket_path,
    )
    generator._current_scenario = "low.unusual_file_churn"
    try:
        generator._emit_synthetic_action("file_created", {"path": str(generator.workspace / "lab.txt")})
    finally:
        server.stop()

    assert [event.event_type for event in received] == [
        EventType.PROCESS_OBSERVED, EventType.FILE_CREATED,
    ]
    assert all(event.source == "synthetic_ingress" for event in received)
    assert all(event.metadata["synthetic"] is True for event in received)
    assert all(
        event.metadata["synthetic_provenance"]["scenario_id"] == "low.unusual_file_churn"
        for event in received
    )
    assert generator.synthetic_events_sent == 2
    assert generator.synthetic_events_failed == 0



def test_non_validation_profile_runs_every_scenario_before_random_repeats(tmp_path, monkeypatch):
    generator = BenignActivityGenerator(
        workspace=tmp_path / "workspace", log_dir=tmp_path / "logs",
        profile="low_suspicion", seed=17,
    )
    executed = []
    monkeypatch.setattr(generator, "_scenario_operation", lambda scenario_id: lambda: None)
    def record_scenario(scenario_id, operation):
        executed.append(scenario_id)
        operation()
        if len(executed) == len(SCENARIOS["low_suspicion"]):
            generator.stop()

    monkeypatch.setattr(generator, "_run_scenario", record_scenario)
    generator.run(10)
    assert executed[:len(SCENARIOS["low_suspicion"])] == list(SCENARIOS["low_suspicion"])
