import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.loader import load_session
from sentinel.tpad.dataset.sequence import build_sequence_samples


START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def make_event(event_type, seconds, **kwargs):
    return SecurityEvent(
        event_type=event_type,
        timestamp=START + timedelta(seconds=seconds),
        source="sequence-test",
        **kwargs,
    )


def write_session(tmp_path, events, *, duration=130, quality="complete"):
    session = tmp_path / "sequence-session"
    session.mkdir()
    manifest = {
        "schema_version": 1,
        "format": "sentinel-security-event-jsonl-v1",
        "review_status": "unreviewed",
        "started_at": START.isoformat(),
        "ended_at": (START + timedelta(seconds=duration)).isoformat(),
        "quality": quality,
    }
    (session / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with (session / "events.jsonl").open("w", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event.model_dump(mode="json")) + "\\n")
    return session


def sample_events():
    return [
        make_event(
            EventType.PROCESS_CREATED, 1, pid=100, ppid=1, uid=1000,
            process_name="worker", target="/usr/bin/worker",
            metadata={
                "starttime": 1000, "euid": 1000, "ruid": 1000,
                "exe": "/usr/bin/worker", "cmdline": "worker",
            },
        ),
        make_event(
            EventType.FILE_MODIFIED, 5, pid=100, process_name="worker",
            target="/tmp/report", metadata={"starttime": 1000},
        ),
        make_event(
            EventType.NETWORK_CONNECTION, 65, pid=100, process_name="worker",
            target="127.0.0.1:8080", metadata={"starttime": 1000},
        ),
    ]


def test_sequence_builder_pairs_adjacent_windows_and_keeps_quiet_targets(tmp_path):
    session_dir = write_session(tmp_path, sample_events(), duration=130)
    loaded = load_session(session_dir)

    report = build_sequence_samples(loaded)

    assert report.sample_count == 7
    assert report.skipped_utc_day_boundary == 0
    assert report.samples[0].current_start == loaded.windows[0].start
    assert report.samples[0].target_start == loaded.windows[1].start
    assert report.samples[-1].target_features.system.as_dict()["event_count"] == 0
    assert report.samples[-1].target_input.node_features == ()


def test_sequence_builder_attaches_explicit_split_without_assigning_one(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))

    unassigned = build_sequence_samples(loaded)
    training = build_sequence_samples(loaded, split="train")

    assert unassigned.samples[0].split is None
    assert training.samples[0].split == "train"


def test_sequence_builder_skips_pair_that_crosses_utc_day_boundary(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))
    windows = list(loaded.windows)
    features = list(loaded.features)
    inputs = list(loaded.model_inputs)

    # Shift the final two windows and their derived representations together.
    shift = timedelta(days=1) - timedelta(seconds=10)
    for index in (6, 7):
        windows[index] = replace(windows[index],
                                 start=windows[index].start + shift,
                                 end=windows[index].end + shift)
        features[index] = replace(features[index],
                                  start=features[index].start + shift,
                                  end=features[index].end + shift)
        inputs[index] = replace(inputs[index],
                                 start=inputs[index].start + shift,
                                 end=inputs[index].end + shift)

    shifted = replace(loaded, windows=tuple(windows), features=tuple(features),
                      model_inputs=tuple(inputs))
    report = build_sequence_samples(shifted)

    assert report.skipped_utc_day_boundary == 1
    assert report.sample_count == 6


def test_sequence_builder_rejects_misaligned_stride(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))
    with pytest.raises(ValueError, match="stride"):
        build_sequence_samples(loaded, stride_seconds=5)


def test_sequence_builder_rejects_misaligned_feature_timestamps(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))
    features = list(loaded.features)
    features[1] = replace(features[1], end=features[1].end + timedelta(seconds=1))
    malformed = replace(loaded, features=tuple(features))

    with pytest.raises(ValueError, match="timestamps"):
        build_sequence_samples(malformed)


def test_sequence_builder_rejects_unknown_split(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))
    with pytest.raises(ValueError, match="split"):
        build_sequence_samples(loaded, split="evaluation")


def test_sequence_builder_rejects_session_spanning_utc_dates(tmp_path):
    loaded = load_session(write_session(tmp_path, sample_events(), duration=130))
    cross_day = replace(loaded, ended_at=loaded.ended_at + timedelta(days=1))

    with pytest.raises(ValueError, match="spans UTC dates"):
        build_sequence_samples(cross_day)

