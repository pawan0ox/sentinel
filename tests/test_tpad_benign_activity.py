"""Tests for the standalone benign TPAD activity generator."""
import json

import pytest

from sentinel.tpad.dataset.benign_activity import (
    BenignActivityGenerator,
    PROFILE_INTERVALS,
)


def test_file_lifecycle_is_scoped_to_generator_workspace(tmp_path):
    workspace = tmp_path / "benign-generator"
    generator = BenignActivityGenerator(
        workspace=workspace,
        log_dir=tmp_path / "logs",
        seed=7,
    )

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
        "file_created": 1,
        "file_modified": 1,
        "file_renamed": 1,
        "file_deleted": 1,
    }


def test_log_directory_is_separate_from_workspace(tmp_path):
    workspace = tmp_path / "benign-generator"
    log_dir = tmp_path / "logs"
    generator = BenignActivityGenerator(workspace=workspace, log_dir=log_dir)
    generator._file_create()
    generator._file_delete()

    # The run log is opened by run(); direct operation methods remain usable
    # for focused unit tests without creating a log file.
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
