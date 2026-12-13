import pytest

from sentinel.tpad.memory_training import bounded_sample_indices


def test_bounded_indices_returns_all_when_under_limit():
    assert bounded_sample_indices(4, 8) == (0, 1, 2, 3)


def test_bounded_indices_are_evenly_spaced_and_include_endpoints():
    selected = bounded_sample_indices(2514, 32)
    assert len(selected) == 32
    assert selected[0] == 0
    assert selected[-1] == 2513
    assert tuple(sorted(set(selected))) == selected


def test_bounded_indices_single_sample_uses_middle():
    assert bounded_sample_indices(10, 1) == (5,)


def test_bounded_indices_empty_split():
    assert bounded_sample_indices(0, 4) == ()


@pytest.mark.parametrize("total,limit", [(-1, 2), (3, 0), (3, -1), (3, 1.5)])
def test_bounded_indices_rejects_invalid_limits(total, limit):
    with pytest.raises(ValueError):
        bounded_sample_indices(total, limit)
