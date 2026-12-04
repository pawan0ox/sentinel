import pytest
from pydantic import ValidationError

from sentinel.config import ScoringConfig
from sentinel.scoring import Band, IndicatorEvidence, ThreatScorer

from .conftest import at


def evi(ind, ids, conf=1.0, t=0, det="d1"):
    return IndicatorEvidence(ind, frozenset(ids), det, conf, at(t))


def scorer(**kw):
    return ThreatScorer(ScoringConfig(**kw))


def test_original_plan_weights_and_bands():
    s = scorer(confidence_weighted=False)
    r = s.score([evi("usb_activity", ["a"]), evi("suspicious_process", ["b"]), evi("privilege_change", ["c"])])
    assert r.total == 55 and r.band is Band.HIGH_RISK
    assert [s.band_for(x) for x in (0, 24.9, 25, 49.9, 50, 74.9, 75, 100)] == [
        Band.NORMAL, Band.NORMAL, Band.SUSPICIOUS, Band.SUSPICIOUS, Band.HIGH_RISK, Band.HIGH_RISK, Band.CRITICAL, Band.CRITICAL]


def test_duplicate_indicator_counted_once():
    s = scorer(confidence_weighted=False)
    one = s.score([evi("privilege_change", ["e1"])]).total
    dup = s.score([evi("privilege_change", ["e1"], det="d1"), evi("privilege_change", ["e1"], det="d2")]).total
    many = s.score([evi("privilege_change", [f"e{i}"]) for i in range(20)]).total
    assert one == dup == many == 25  # repeat_increment defaults to 0


def test_repeat_increment_is_bounded():
    s = scorer(confidence_weighted=False, repeat_increment=0.2, max_repeats=3)
    assert s.score([evi("suspicious_network", [f"e{i}"]) for i in range(2)]).total == pytest.approx(15 * 1.2)
    assert s.score([evi("suspicious_network", [f"e{i}"]) for i in range(50)]).total == pytest.approx(15 * 1.6)


def test_cap():
    s = scorer(confidence_weighted=False, weights={"a": 80, "b": 80})
    r = s.score([evi("a", ["1"]), evi("b", ["2"])])
    assert r.total == 100 and r.capped and r.band is Band.CRITICAL


def test_confidence_weighting_and_evidence_attached():
    s = scorer()
    r = s.score([evi("sensitive_file_access", ["f1"], conf=0.3)])
    c = r.contributions[0]
    assert c.confidence_factor == pytest.approx(0.65) and r.total == pytest.approx(13.0)
    assert c.event_ids == ["f1"] and c.detection_ids == ["d1"]


def test_decay():
    s = scorer(confidence_weighted=False, decay_half_life_seconds=60)
    r = s.score([evi("privilege_change", ["e"], t=0)], now=at(60))
    assert r.total == pytest.approx(12.5)


def test_unknown_indicator_scores_zero_and_is_reported():
    r = scorer().score([evi("made_up", ["x"])])
    assert r.total == 0 and r.unknown_indicators == ["made_up"]


def test_band_config_validation():
    with pytest.raises(ValidationError):
        ScoringConfig(bands={"normal": 0, "suspicious": 60, "high_risk": 50, "critical": 75})
