
from pathlib import Path

from cybersecurity_backend.backend.anomaly import FEATURE_NAMES, behavior_features
from cybersecurity_backend.backend.engine import ForensicEngine
from cybersecurity_backend.backend.risk import calculate_risk


def test_feature_schema_matches_expected_model_shape():
    assert len(FEATURE_NAMES) == 19


def test_behavior_features_are_numeric():
    result = behavior_features([], None)
    assert set(result) == set(FEATURE_NAMES)
    assert all(isinstance(v, (int, float)) for v in result.values())


def test_low_risk_without_evidence():
    risk = calculate_risk(ember=None, behavior=None)
    assert risk["severity"] == "LOW"
    assert risk["score"] == 0.0


def test_engine_health():
    root = Path(__file__).resolve().parents[1]
    health = ForensicEngine(root).health()
    assert health["status"] == "ok"
