from app.fabrics.trust.risk import RiskEngine


def test_risk_high_confidence_low_threat():
    engine = RiskEngine()
    label, score = engine.compute(
        confidence=95.0,
        threat_score=0.05,
        entropy=0.2,
        domain_sensitivity=0.3,
    )
    assert label == "low"
    assert score < 0.15


def test_risk_low_confidence_high_threat():
    engine = RiskEngine()
    label, score = engine.compute(
        confidence=30.0,
        threat_score=0.8,
        entropy=2.0,
        domain_sensitivity=0.9,
    )
    assert label in ("high", "critical")
    assert score > 0.3


def test_risk_finance_domain():
    engine = RiskEngine()
    assert engine.domain_risk("finance") == 0.75
    assert engine.domain_risk("medical") == 0.95
    assert engine.domain_risk("general") == 0.30


def test_risk_confidence_100_means_zero_risk():
    engine = RiskEngine()
    label, score = engine.compute(
        confidence=100.0,
        threat_score=0.0,
        entropy=0.0,
        domain_sensitivity=1.0,
    )
    assert score == 0.0
    assert label == "low"
