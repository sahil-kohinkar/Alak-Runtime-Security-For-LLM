from app.fabrics.trust.confidence import ConfidenceEngine


def test_confidence_perfect_agreement():
    engine = ConfidenceEngine()
    score, (low, high) = engine.compute(
        consensus_agreement=1.0,
        evidence_strength=1.0,
        historical_accuracy=1.0,
        graph_coverage=1.0,
    )
    assert score == 100.0
    assert low >= 85.0
    assert high == 100.0


def test_confidence_weak_signals():
    engine = ConfidenceEngine()
    score, (low, high) = engine.compute(
        consensus_agreement=0.5,
        evidence_strength=0.3,
        historical_accuracy=0.5,
        graph_coverage=0.2,
    )
    assert 30 < score < 55
    assert low < score
    assert high > score


def test_confidence_interval_narrows_with_strong_evidence():
    engine = ConfidenceEngine()
    _, (low1, high1) = engine.compute(0.8, 0.2, 0.8, 0.5)
    _, (low2, high2) = engine.compute(0.8, 0.9, 0.8, 0.5)

    span1 = high1 - low1
    span2 = high2 - low2
    assert span2 < span1  # Stronger evidence = narrower interval


def test_evidence_strength_empty():
    engine = ConfidenceEngine()
    assert engine.evidence_strength([]) == 0.1


def test_evidence_strength_strong():
    engine = ConfidenceEngine()
    evidence = [
        {"relevance": 0.9},
        {"relevance": 0.95},
        {"relevance": 0.88},
        {"relevance": 0.92},
        {"relevance": 0.87},
    ]
    strength = engine.evidence_strength(evidence)
    assert strength > 0.6


def test_historical_accuracy_by_domain():
    engine = ConfidenceEngine()
    assert engine.historical_accuracy("finance") == 0.88
    assert engine.historical_accuracy("medical") == 0.80
    assert engine.historical_accuracy("unknown_domain") == 0.85
