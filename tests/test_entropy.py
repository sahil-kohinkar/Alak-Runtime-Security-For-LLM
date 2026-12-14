from app.fabrics.model.providers.base import ModelResponse
from app.fabrics.trust.entropy import EntropyEngine


def make_response(answer: str, confidence: float = 85.0) -> ModelResponse:
    return ModelResponse(
        provider="test", answer=answer, confidence=confidence, latency_ms=100
    )


def test_entropy_perfect_agreement():
    engine = EntropyEngine()
    responses = [make_response("Yes"), make_response("Yes"), make_response("Yes")]
    entropy, probs = engine.compute(responses)
    assert entropy == 0.0
    assert len(probs) == 1


def test_entropy_complete_disagreement():
    engine = EntropyEngine()
    responses = [make_response("A"), make_response("B"), make_response("C")]
    entropy, probs = engine.compute(responses)
    assert entropy > 1.4  # ~log2(3) ≈ 1.58
    assert len(probs) == 3


def test_entropy_mixed():
    engine = EntropyEngine()
    responses = [
        make_response("Yes"),
        make_response("Yes"),
        make_response("No"),
    ]
    entropy, probs = engine.compute(responses)
    assert 0.5 < entropy < 1.2


def test_entropy_empty():
    engine = EntropyEngine()
    entropy, probs = engine.compute([])
    assert entropy == 0.0
    assert probs == {}


def test_entropy_classification():
    engine = EntropyEngine()
    assert engine.classification(0.2) == "low"
    assert engine.classification(0.8) == "moderate"
    assert engine.classification(1.5) == "high"
    assert engine.classification(3.0) == "very_high"
