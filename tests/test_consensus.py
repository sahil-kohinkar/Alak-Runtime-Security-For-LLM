import pytest

from app.fabrics.model.consensus import ConsensusEngine
from app.fabrics.model.providers.base import ModelResponse


@pytest.fixture
def engine():
    return ConsensusEngine()


def test_compute_agreement_perfect():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "Yes", 90.0, 100),
        ModelResponse("claude", "Yes", 85.0, 100),
        ModelResponse("gemini", "Yes", 88.0, 100),
    ]
    assert engine.compute_agreement(responses) == 1.0


def test_compute_agreement_majority():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "Yes", 90.0, 100),
        ModelResponse("claude", "Yes", 85.0, 100),
        ModelResponse("gemini", "No", 80.0, 100),
    ]
    assert engine.compute_agreement(responses) == 2 / 3


def test_compute_agreement_all_different():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "A", 90.0, 100),
        ModelResponse("claude", "B", 85.0, 100),
        ModelResponse("gemini", "C", 80.0, 100),
    ]
    assert engine.compute_agreement(responses) == 1 / 3


def test_resolve_answer_clear_majority():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "Invest", 90.0, 100),
        ModelResponse("claude", "Invest", 85.0, 100),
        ModelResponse("gemini", "Don't invest", 80.0, 100),
    ]
    assert engine.resolve_answer(responses) == "Invest"


def test_resolve_answer_tie_uses_confidence():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "A", 70.0, 100),
        ModelResponse("claude", "B", 95.0, 100),
    ]
    assert engine.resolve_answer(responses) == "B"


def test_estimate_cost():
    engine = ConsensusEngine()
    responses = [
        ModelResponse("openai", "Yes", 90.0, 100, input_tokens=500, output_tokens=100),
        ModelResponse("claude", "Yes", 85.0, 100, input_tokens=500, output_tokens=100),
    ]
    cost = engine.estimate_cost(responses)
    assert cost > 0.00001
