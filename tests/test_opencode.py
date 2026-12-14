"""Tests for OpenCode Go provider integration."""

from app.fabrics.model.consensus import ConsensusEngine
from app.fabrics.model.providers.opencode import OpenCodeProvider


class TestOpenCodeProvider:
    def test_pricing_known_model(self):
        p = OpenCodeProvider("deepseek-v4-flash")
        assert p.cost_per_1k_input == 0.00014
        assert p.cost_per_1k_output == 0.00028

    def test_pricing_fallback(self):
        p = OpenCodeProvider("unknown-model")
        assert p.cost_per_1k_input == 0.00014  # Falls back to default
        assert p.cost_per_1k_output == 0.00028

    def test_model_name_preserved(self):
        p = OpenCodeProvider("deepseek-v4-pro")
        assert p.model == "deepseek-v4-pro"

    def test_parse_decision_format(self):
        p = OpenCodeProvider()
        answer, conf = p._parse(
            "DECISION: Yes, invest\nCONFIDENCE: 92\nREASONING: strong signal"
        )
        assert answer == "Yes, invest"
        assert conf == 92.0

    def test_parse_partial(self):
        p = OpenCodeProvider()
        answer, conf = p._parse("CONFIDENCE: 88\nSome reasoning here")
        assert conf == 88.0
        assert answer == "CONFIDENCE: 88\nSome reasoning here"


class TestConsensusOpenCode:
    def test_resolve_opencode_models(self):
        engine = ConsensusEngine()
        p1 = engine.get_provider("opencode-flash")
        p2 = engine.get_provider("opencode-pro")
        p3 = engine.get_provider("opencode-mimo")

        assert p1.model == "deepseek-v4-flash"
        assert p2.model == "deepseek-v4-pro"
        assert p3.model == "mimo-v2.5"

    def test_resolve_opencode_generic(self):
        engine = ConsensusEngine()
        p = engine.get_provider("opencode:kimi-k2.7")
        assert p.model == "kimi-k2.7"

    def test_all_opencode_providers_share_api_key(self):
        engine = ConsensusEngine()
        p1 = engine.get_provider("opencode-flash")
        p2 = engine.get_provider("opencode-pro")
        assert p1.api_key == p2.api_key
