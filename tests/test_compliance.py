"""Tests for compliance router endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestCompliance:
    """Compliance route tests — mixed static methods, mocked DB."""

    # ─── classify_risk — full coverage ─────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_classify_risk_success(self):
        from app.routers.compliance import classify_risk

        with patch(
            "app.routers.compliance.EUAIACTCompliance.classify_risk",
            return_value={"risk_level": "high", "domain": "finance"},
        ):
            result = await classify_risk("finance", {"region": "EU"}, {"sub": "test"})

        assert isinstance(result, Envelope)
        assert result.data["risk_level"] == "high"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_classify_risk_error(self):
        from app.routers.compliance import classify_risk

        with patch(
            "app.routers.compliance.EUAIACTCompliance.classify_risk",
            side_effect=ValueError("Unknown domain"),
        ):
            with pytest.raises(ValueError, match="Unknown domain"):
                await classify_risk("invalid", {}, {"sub": "test"})

    # ─── assess_conformity — full coverage ─────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_assess_conformity_success(self):
        from app.routers.compliance import assess_conformity

        with patch(
            "app.routers.compliance.EUAIACTCompliance.conformity_assessment",
            return_value={"conformity": "non_compliant", "violations": ["Article 9"]},
        ):
            result = await assess_conformity(
                {"decision_id": "d1", "risk": "high"},
                {"sub": "test"},
            )

        assert result.data["conformity"] == "non_compliant"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_assess_conformity_error(self):
        from app.routers.compliance import assess_conformity

        with patch(
            "app.routers.compliance.EUAIACTCompliance.conformity_assessment",
            side_effect=TypeError("Missing required field"),
        ):
            with pytest.raises(TypeError, match="Missing required field"):
                await assess_conformity({}, {"sub": "test"})

    # ─── full_compliance_assessment — full coverage ────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_full_compliance_success(self):
        from app.routers.compliance import full_compliance_assessment

        with patch(
            "app.routers.compliance.RegulatoryOracle.full_assessment",
            return_value={"overall": "pass", "checks": {"eu_ai_act": "pass"}},
        ):
            result = await full_compliance_assessment(
                {"decision_id": "d1"},
                {"sub": "test"},
            )

        assert result.data["overall"] == "pass"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_full_compliance_error(self):
        from app.routers.compliance import full_compliance_assessment

        with patch(
            "app.routers.compliance.RegulatoryOracle.full_assessment",
            side_effect=RuntimeError("Assessment crashed"),
        ):
            with pytest.raises(RuntimeError, match="Assessment crashed"):
                await full_compliance_assessment({}, {"sub": "test"})

    # ─── file_contestation — full coverage ─────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_file_contestation_success(self):
        from app.routers.compliance import file_contestation

        mock_engine = MagicMock()
        mock_contest = MagicMock()
        mock_contest.id = "contest-1"
        mock_engine.file_challenge = AsyncMock(return_value=mock_contest)

        with patch("app.routers.compliance.ContestationEngine", return_value=mock_engine):
            result = await file_contestation("dec-1", "Bias in outcome", AsyncMock(), {"sub": "test"})

        assert isinstance(result, Envelope)
        assert result.data.id == "contest-1"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_file_contestation_error(self):
        from app.routers.compliance import file_contestation

        mock_engine = MagicMock()
        mock_engine.file_challenge = AsyncMock(side_effect=Exception("DB error"))

        with patch("app.routers.compliance.ContestationEngine", return_value=mock_engine):
            with pytest.raises(Exception, match="DB error"):
                await file_contestation("dec-1", "Bad", AsyncMock(), {"sub": "test"})

    # ─── resolve_contestation ──────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_resolve_contestation(self):
        from app.routers.compliance import resolve_contestation

        mock_engine = MagicMock()
        mock_contest = MagicMock()
        mock_contest.id = "contest-1"
        mock_contest.status = "upheld"
        mock_engine.resolve = AsyncMock(return_value=mock_contest)

        with patch("app.routers.compliance.ContestationEngine", return_value=mock_engine):
            result = await resolve_contestation(
                "contest-1",
                "upheld",
                "New answer",
                "Reviewed",
                AsyncMock(),
                {"sub": "test"},
            )

        assert result.data.id == "contest-1"

    # ─── pending_contestations ─────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_pending_contestations(self):
        from app.routers.compliance import pending_contestations

        mock_engine = MagicMock()
        c1 = MagicMock(id="c1", decision_id="d1", challenge_reason="Bias", status="pending")
        mock_engine.list_pending = AsyncMock(return_value=[c1])

        with patch("app.routers.compliance.ContestationEngine", return_value=mock_engine):
            result = await pending_contestations(AsyncMock(), {"sub": "test"})

        assert len(result.data) == 1
        assert result.data[0]["id"] == "c1"

    # ─── contestation_stats ────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_contestation_stats(self):
        from app.routers.compliance import contestation_stats

        mock_engine = MagicMock()
        mock_engine.get_stats = AsyncMock(
            return_value={
                "total": 10,
                "pending": 3,
                "upheld": 5,
                "overturned": 2,
                "overturn_rate": 20.0,
            }
        )

        with patch("app.routers.compliance.ContestationEngine", return_value=mock_engine):
            result = await contestation_stats(AsyncMock(), {"sub": "test"})

        assert result.data["total"] == 10

    # ─── compliance_audit ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_compliance_audit(self):
        from app.routers.compliance import compliance_audit

        mock_decision = MagicMock(
            id="dec-1",
            domain="finance",
            confidence=0.95,
            risk="low",
            hitl_escalated=False,
            evidence=[{"source": "doc-1"}],
        )

        with patch(
            "app.routers.compliance.EUAIACTCompliance.audit_report",
            return_value={"decisions_audited": 1, "status": "pass"},
        ):
            with patch("app.repository.DecisionRepository") as mock_repo_cls:
                mock_repo = MagicMock()
                mock_repo.list_recent = AsyncMock(return_value=[mock_decision])
                mock_repo_cls.return_value = mock_repo

                result = await compliance_audit(AsyncMock(), {"sub": "test"})

        assert result.data["decisions_audited"] == 1

    # ─── nyc_bias_audit ────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_nyc_bias_audit(self):
        from app.routers.compliance import nyc_bias_audit

        with patch(
            "app.routers.compliance.RegulatoryOracle.nyc_bias_audit",
            return_value={"bias_found": False, "score": 0.92},
        ):
            result = await nyc_bias_audit({"decision_id": "d1"}, {"sub": "test"})

        assert result.data["bias_found"] is False

    # ─── colorado_compliance ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_colorado_compliance(self):
        from app.routers.compliance import colorado_compliance

        with patch(
            "app.routers.compliance.RegulatoryOracle.colorado_ai_act",
            return_value={"compliant": True, "checks": ["SB 205"]},
        ):
            result = await colorado_compliance({"decision_id": "d1"}, {"sub": "test"})

        assert result.data["compliant"] is True

    # ─── iso_checklist ─────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_iso_checklist(self):
        from app.routers.compliance import iso_checklist

        with patch(
            "app.routers.compliance.RegulatoryOracle.iso_42001_checklist",
            return_value={"compliance_pct": 85, "gaps": ["Section 6.3"]},
        ):
            result = await iso_checklist({"decision_id": "d1"}, {"sub": "test"})

        assert result.data["compliance_pct"] == 85

    # ─── soc2_readiness ────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_soc2_readiness(self):
        from app.routers.compliance import soc2_readiness

        with patch(
            "app.routers.compliance.RegulatoryOracle.soc2_readiness",
            return_value={"readiness_pct": 75, "gaps": ["CC6"]},
        ):
            result = await soc2_readiness({"decision_id": "d1"}, {"sub": "test"})

        assert result.data["readiness_pct"] == 75

    # ─── compliance_coverage ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_compliance_coverage(self):
        from app.routers.compliance import compliance_coverage

        result = await compliance_coverage({"sub": "test"})

        assert isinstance(result, Envelope)
        assert result.data["total_jurisdictions"] == 5
        assert result.data["audit_ready"] is True

    # ─── audit_readiness ───────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_audit_readiness(self):
        from app.routers.compliance import audit_readiness

        mock_os = MagicMock()
        mock_os.audit_readiness = AsyncMock(
            return_value={
                "audit_readiness_score": 85,
                "audit_ready": True,
                "scores": {},
                "assessment_date": "2026-01-01",
                "recommendations": [],
            }
        )

        with patch("app.routers.compliance.ComplianceOS", return_value=mock_os):
            result = await audit_readiness(AsyncMock(), {"sub": "test"})

        assert result.data["audit_readiness_score"] == 85

    # ─── governance_report ─────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_governance_report(self):
        from app.routers.compliance import governance_report

        mock_os = MagicMock()
        mock_os.governance_report = AsyncMock(
            return_value={
                "report_type": "AI Governance Report",
                "frameworks_covered": ["EU AI Act"],
                "audit_readiness": {"audit_readiness_score": 80},
                "risk_distribution": {"low": 5},
                "top_recommendation": "Improve evidence",
            }
        )

        with patch("app.routers.compliance.ComplianceOS", return_value=mock_os):
            result = await governance_report(AsyncMock(), {"sub": "test"})

        assert result.data["report_type"] == "AI Governance Report"

    # ─── verify_trust_chain ────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_verify_trust_chain(self):
        from app.routers.compliance import verify_trust_chain

        with patch(
            "app.routers.compliance.TrustLedger.verify_chain",
            return_value={"valid": True, "chain_length": 3},
        ):
            result = await verify_trust_chain(
                {"decision_id": "d1", "signatures": []},
                {"sub": "test"},
            )

        assert result.data["valid"] is True
