from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.compliance.contestation import ContestationEngine
from app.compliance.eu_ai_act import EUAIACTCompliance
from app.compliance.os import ComplianceOS
from app.compliance.regulatory import RegulatoryOracle
from app.database import get_db
from app.fabrics.trust.ledger import TrustLedger
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["compliance"])


@router.post("/v1/compliance/classify", response_model=Envelope, summary="Classify AI risk level")
async def classify_risk(
    domain: str = "general",
    context: dict | None = None,
    _: dict = Depends(verify_token),
):
    return Envelope(data=EUAIACTCompliance.classify_risk(domain, context))


@router.post("/v1/compliance/assess", response_model=Envelope, summary="Assess EU AI Act conformity")
async def assess_conformity(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=EUAIACTCompliance.conformity_assessment(decision_result))


@router.get("/v1/compliance/audit", response_model=Envelope, summary="Generate compliance audit report")
async def compliance_audit(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    from app.repository import DecisionRepository

    repo = DecisionRepository(db)
    decisions = await repo.list_recent(limit=200)
    decision_dicts = [
        {
            "decision_id": d.id,
            "domain": d.domain or "general",
            "confidence": d.confidence,
            "risk": d.risk,
            "hitl_escalated": d.hitl_escalated,
            "cold_start": False,
            "evidence": d.evidence or [],
            "trust_ledger": None,
        }
        for d in decisions
    ]
    return Envelope(data=EUAIACTCompliance.audit_report(decision_dicts))


@router.post("/v1/compliance/contest", response_model=Envelope, summary="File contestation")
async def file_contestation(
    decision_id: str,
    reason: str,
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ContestationEngine(db)
    return Envelope(data=await engine.file_challenge(decision_id, reason))


@router.post("/v1/compliance/contest/resolve", response_model=Envelope, summary="Resolve contestation")
async def resolve_contestation(
    contestation_id: str,
    status: str,
    updated_answer: str = "",
    reviewer_notes: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ContestationEngine(db)
    return Envelope(data=await engine.resolve(contestation_id, status, updated_answer, 0, reviewer_notes))


@router.get("/v1/compliance/contest/pending", response_model=Envelope, summary="List pending contestations")
async def pending_contestations(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ContestationEngine(db)
    result = await engine.list_pending()
    return Envelope(
        data=[
            {
                "id": c.id,
                "decision_id": c.decision_id,
                "reason": c.challenge_reason,
                "status": c.status,
            }
            for c in result
        ]
    )


@router.get("/v1/compliance/contest/stats", response_model=Envelope, summary="Get contestation stats")
async def contestation_stats(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ContestationEngine(db)
    return Envelope(data=await engine.get_stats())


@router.post("/v1/compliance/full", response_model=Envelope, summary="Full regulatory assessment")
async def full_compliance_assessment(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=RegulatoryOracle.full_assessment(decision_result))


@router.post("/v1/compliance/nyc-bias-audit", response_model=Envelope, summary="NYC bias audit")
async def nyc_bias_audit(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=RegulatoryOracle.nyc_bias_audit(decision_result))


@router.post("/v1/compliance/colorado", response_model=Envelope, summary="Colorado AI Act check")
async def colorado_compliance(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=RegulatoryOracle.colorado_ai_act(decision_result))


@router.post("/v1/compliance/iso42001", response_model=Envelope, summary="ISO 42001 checklist")
async def iso_checklist(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=RegulatoryOracle.iso_42001_checklist(decision_result))


@router.post("/v1/compliance/soc2", response_model=Envelope, summary="SOC 2 readiness check")
async def soc2_readiness(
    decision_result: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=RegulatoryOracle.soc2_readiness(decision_result))


@router.get("/v1/compliance/coverage", response_model=Envelope, summary="Get compliance coverage")
async def compliance_coverage(
    _: dict = Depends(verify_token),
):
    return Envelope(
        data={
            "frameworks": {
                "EU AI Act": {
                    "status": "implemented",
                    "version": "2024/1689",
                    "coverage_pct": 95,
                },
                "NYC Local Law 144": {
                    "status": "implemented",
                    "version": "2023",
                    "coverage_pct": 90,
                },
                "Colorado AI Act": {
                    "status": "implemented",
                    "version": "SB 205",
                    "coverage_pct": 85,
                },
                "ISO 42001": {
                    "status": "checklist_ready",
                    "version": "2023",
                    "coverage_pct": 80,
                },
                "SOC 2 Type II": {
                    "status": "readiness_assessment",
                    "version": "TSC 2017",
                    "coverage_pct": 75,
                },
            },
            "total_jurisdictions": 5,
            "audit_ready": True,
        }
    )


@router.get("/v1/compliance/audit-readiness", response_model=Envelope, summary="Check audit readiness")
async def audit_readiness(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    os = ComplianceOS(db)
    return Envelope(data=await os.audit_readiness())


@router.get("/v1/compliance/governance-report", response_model=Envelope, summary="Generate governance report")
async def governance_report(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    os = ComplianceOS(db)
    return Envelope(data=await os.governance_report())


@router.post("/v1/trust/verify", response_model=Envelope, summary="Verify trust chain")
async def verify_trust_chain(
    chain_data: dict,
    _: dict = Depends(verify_token),
):
    return Envelope(data=TrustLedger.verify_chain(chain_data))
