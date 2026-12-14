from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.fabrics.trust.feedback import FeedbackEngine
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["feedback"])


@router.post("/v1/feedback", response_model=Envelope, summary="Record decision feedback")
async def record_feedback(
    decision_id: str,
    was_correct: bool,
    domain: str = "general",
    notes: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = FeedbackEngine(db)
    record = await engine.record(decision_id, was_correct, domain, notes)
    return Envelope(data={"status": "recorded", "id": record.id})


@router.get("/v1/feedback/stats", response_model=Envelope, summary="Get feedback statistics")
async def feedback_stats(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = FeedbackEngine(db)
    return Envelope(data=await engine.get_stats())


@router.get("/v1/cost/stats", response_model=Envelope, summary="Get cost intelligence stats")
async def cost_stats(
    _: dict = Depends(verify_token),
):
    return Envelope(
        data={
            "model": "cost_intelligence_v1",
            "tier1_model": "deepseek-v4-flash ($0.00014/1K input)",
            "tier2_models": ["mimo-v2.5 ($0.00014/1K)", "deepseek-v4-pro ($0.00174/1K)"],
            "strategy": "If tier1 confidence >= 85%, skip tier2. Saves ~60% on average.",
            "estimated_savings_per_request": "$0.002 - $0.004",
        }
    )
