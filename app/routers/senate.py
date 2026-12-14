from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.di import get_consensus
from app.fabrics.model.senate import OracleSenate
from app.fabrics.model.senate_v2 import OracleSenateV2
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["senate"])


@router.post("/v1/senate/debate", response_model=Envelope, summary="Run senate debate V1")
async def senate_debate(
    question: str,
    context: str = "",
    models: str = "opencode-flash,opencode-mimo,opencode-pro",
    rounds: int = 1,
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    consensus = get_consensus()
    senate = OracleSenate(consensus, db)
    return Envelope(data=await senate.debate(question, context, models.split(","), rounds))


@router.post("/v1/senate/v2/debate", response_model=Envelope, summary="Run senate debate V2")
async def senate_v2_debate(
    question: str,
    context: str = "",
    proposer: str = "opencode-pro",
    critic: str = "opencode-flash",
    defender: str = "opencode-mimo",
    judge: str = "opencode-pro",
    _: dict = Depends(verify_token),
):
    consensus = get_consensus()
    senate_v2 = OracleSenateV2(consensus)
    return Envelope(data=await senate_v2.debate(question, context, proposer, critic, defender, judge))
