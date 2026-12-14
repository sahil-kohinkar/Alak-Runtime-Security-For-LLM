from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth import verify_token
from app.policy import PolicyEngine
from app.schemas.response import Envelope

router = APIRouter(tags=["policies"])


@router.get("/v1/policies", response_model=Envelope, summary="List policies")
async def list_policies(
    policy_type: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = PolicyEngine(db)
    return Envelope(data=await engine.get_policies(policy_type or None))


@router.post("/v1/policies", response_model=Envelope, summary="Create policy")
async def create_policy(
    name: str,
    policy_type: str,
    condition: str,
    action: str,
    priority: str = "medium",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = PolicyEngine(db)
    p = await engine.add_policy(name, policy_type, condition, action, priority)
    return Envelope(data={"id": p.id, "name": p.name, "condition": p.condition, "action": p.action})
