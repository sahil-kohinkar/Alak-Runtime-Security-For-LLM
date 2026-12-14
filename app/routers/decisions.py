from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.middleware.auth import verify_token
from app.models.decision import Decision
from app.repository import DecisionRepository
from app.schemas.response import Envelope

router = APIRouter(tags=["decisions"])


def _decision_to_dict(d: Decision | dict) -> dict:
    if isinstance(d, dict):
        return d
    return {c.name: getattr(d, c.name) for c in d.__table__.columns}


@router.get("/v1/decisions", response_model=Envelope, summary="List decisions")
async def list_decisions(
    db: AsyncSession = Depends(get_db),
    token: dict = Depends(verify_token),
    limit: int = 50,
    flagged: bool = False,
):
    tenant_id = token.get("tenant_id", "default")
    repo = DecisionRepository(db)
    if flagged:
        raw = await repo.list_flagged(limit, tenant_id)
    else:
        raw = await repo.list_recent(limit, tenant_id)
    return Envelope(data=[_decision_to_dict(d) for d in raw])


@router.post("/v1/auth/token", response_model=Envelope, summary="Login and get token")
async def login(username: str, password: str, tenant_id: str = "default"):
    if username == "admin" and password == settings.jwt_secret_key:
        from app.middleware.auth import create_access_token

        return Envelope(
            data={
                "access_token": create_access_token({"sub": username}, tenant_id),
                "token_type": "bearer",
                "tenant_id": tenant_id,
            }
        )
    raise HTTPException(status_code=401, detail="Invalid credentials")
