from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.di import get_graphify
from app.fabrics.knowledge.graphify import Graphify
from app.marketplace import Marketplace
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["marketplace"])


@router.get("/v1/marketplace", response_model=Envelope, summary="List marketplace packages")
async def list_marketplace(
    category: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    mp = Marketplace(db)
    return Envelope(data=await mp.list_packages(category or None))


@router.post("/v1/marketplace/install", response_model=Envelope, summary="Install marketplace package")
async def install_package(
    name: str,
    graphify: Graphify = Depends(get_graphify),
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    mp = Marketplace(db)
    return Envelope(data=await mp.install(name, graphify))
