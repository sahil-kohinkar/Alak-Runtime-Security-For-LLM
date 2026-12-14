from fastapi import APIRouter, Depends

from app.events.store import EventStore
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["events"])


@router.get("/v1/events/timeline", response_model=Envelope, summary="Get decision timeline")
async def decision_timeline(
    decision_id: str,
    _: dict = Depends(verify_token),
):
    store = EventStore()
    return Envelope(data=await store.get_timeline(decision_id))


@router.get("/v1/events/replay", response_model=Envelope, summary="Replay decision")
async def replay_decision(
    decision_id: str,
    _: dict = Depends(verify_token),
):
    store = EventStore()
    return Envelope(data=await store.replay_decision(decision_id))
