from fastapi import APIRouter, WebSocket

from app.ws import oracle_websocket

router = APIRouter()


@router.websocket("/ws/oracle")
async def ws_oracle(websocket: WebSocket):
    await oracle_websocket(websocket)
