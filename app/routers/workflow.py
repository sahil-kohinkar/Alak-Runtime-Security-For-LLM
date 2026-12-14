from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth import verify_token
from app.schemas.response import Envelope
from app.workflow.digest import DigestEngine
from app.workflow.slack import SlackIntegration
from app.workflow.webhook import WebhookEngine

router = APIRouter(tags=["workflow"])


@router.post("/v1/webhooks/subscribe", response_model=Envelope, summary="Subscribe webhook")
async def subscribe_webhook(
    url: str,
    secret: str,
    events: str = "decision.completed",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = WebhookEngine(db)
    sub = await engine.subscribe(url, secret, events.split(","))
    return Envelope(data={"id": sub.id, "url": sub.url, "events": sub.events})


@router.get("/v1/webhooks", response_model=Envelope, summary="List webhook subscriptions")
async def list_webhooks(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = WebhookEngine(db)
    return Envelope(data=await engine.list_subscriptions())


@router.post("/v1/slack/slash", response_model=Envelope, summary="Handle Slack slash command")
async def slack_slash_command(
    text: str = "",
    _: dict = Depends(verify_token),
):
    slack = SlackIntegration()
    parsed = slack.parse_slash_command(text)
    if not parsed["prompt"]:
        return Envelope(
            data={
                "response_type": "ephemeral",
                "text": 'Usage: /alak "your question" [--domain finance]',
            }
        )
    return Envelope(
        data={
            "response_type": "in_channel",
            "text": f"*Query sent to Alak:*\n> {parsed['prompt']}\n\nContext: {parsed['context']}\n\n_Waiting for Oracle response..._",
        }
    )


@router.get("/v1/digest", response_model=Envelope, summary="Generate decision digest")
async def get_digest(
    period: str = "daily",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = DigestEngine(db)
    data = await engine.generate(period)
    html = engine.render_html(data)
    return Envelope(data={"data": data, "html": html})
