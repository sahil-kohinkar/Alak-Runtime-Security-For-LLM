"""
Slack Integration — slash commands, decision push, and interactive review buttons.

Two modes:
1. Incoming: POST to Slack webhook URL when a decision completes
2. Outgoing: Handle Slack slash commands (e.g., /alak "Should we invest?")
"""

import json

import httpx

from app.config import settings


class SlackIntegration:
    """Sends decisions to Slack and handles slash commands."""

    def __init__(self, webhook_url: str = ""):
        self.webhook_url = webhook_url or getattr(settings, "slack_webhook_url", "")

    async def push_decision(self, decision_result: dict) -> dict:
        """Push a completed decision to a Slack channel."""
        if not self.webhook_url:
            return {"sent": False, "reason": "No Slack webhook URL configured"}

        d = decision_result
        risk_emoji = {"low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{risk_emoji.get(d.get('risk', 'low'), '⚪')} Alak Decision",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Query:*\n{d.get('query', '')[:200]}"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Answer:*\n{d.get('answer', '')[:150]}",
                    },
                ],
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Confidence:* {d.get('confidence', 0)}%",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Risk:* {d.get('risk', 'unknown').upper()}",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Agreement:* {(d.get('consensus_agreement', 0) * 100):.0f}%",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Cost:* ${d.get('api_cost_usd', 0):.4f}",
                    },
                ],
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "View Details"},
                        "url": f"{getattr(settings, 'dashboard_url', 'http://localhost:8000')}/dashboard",
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Flag for Review"},
                        "style": "danger"
                        if d.get("risk") in ("high", "critical")
                        else "primary",
                        "value": d.get("decision_id", ""),
                        "action_id": "flag_decision",
                    },
                ],
            },
        ]

        if d.get("hitl_escalated"):
            blocks.insert(
                1,
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "⚠️ *HITL ESCALATED* — This decision requires human review.",
                    },
                },
            )

        if d.get("cold_start"):
            blocks.insert(
                1,
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "🥶 *COLD START* — Limited domain data. Confidence may be wider.",
                    },
                },
            )

        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                self.webhook_url,
                json={"blocks": blocks},
            )
            return {"sent": resp.status_code == 200, "status_code": resp.status_code}

    def parse_slash_command(self, command_text: str) -> dict:
        """Parse a Slack slash command and extract the query + context.
        Format: /alak "Should we invest?" --domain finance --confidence 80
        """
        import shlex

        try:
            parts = shlex.split(command_text)
        except ValueError:
            parts = command_text.split()

        if not parts:
            return {"prompt": "", "context": {}}

        prompt = parts[0]
        context = {}
        i = 1
        while i < len(parts) - 1:
            if parts[i].startswith("--"):
                key = parts[i][2:]
                value = parts[i + 1]
                try:
                    value = json.loads(value)
                except (json.JSONDecodeError, ValueError):
                    pass
                context[key] = value
                i += 2
            else:
                i += 1

        return {"prompt": prompt, "context": context}
