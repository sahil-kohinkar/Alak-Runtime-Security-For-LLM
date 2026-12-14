"""Tests for workflow routes with mocked dependencies."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestWorkflow:
    """Workflow route tests."""

    # ─── subscribe_webhook ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_subscribe_webhook_success(self):
        from app.routers.workflow import subscribe_webhook

        db = AsyncMock()
        engine_mock = AsyncMock()
        sub_mock = MagicMock()
        sub_mock.id = "wh-1"
        sub_mock.url = "https://example.com/hook"
        sub_mock.events = ["decision.completed"]
        engine_mock.subscribe.return_value = sub_mock

        with patch("app.routers.workflow.WebhookEngine", return_value=engine_mock):
            result = await subscribe_webhook(
                url="https://example.com/hook", secret="s3cret",
                events="decision.completed", db=db, _={"sub": "test"}
            )
            assert result.data["id"] == "wh-1"
            assert result.data["url"] == "https://example.com/hook"
            engine_mock.subscribe.assert_called_once_with(
                "https://example.com/hook", "s3cret", ["decision.completed"]
            )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_subscribe_webhook_multiple_events(self):
        from app.routers.workflow import subscribe_webhook

        db = AsyncMock()
        engine_mock = AsyncMock()
        sub_mock = MagicMock(id="wh-2", url="https://hook.test", events=["a", "b"])
        engine_mock.subscribe.return_value = sub_mock

        with patch("app.routers.workflow.WebhookEngine", return_value=engine_mock):
            result = await subscribe_webhook(
                url="https://hook.test", secret="x",
                events="a,b", db=db, _={"sub": "test"}
            )
            assert result.data["id"] == "wh-2"
            engine_mock.subscribe.assert_called_once_with(
                "https://hook.test", "x", ["a", "b"]
            )

    # ─── list_webhooks ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_webhooks_success(self):
        from app.routers.workflow import list_webhooks

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.list_subscriptions.return_value = [
            MagicMock(id="wh-1", url="https://hook.a", events=["a"]),
        ]

        with patch("app.routers.workflow.WebhookEngine", return_value=engine_mock):
            result = await list_webhooks(db=db, _={"sub": "test"})
            assert len(result.data) == 1

    # ─── slack_slash_command ────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_slack_slash_without_prompt(self):
        from app.routers.workflow import slack_slash_command

        slack_mock = MagicMock()
        slack_mock.parse_slash_command.return_value = {"prompt": "", "context": ""}

        with patch("app.routers.workflow.SlackIntegration", return_value=slack_mock):
            result = await slack_slash_command(text="", _={"sub": "test"})
            assert result.data["response_type"] == "ephemeral"
            assert "Usage:" in result.data["text"]

    @pytest.mark.asyncio(loop_scope="class")
    async def test_slack_slash_with_prompt(self):
        from app.routers.workflow import slack_slash_command

        slack_mock = MagicMock()
        slack_mock.parse_slash_command.return_value = {
            "prompt": "what is alchemy",
            "context": "--domain finance",
        }

        with patch("app.routers.workflow.SlackIntegration", return_value=slack_mock):
            result = await slack_slash_command(text='what is alchemy --domain finance', _={"sub": "test"})
            assert result.data["response_type"] == "in_channel"
            assert "what is alchemy" in result.data["text"]

    # ─── get_digest ──────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_get_digest_success(self):
        from app.routers.workflow import get_digest

        db = AsyncMock()
        engine_mock = MagicMock()
        engine_mock.generate = AsyncMock(return_value={"decisions": []})
        engine_mock.render_html = MagicMock(return_value="<html></html>")

        with patch("app.routers.workflow.DigestEngine", return_value=engine_mock):
            result = await get_digest(period="daily", db=db, _={"sub": "test"})
            assert result.data["data"] == {"decisions": []}
            assert result.data["html"] == "<html></html>"
            engine_mock.generate.assert_called_once_with("daily")
