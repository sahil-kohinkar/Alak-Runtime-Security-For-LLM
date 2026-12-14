"""Tests for Rate Limiting (isolated from aiosqlite tests)."""

from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from app.middleware.rate_limit import RateLimiter


class TestRateLimiterUnit:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_allows_requests(self):
        rl = RateLimiter(rate=1000, burst=100)
        await rl.__call__(MagicMock(client=MagicMock(host="test")))

    @pytest.mark.asyncio(loop_scope="class")
    async def test_exhausted(self):
        rl = RateLimiter(rate=1, burst=1)
        mock_req = MagicMock(client=MagicMock(host="test"))
        await rl.__call__(mock_req)
        with pytest.raises(HTTPException) as exc:
            await rl.__call__(mock_req)
        assert exc.value.status_code == 429

    @pytest.mark.asyncio(loop_scope="class")
    async def test_disabled(self):
        rl = RateLimiter(rate=1, burst=1, enabled=False)
        mock_req = MagicMock(client=MagicMock(host="test"))
        await rl.__call__(mock_req)
        await rl.__call__(mock_req)
