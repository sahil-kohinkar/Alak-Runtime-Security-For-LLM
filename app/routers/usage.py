"""Usage stats and quota endpoints."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.middleware.auth import verify_token
from app.models.auth import Tenant, UsageLog
from app.schemas.auth import UsageStatsResponse

router = APIRouter(tags=["usage"])


def _get_quota(plan: str) -> int:
    return {
        "free": settings.usage_quota_free,
        "pro": settings.usage_quota_pro,
        "enterprise": settings.usage_quota_enterprise,
    }.get(plan, settings.usage_quota_free)


@router.get("/v1/usage/stats", response_model=UsageStatsResponse)
async def get_usage_stats(
    days: int = Query(30, ge=1, le=365),
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")

    tenant_result = await db.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = tenant_result.scalar_one_or_none()
    plan = tenant.plan if tenant else "free"
    quota = _get_quota(plan)

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    result = await db.execute(
        select(
            func.count(UsageLog.id),
            UsageLog.endpoint,
            func.date(UsageLog.created_at),
        )
        .where(
            and_(
                UsageLog.tenant_id == tenant_id,
                UsageLog.created_at >= cutoff,
            )
        )
        .group_by(UsageLog.endpoint, func.date(UsageLog.created_at))
    )
    rows = result.all()

    total = sum(r[0] for r in rows)
    by_endpoint: dict[str, int] = {}
    by_day: dict[str, int] = {}
    for count, endpoint, day in rows:
        by_endpoint[endpoint] = by_endpoint.get(endpoint, 0) + count
        day_str = str(day)
        by_day[day_str] = by_day.get(day_str, 0) + count

    remaining = max(0, quota - total)
    period_end = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    period_start = cutoff.strftime("%Y-%m-%d")

    return UsageStatsResponse(
        total_requests=total,
        by_endpoint=by_endpoint,
        by_day=by_day,
        remaining_quota=remaining,
        plan=plan,
        period_start=period_start,
        period_end=period_end,
    )


@router.get("/v1/usage/logs")
async def get_usage_logs(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")
    result = await db.execute(
        select(UsageLog)
        .where(UsageLog.tenant_id == tenant_id)
        .order_by(UsageLog.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    logs = result.scalars().all()
    return [
        {
            "id": log.id,
            "endpoint": log.endpoint,
            "method": log.method,
            "status_code": log.status_code,
            "latency_ms": log.latency_ms,
            "cost_usd": log.cost_usd,
            "ip_address": log.ip_address,
            "created_at": log.created_at.isoformat() if log.created_at else "",
        }
        for log in logs
    ]
