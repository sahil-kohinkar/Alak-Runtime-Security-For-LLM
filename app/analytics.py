"""
Analytics Engine — aggregates decision history for dashboard visualizations.
Pulls from existing DB tables: decisions, feedback, drift_snapshots, versions.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import Date, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.model.drift import DriftSnapshot
from app.fabrics.trust.feedback import FeedbackRecord
from app.fabrics.trust.versioning import DecisionVersion
from app.models.decision import Decision


async def get_analytics(db: AsyncSession) -> dict:
    """Aggregate all analytics data for the dashboard."""

    # ── Summary stats ──
    total = await db.scalar(select(func.count(Decision.id)))
    flagged = await db.scalar(
        select(func.count(Decision.id)).where(Decision.hitl_escalated == True)
    )

    avg_confidence = await db.scalar(select(func.avg(Decision.confidence))) or 0
    avg_latency = await db.scalar(select(func.avg(Decision.latency_ms))) or 0
    total_cost = await db.scalar(select(func.sum(Decision.api_cost_usd))) or 0

    # Feedback accuracy
    fb_total = await db.scalar(select(func.count(FeedbackRecord.id)))
    fb_correct = await db.scalar(
        select(func.count(FeedbackRecord.id)).where(FeedbackRecord.was_correct == True)
    )
    accuracy = round(fb_correct / fb_total * 100, 1) if fb_total > 0 else None

    summary = {
        "total_decisions": total or 0,
        "flagged": flagged or 0,
        "avg_confidence": round(avg_confidence, 1),
        "avg_latency_ms": round(avg_latency, 0),
        "total_cost_usd": round(total_cost, 4),
        "feedback_accuracy": accuracy,
        "feedback_count": fb_total or 0,
    }

    # ── Confidence over time (last 30 days, bucketed by day) ──
    thirty_days = datetime.now(timezone.utc) - timedelta(days=30)
    confidence_trend = await db.execute(
        select(
            cast(Decision.created_at, Date).label("day"),
            func.count(Decision.id).label("count"),
            func.avg(Decision.confidence).label("avg_conf"),
        )
        .where(Decision.created_at >= thirty_days)
        .group_by(cast(Decision.created_at, Date))
        .order_by("day")
    )
    trend = [
        {
            "date": str(row.day),
            "count": row.count,
            "avg_confidence": round(row.avg_conf, 1),
        }
        for row in confidence_trend
    ]

    # ── Risk distribution ──
    risk_dist = await db.execute(
        select(Decision.risk, func.count(Decision.id).label("count")).group_by(
            Decision.risk
        )
    )
    risk = {row.risk: row.count for row in risk_dist}
    risk_colors = {
        "low": "#4ADE80",
        "medium": "#FFCB47",
        "high": "#FF7733",
        "critical": "#FF3B4E",
    }

    # ── Threat score buckets (SQL-side aggregation) ──
    threat_buckets = {"safe": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    threat_result = await db.execute(
        select(
            func.sum(func.case((Decision.threat_score < 0.2, 1), else_=0)).label(
                "safe"
            ),
            func.sum(
                func.case((Decision.threat_score.between(0.2, 0.4), 1), else_=0)
            ).label("low"),
            func.sum(
                func.case((Decision.threat_score.between(0.4, 0.6), 1), else_=0)
            ).label("medium"),
            func.sum(
                func.case((Decision.threat_score.between(0.6, 0.8), 1), else_=0)
            ).label("high"),
            func.sum(func.case((Decision.threat_score >= 0.8, 1), else_=0)).label(
                "critical"
            ),
        )
    )
    row = threat_result.one_or_none()
    if row:
        threat_buckets["safe"] = row.safe or 0
        threat_buckets["low"] = row.low or 0
        threat_buckets["medium"] = row.medium or 0
        threat_buckets["high"] = row.high or 0
        threat_buckets["critical"] = row.critical or 0

    # ── Cost per model (from model_consensus JSON) ──
    cost_by_model: dict[str, float] = {}
    all_decisions = await db.execute(
        select(Decision.model_consensus, Decision.api_cost_usd)
    )
    for consensus, cost in all_decisions:
        if not consensus:
            continue
        try:
            votes = consensus if isinstance(consensus, list) else []
            cost_per_vote = (cost or 0) / max(len(votes), 1)
            for v in votes:
                provider = v.get("provider", "unknown")
                cost_by_model[provider] = cost_by_model.get(provider, 0) + cost_per_vote
        except Exception:
            pass
    model_costs = [
        {"model": k, "cost": round(v, 4)}
        for k, v in sorted(cost_by_model.items(), key=lambda x: -x[1])[:6]
    ]

    # ── Latest drift alerts ──
    latest_drift = await db.execute(
        select(DriftSnapshot).order_by(DriftSnapshot.created_at.desc()).limit(3)
    )
    drift = []
    for ds in latest_drift.scalars():
        drift.append(
            {
                "id": ds.id,
                "avg_confidence": round(ds.avg_confidence, 1),
                "avg_agreement": round(ds.avg_agreement, 2),
                "avg_latency_ms": round(ds.avg_latency_ms, 0),
                "hitl_rate": round(ds.hitl_rate, 2),
                "created_at": ds.created_at.isoformat() if ds.created_at else None,
            }
        )

    # ── Cold start domains (use domain column directly) ──
    domain_result = await db.execute(
        select(Decision.domain, func.count(Decision.id).label("count"))
        .where(Decision.domain.isnot(None))
        .group_by(Decision.domain)
    )
    cold_domains = []
    seen_domains = set()
    for row in domain_result:
        d = row.domain or "general"
        seen_domains.add(d)
        cold_domains.append({"domain": d, "count": row.count, "is_cold": row.count < 5})
    # Include known domains not yet seen
    for d in ["finance", "legal", "medical", "technology", "general"]:
        if d not in seen_domains:
            cold_domains.append({"domain": d, "count": 0, "is_cold": True})

    # ── Changed decisions (version changes) ──
    changed = await db.execute(
        select(func.count(DecisionVersion.id)).where(
            DecisionVersion.change_summary.like("%answer_changed%")
        )
    )
    answer_changes = await changed.scalar() or 0

    return {
        "summary": summary,
        "confidence_trend": trend,
        "risk_distribution": risk,
        "risk_colors": risk_colors,
        "threat_buckets": threat_buckets,
        "model_costs": model_costs,
        "drift_snapshots": drift,
        "cold_domains": cold_domains,
        "answer_changes": answer_changes,
    }
