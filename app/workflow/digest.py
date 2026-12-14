"""
Email Digest Engine — daily/weekly decision summaries.

Generates HTML email-ready digests from recent decisions.
For production, wire to SendGrid/Mailgun/Amazon SES.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Decision


class DigestEngine:
    """Generates decision digests for email delivery."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def generate(self, period: str = "daily", max_items: int = 10) -> dict:
        """Generate a digest of recent decisions.
        period: 'daily' (last 24h) or 'weekly' (last 7 days)"""
        since = datetime.now(timezone.utc) - timedelta(
            days=1 if period == "daily" else 7
        )

        result = await self.db.execute(
            select(Decision)
            .where(Decision.created_at >= since)
            .order_by(Decision.created_at.desc())
            .limit(max_items)
        )
        decisions = result.scalars().all()

        if not decisions:
            return {
                "period": period,
                "total": 0,
                "decisions": [],
                "generated_at": datetime.now(timezone.utc).isoformat(),
            }

        flagged = [d for d in decisions if d.hitl_escalated]
        risks = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for d in decisions:
            risks[d.risk] = risks.get(d.risk, 0) + 1

        items = []
        for d in decisions:
            items.append(
                {
                    "id": d.id,
                    "query": d.query[:200] if d.query else "",
                    "answer": d.answer[:150] if d.answer else "",
                    "confidence": d.confidence,
                    "risk": d.risk,
                    "hitl_escalated": d.hitl_escalated,
                    "cost": d.api_cost_usd,
                    "latency_ms": d.latency_ms,
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                }
            )

        return {
            "period": period,
            "total": len(decisions),
            "flagged_count": len(flagged),
            "risk_distribution": risks,
            "avg_confidence": round(
                sum(d.confidence for d in decisions) / len(decisions), 1
            ),
            "total_cost": round(sum(d.api_cost_usd for d in decisions), 6),
            "decisions": items,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    def render_html(self, digest_data: dict) -> str:
        """Render digest as HTML email body."""
        if digest_data["total"] == 0:
            return f"<p>No decisions in the last {digest_data['period']} period.</p>"

        rows = ""
        for d in digest_data["decisions"]:
            risk_color = {
                "low": "#4ADE80",
                "medium": "#FFCB47",
                "high": "#FF7733",
                "critical": "#FF3B4E",
            }
            color = risk_color.get(d["risk"], "#999")
            flag = " ⚠️" if d["hitl_escalated"] else ""
            rows += f"""
            <tr>
                <td style="padding:8px;border-bottom:1px solid #333;font-size:13px;color:#F0F0F0">{d["query"]}{flag}</td>
                <td style="padding:8px;border-bottom:1px solid #333;font-size:13px;color:#B9FF66">{d["answer"]}</td>
                <td style="padding:8px;border-bottom:1px solid #333;font-size:12px;color:{color}">{d["risk"].upper()}</td>
                <td style="padding:8px;border-bottom:1px solid #333;font-size:12px;color:#999">{d["confidence"]}%</td>
            </tr>"""

        return f"""
        <html><body style="background:#090909;color:#F0F0F0;font-family:Arial,sans-serif;padding:20px">
        <h2 style="color:#B9FF66">Alak — {digest_data["period"].title()} Digest</h2>
        <p style="color:#999">
            {digest_data["total"]} decisions | {digest_data["flagged_count"]} flagged |
            Avg confidence: {digest_data["avg_confidence"]}% | Cost: ${digest_data["total_cost"]:.4f}
        </p>
        <table style="width:100%;border-collapse:collapse;margin-top:12px">
            <tr style="background:#171717">
                <th style="padding:8px;text-align:left;color:#5A5A5A;font-size:11px">QUERY</th>
                <th style="padding:8px;text-align:left;color:#5A5A5A;font-size:11px">ANSWER</th>
                <th style="padding:8px;text-align:left;color:#5A5A5A;font-size:11px">RISK</th>
                <th style="padding:8px;text-align:left;color:#5A5A5A;font-size:11px">CONF</th>
            </tr>
            {rows}
        </table>
        <p style="color:#5A5A5A;font-size:11px;margin-top:16px">
            Generated {digest_data["generated_at"]} | <a href="http://localhost:8000/dashboard" style="color:#B9FF66">View Dashboard</a>
        </p>
        </body></html>"""
