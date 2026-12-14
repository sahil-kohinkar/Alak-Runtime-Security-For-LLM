from datetime import datetime, timezone

import structlog
from fastapi import Request

structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.stdlib.BoundLogger,
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger("alak")


class AuditLogger:
    """Structured audit logging for all decisions."""

    @staticmethod
    async def log_decision(request: Request, response_data: dict, latency_ms: int):
        logger.info(
            "decision_created",
            extra={
                "decision_id": response_data.get("decision_id"),
                "query": response_data.get("query", "")[:200],
                "confidence": response_data.get("confidence"),
                "risk": response_data.get("risk"),
                "threat_score": response_data.get("threat_assessment", {}).get(
                    "overall_threat_score"
                ),
                "hitl_escalated": response_data.get("hitl_escalated"),
                "latency_ms": latency_ms,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    @staticmethod
    async def log_threat_block(request: Request, threat_result: dict):
        logger.warning(
            "threat_blocked",
            extra={
                "overall_threat_score": threat_result.get("overall_threat_score"),
                "prompt_injection": threat_result.get("prompt_injection"),
                "jailbreak": threat_result.get("jailbreak"),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
