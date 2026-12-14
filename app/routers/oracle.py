from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.di import get_fusion, get_graphify
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.mandala import mandala
from app.fabrics.knowledge.power_graph_v2 import PowerGraph
from app.fabrics.knowledge.story_genome_v2 import EmbeddingEngine
from app.fabrics.model.drift import DriftDetector
from app.fabrics.oracle.fusion import BeamformingFusion
from app.fabrics.trust.dhumavati import DhumavatiEngine
from app.fabrics.trust.feedback import FeedbackEngine
from app.fabrics.trust.ledger import TrustLedger
from app.fabrics.trust.versioning import DecisionVersioner
from app.invariants import SacredGeometry
from app.middleware.auth import verify_token
from app.middleware.logging import AuditLogger
from app.middleware.rate_limit import rate_limiter
from app.observability import observe_decision_complete, observe_decision_start
from app.policy import PolicyEngine
from app.repository import DecisionRepository
from app.schemas.oracle import OracleRequest, OracleResponse
from app.schemas.response import Envelope
from app.workflow.slack import SlackIntegration
from app.workflow.webhook import WebhookEngine

router = APIRouter(tags=["oracle"])


@router.post("/v1/oracle", response_model=OracleResponse)
async def oracle_decide(
    body: OracleRequest,
    request: Request,
    fusion: BeamformingFusion = Depends(get_fusion),
    db: AsyncSession = Depends(get_db),
    graphify: Graphify = Depends(get_graphify),
    token: dict = Depends(verify_token),
    _rl: None = Depends(rate_limiter),
):
    tenant_id = token.get("tenant_id", "default")
    fb = FeedbackEngine(db)
    fb_stats = await fb.get_stats()
    ctx = body.context or {}
    if fb_stats.get("total", 0) > 0:
        ctx["feedback_accuracy"] = fb_stats["accuracy"]

    observe_decision_start()

    result = await fusion.decide(query=body.prompt, context=ctx)
    result["tenant_id"] = tenant_id
    repo = DecisionRepository(db)
    await repo.save(result, tenant_id)

    await mandala.set(body.prompt, result, ctx)

    result["embedding"] = EmbeddingEngine.generate(result)

    policy_engine = PolicyEngine()
    policies = await policy_engine.get_policies()
    policy_result = policy_engine.evaluate(result, policies)
    await policy_engine.log_evaluation(result.get("decision_id", ""), policy_result)

    observe_decision_complete(
        result.get("latency_ms", 0),
        result.get("confidence", 0),
        result.get("risk", "unknown"),
        result.get("api_cost_usd", 0),
        len(result.get("model_consensus", [])),
    )
    if policy_result["block_required"]:
        result["blocked_by_policy"] = True
    if policy_result["hitl_required"]:
        result["hitl_escalated"] = True

    await AuditLogger.log_decision(request, result, result.get("latency_ms", 0))

    chain = TrustLedger.create_chain(result)
    result["trust_ledger"] = chain

    webhook = WebhookEngine(db)
    await webhook.dispatch(
        result.get("decision_id", ""),
        "decision.completed",
        {
            "answer": result.get("answer", "")[:200],
            "confidence": result.get("confidence", 0),
            "risk": result.get("risk", ""),
            "hitl_escalated": result.get("hitl_escalated", False),
        },
    )

    if getattr(settings, "slack_webhook_url", ""):
        slack = SlackIntegration()
        await slack.push_decision(result)

    geometry = SacredGeometry(db)
    invariant_result = geometry.validate(result)
    result["invariant_check"] = invariant_result

    pg = PowerGraph(graphify)
    await pg.create_decision_node(result)

    dhumavati = DhumavatiEngine()
    failure_prediction = dhumavati.predict(result)
    result["failure_prediction"] = failure_prediction
    await dhumavati._persist_prediction(result, failure_prediction)

    versioner = DecisionVersioner(db)
    await versioner.record_version(result)

    drift = DriftDetector(db)
    await drift.record(result)

    return result


@router.post("/v1/graph/search", response_model=Envelope, summary="Search knowledge graph")
async def graph_search(
    query: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    return Envelope(data=await graphify.search_relevant(query))
