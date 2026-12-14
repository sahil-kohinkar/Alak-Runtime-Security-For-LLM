from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.di import get_graphify
from app.fabrics.knowledge.counterfactual import CounterfactualEngine
from app.fabrics.knowledge.decay import DecayEngine
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.influence import InfluenceEngine
from app.fabrics.knowledge.ingest import GraphIngestionEngine
from app.fabrics.knowledge.power_graph_v2 import PowerGraph, PowerGraphV2
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["graph"])


@router.post("/v1/graph/ingest", response_model=Envelope, summary="Ingest text into graph")
async def graph_ingest(
    text: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = GraphIngestionEngine(graphify)
    return Envelope(data=await engine.ingest_text(text))


@router.get("/v1/graph/influence", response_model=Envelope, summary="Trace influence path")
async def graph_influence(
    target: str,
    source_hint: str = "",
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = InfluenceEngine(graphify)
    return Envelope(data=await engine.trace(target, source_hint or None))


@router.get("/v1/graph/top-influencers", response_model=Envelope, summary="Get top influencers")
async def top_influencers(
    limit: int = 10,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = InfluenceEngine(graphify)
    return Envelope(data=await engine.top_influencers(limit))


@router.get("/v1/graph/hidden-drivers", response_model=Envelope, summary="Find hidden drivers")
async def hidden_drivers(
    target: str,
    min_hops: int = 2,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = InfluenceEngine(graphify)
    return Envelope(data=await engine.hidden_drivers(target, min_hops))


@router.get("/v1/graph/decay", response_model=Envelope, summary="Get decaying relationships")
async def graph_decay(
    threshold: float = 0.5,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = DecayEngine(graphify)
    return Envelope(data=await engine.decaying_relationships(threshold))


@router.post("/v1/graph/decay/verify", response_model=Envelope, summary="Verify relationship freshness")
async def verify_relationship(
    source: str,
    target: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = DecayEngine(graphify)
    return Envelope(data=await engine.verify_relationship(source, target))


@router.get("/v1/graph/decay/predict", response_model=Envelope, summary="Predict relationship failure")
async def predict_decay(
    source: str,
    target: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = DecayEngine(graphify)
    return Envelope(data=await engine.predict_failure(source, target))


@router.post("/v1/graph/counterfactual", response_model=Envelope, summary="Analyze node removal impact")
async def counterfactual_node(
    node: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = CounterfactualEngine(graphify)
    return Envelope(data=await engine.remove_node_impact(node))


@router.post("/v1/graph/counterfactual/edge", response_model=Envelope, summary="Analyze edge removal impact")
async def counterfactual_edge(
    source: str,
    target: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = CounterfactualEngine(graphify)
    return Envelope(data=await engine.edge_removal_impact(source, target))


@router.get("/v1/graph/weakest-link", response_model=Envelope, summary="Find weakest link")
async def weakest_link(
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = CounterfactualEngine(graphify)
    return Envelope(data=await engine.weakest_link())


@router.post("/v1/graph/temporal-edge", response_model=Envelope, summary="Record temporal edge")
async def record_temporal_edge(
    source: str,
    target: str,
    relation: str = "RELATED_TO",
    weight: float = 0.5,
    confidence: float = 0.5,
    decay_rate: float = 0.02,
    graphify: Graphify = Depends(get_graphify),
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    pg = PowerGraphV2(graphify, db)
    return Envelope(data=await pg.record_temporal_edge(
        source, target, relation, weight, confidence, decay_rate
    ))


@router.get("/v1/graph/edge-history", response_model=Envelope, summary="Get edge history")
async def edge_history(
    source: str,
    target: str,
    graphify: Graphify = Depends(get_graphify),
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    pg = PowerGraphV2(graphify, db)
    return Envelope(data=await pg.get_edge_history(source, target))


@router.get("/v1/graph/drift", response_model=Envelope, summary="Detect graph drift")
async def graph_drift(
    graphify: Graphify = Depends(get_graphify),
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    pg = PowerGraphV2(graphify, db)
    return Envelope(data=await pg.detect_graph_drift())


@router.get("/v1/graph/influence-rankings", response_model=Envelope, summary="Get influence rankings")
async def influence_rankings(
    limit: int = 20,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    pg = PowerGraph(graphify)
    return Envelope(data=await pg.get_influence_rankings(limit))


@router.get("/v1/graph/dependencies", response_model=Envelope, summary="Trace decision dependencies")
async def graph_dependencies(
    decision_id: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    pg = PowerGraph(graphify)
    return Envelope(data=await pg.trace_dependencies(decision_id))


@router.get("/v1/graph/lineage", response_model=Envelope, summary="Get decision lineage")
async def decision_lineage(
    decision_id: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    pg = PowerGraph(graphify)
    return Envelope(data=await pg.get_decision_lineage(decision_id))
