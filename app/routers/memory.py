from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.fabrics.knowledge.decision_memory import DecisionMemory
from app.fabrics.knowledge.mandala import mandala
from app.fabrics.knowledge.story_genome import StoryGenome
from app.fabrics.knowledge.story_genome_v2 import StoryGenomeV2
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["memory"])


@router.get("/v1/memory/mandala", response_model=Envelope, summary="Get Mandala cache stats")
async def mandala_stats(_: dict = Depends(verify_token)):
    return Envelope(data=await mandala.stats())


@router.get("/v1/memory/similar-v2", response_model=Envelope, summary="Find similar via embeddings V2")
async def find_similar_embeddings(
    query: str,
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = StoryGenomeV2(db)
    return Envelope(data=await engine.find_similar(query))


@router.post("/v1/memory/populate-embeddings", response_model=Envelope, summary="Populate embeddings")
async def populate_embeddings(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = StoryGenomeV2(db)
    return Envelope(data=await engine.populate_embeddings())


@router.get("/v1/memory/patterns-v2", response_model=Envelope, summary="Detect patterns V2")
async def patterns_v2(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = StoryGenomeV2(db)
    return Envelope(data=await engine.detect_patterns_v2())


@router.get("/v1/memory/patterns", response_model=Envelope, summary="Detect narrative patterns")
async def narrative_patterns(
    domain: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    genome = StoryGenome(db)
    return Envelope(data=await genome.detect_patterns(domain or None))


@router.get("/v1/memory/similar", response_model=Envelope, summary="Find similar decisions")
async def similar_decisions(
    query: str,
    domain: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    genome = StoryGenome(db)
    return Envelope(data=await genome.find_similar(query))


@router.get("/v1/memory/recall", response_model=Envelope, summary="Recall past decision")
async def recall_decision(
    query: str,
    domain: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    memory = DecisionMemory(db)
    return Envelope(data=await memory.recall(query, domain or None))


@router.get("/v1/memory/summary", response_model=Envelope, summary="Get memory summary")
async def memory_summary(
    domain: str = "",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    memory = DecisionMemory(db)
    return Envelope(data=await memory.pattern_summary(domain or None))
