"""
Oracle Senate — Multi-Model Debate Engine.

Inspiration: The Roman Senate — "Not every voice deserves equal weight,
and truth emerges through structured critique, not simple voting."

Workflow:
  1. Initial Vote — each model proposes answer + confidence
  2. Critique Round — each model critiques every other model's answer
  3. Revision — models may revise their answers based on critiques
  4. Final Vote — re-vote with full debate context
  5. Consensus — weighted by reputation (historical accuracy)

This is a pure plugin — plugs into ConsensusEngine without changes.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, Integer, String
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.model.providers.base import ModelResponse
from app.models.decision import Base


class DebateRound(Base):
    __tablename__ = "debate_rounds"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    round_number = Column(Integer, default=1)
    model_name = Column(String, nullable=False)
    answer = Column(String, nullable=False)
    confidence = Column(Float, default=0)
    round_type = Column(
        String, default="initial_vote"
    )  # initial_vote, critique, revision, final_vote
    critique_target = Column(String, default="")  # Which model is being critiqued
    critique_text = Column(String, default="")  # The critique content
    revised_from = Column(String, default="")  # Previous answer if revised
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class OracleSenate:
    """Multi-model debate engine — models critique each other, revise, re-vote."""

    CRITIQUE_PROMPT = """You are participating in an Oracle Senate debate. Below are answers from other AI models to the same question.

ORIGINAL QUESTION: {question}

OTHER MODELS' ANSWERS:
{other_answers}

Your task: Critically evaluate each answer above. For each one, identify:
1. What assumptions does this answer make that might be wrong?
2. What evidence or reasoning is missing?
3. What alternative perspective should be considered?

Format your response as:
CRITIQUE OF MODEL A: <your critique>
CRITIQUE OF MODEL B: <your critique>"""

    REVISION_PROMPT = """You are participating in an Oracle Senate debate. You gave an initial answer, and other models have critiqued it.

ORIGINAL QUESTION: {question}
YOUR INITIAL ANSWER: {your_answer}
YOUR INITIAL CONFIDENCE: {your_confidence}%

CRITIQUES OF YOUR ANSWER:
{critiques}

Consider these critiques carefully. If you find them valid, revise your answer. If you stand by your original answer, explain why.

DECISION: <your final answer, revised or original>
CONFIDENCE: <number 0-100>
REVISED: <YES or NO>
REASONING: <why you changed or why you didn't>"""

    def __init__(self, consensus_engine, db: AsyncSession | None = None):
        self.consensus = consensus_engine
        self.db = db
        self.debate_rounds: list[dict] = []

    async def debate(
        self,
        question: str,
        context: str = "",
        models: list[str] | None = None,
        rounds: int = 1,
    ) -> dict:
        """Run the full Oracle Senate debate pipeline."""
        models = models or ["opencode-flash", "opencode-mimo", "opencode-pro"]

        # ── Round 1: Initial Vote ──
        initial_votes = await self.consensus.query_all(
            question, context, providers=models
        )
        await self._record_round("initial_vote", initial_votes, question)

        if rounds < 1:
            return self._build_result(initial_votes, question)

        # ── Round 2: Critique ──
        critiques = await self._critique_round(question, initial_votes, models)

        # ── Round 3: Revision ──
        revised_votes = await self._revision_round(
            question, initial_votes, critiques, models
        )

        # ── Round 4: Final Vote ──
        await self._record_round("final_vote", revised_votes, question)

        return self._build_result(revised_votes, question)

    async def _critique_round(
        self, question: str, votes: list[ModelResponse], models: list[str]
    ) -> dict[str, dict[str, str]]:
        """Each model critiques every other model's answer."""
        critiques: dict[str, dict[str, str]] = {}  # {critic: {target: critique_text}}

        for model_name in models:
            provider = self.consensus.get_provider(model_name)
            other_answers = ""
            for i, v in enumerate(votes):
                if v.provider != model_name:
                    other_answers += f"MODEL {chr(65 + i)}: {v.answer}\n"

            prompt = self.CRITIQUE_PROMPT.format(
                question=question, other_answers=other_answers
            )
            response = await provider.generate(prompt, "")

            # Parse critiques
            critiques[model_name] = {}
            for line in response.answer.split("\n"):
                line = line.strip()
                for i, v in enumerate(votes):
                    label = f"CRITIQUE OF MODEL {chr(65 + i)}:"
                    if line.upper().startswith(label):
                        critiques[model_name][v.provider] = line.split(":", 1)[
                            1
                        ].strip()

            await self._record_critique(model_name, response.answer, question)

        return critiques

    async def _revision_round(
        self,
        question: str,
        original_votes: list[ModelResponse],
        critiques: dict[str, dict[str, str]],
        models: list[str],
    ) -> list[ModelResponse]:
        """Models revise their answers based on critiques."""
        revised = []

        for v in original_votes:
            model_name = v.provider
            their_critiques = ""
            for critic, critique_map in critiques.items():
                if v.provider in critique_map:
                    their_critiques += f"From {critic}: {critique_map[v.provider]}\n"

            if not their_critiques:
                revised.append(v)
                continue

            provider = self.consensus.get_provider(model_name)
            prompt = self.REVISION_PROMPT.format(
                question=question,
                your_answer=v.answer,
                your_confidence=v.confidence,
                critiques=their_critiques,
            )
            response = await provider.generate(prompt, "")

            # Parse revision
            answer, confidence = self._parse_revision(response.answer)
            revised.append(
                ModelResponse(
                    provider=v.provider,
                    answer=answer or v.answer,
                    confidence=confidence or v.confidence,
                    latency_ms=response.latency_ms,
                )
            )

            await self._record_revision(
                model_name, v.answer, answer or v.answer, question
            )

        return revised

    async def _record_round(
        self, round_type: str, votes: list[ModelResponse], question: str
    ):
        import uuid

        for i, v in enumerate(votes):
            self.debate_rounds.append(
                {
                    "model": v.provider,
                    "answer": v.answer,
                    "confidence": v.confidence,
                    "round": round_type,
                }
            )
            if self.db:
                d = DebateRound(
                    id=str(uuid.uuid4()),
                    decision_id=hash(question) % 10**12,
                    round_number=len(self.debate_rounds),
                    model_name=v.provider,
                    answer=v.answer,
                    confidence=v.confidence,
                    round_type=round_type,
                )
                self.db.add(d)
        if self.db:
            await self.db.commit()

    async def _record_critique(self, model: str, critique_text: str, question: str):
        self.debate_rounds.append({"model": model, "answer": "", "round": "critique"})
        if self.db:
            import uuid

            d = DebateRound(
                id=str(uuid.uuid4()),
                decision_id=hash(question) % 10**12,
                round_number=len(self.debate_rounds),
                model_name=model,
                answer="",
                confidence=0,
                round_type="critique",
                critique_text=critique_text,
            )
            self.db.add(d)
            await self.db.commit()

    async def _record_revision(
        self, model: str, from_answer: str, to_answer: str, question: str
    ):
        import uuid

        changed = from_answer != to_answer
        self.debate_rounds.append(
            {
                "model": model,
                "answer": to_answer,
                "round": "revision",
                "changed": changed,
                "from": from_answer[:80],
                "to": to_answer[:80],
            }
        )
        if self.db:
            d = DebateRound(
                id=str(uuid.uuid4()),
                decision_id=hash(question) % 10**12,
                round_number=len(self.debate_rounds),
                model_name=model,
                answer=to_answer,
                confidence=0,
                round_type="revision",
                revised_from=from_answer,
            )
            self.db.add(d)
            await self.db.commit()

    def _build_result(self, votes: list[ModelResponse], question: str) -> dict:
        agreement = self.consensus.compute_agreement(votes)
        answer = self.consensus.resolve_answer(votes)
        cost = self.consensus.estimate_cost(votes)

        return {
            "question": question,
            "answer": answer,
            "agreement": agreement,
            "votes": [
                {"model": v.provider, "answer": v.answer, "confidence": v.confidence}
                for v in votes
            ],
            "debate_rounds": self.debate_rounds,
            "total_rounds": len(set(r.get("round", "") for r in self.debate_rounds)),
            "cost": round(cost, 6),
        }

    @staticmethod
    def _parse_revision(content: str) -> tuple[str | None, float | None]:
        answer = None
        confidence = None
        for line in content.strip().split("\n"):
            if line.upper().startswith("DECISION:"):
                answer = line.split(":", 1)[1].strip()
            elif line.upper().startswith("CONFIDENCE:"):
                try:
                    confidence = float(line.split(":", 1)[1].strip().replace("%", ""))
                except ValueError:
                    pass
        return answer, confidence
