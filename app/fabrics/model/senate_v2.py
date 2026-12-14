"""
Oracle Senate V2 — Yantra Phase 6.

Adversarial multi-model debate with Proposer, Critic, Defender, Judge roles.
Upgrades from cooperative critique to structured adversarial reasoning.

Flow: Proposal → Attack → Defense → Judgment → Consensus
"""

from app.fabrics.model.consensus import ConsensusEngine


class OracleSenateV2:
    """Adversarial debate engine with role-based reasoning."""

    ATTACK_PROMPT = """You are an adversarial Critic in the Oracle Senate. Your role is to find FLAWS in the proposed answer.

PROPOSAL: {proposal}
ORIGINAL QUESTION: {question}

Task: Identify logical flaws, missing evidence, risky assumptions, blind spots, and counter-arguments. Be ruthless.

FLAWS FOUND:
1. """

    DEFENSE_PROMPT = """You are a Defender in the Oracle Senate. Your role is to defend the proposal against attacks.

ORIGINAL PROPOSAL: {proposal}
ATTACK AGAINST YOU: {attack}

Task: Address each flaw. Refute what's wrong. Acknowledge what's valid. Strengthen the proposal.

DEFENSE:"""

    JUDGMENT_PROMPT = """You are the Judge in the Oracle Senate. Your role is to weigh the proposal, attack, and defense.

ORIGINAL QUESTION: {question}
PROPOSAL: {proposal}
ATTACK: {attack}
DEFENSE: {defense}

Task: Render a final verdict. Consider:
- Which points from the attack were valid?
- Did the defense adequately address concerns?
- What is the modified final answer?

DECISION: <your final answer>
CONFIDENCE: <number 0-100>
VERDICT: <UPHELD | MODIFIED | OVERTURNED>
REASONING: <brief>"""

    def __init__(self, consensus: ConsensusEngine):
        self.consensus = consensus

    async def debate(
        self,
        question: str,
        context: str = "",
        proposer_model: str = "opencode-pro",
        critic_model: str = "opencode-flash",
        defender_model: str = "opencode-mimo",
        judge_model: str = "opencode-pro",
    ) -> dict:
        """Run full adversarial debate with all 4 roles."""

        # Phase 1: Proposal
        proposer = self.consensus.get_provider(proposer_model)
        proposal_resp = await proposer.generate(question, context)
        proposal = proposal_resp.answer

        # Phase 2: Attack
        critic = self.consensus.get_provider(critic_model)
        attack_prompt = self.ATTACK_PROMPT.format(proposal=proposal, question=question)
        attack_resp = await critic.generate(attack_prompt, "")
        attack = attack_resp.answer

        # Phase 3: Defense
        defender = self.consensus.get_provider(defender_model)
        defense_prompt = self.DEFENSE_PROMPT.format(proposal=proposal, attack=attack)
        defense_resp = await defender.generate(defense_prompt, "")
        defense = defense_resp.answer

        # Phase 4: Judgment
        judge = self.consensus.get_provider(judge_model)
        judgment_prompt = self.JUDGMENT_PROMPT.format(
            question=question,
            proposal=proposal,
            attack=attack,
            defense=defense,
        )
        judgment_resp = await judge.generate(judgment_prompt, "")
        judgment = judgment_resp.answer

        # Parse verdict
        verdict = self._parse_verdict(judgment)
        final_answer = verdict["answer"] or proposal
        final_confidence = verdict["confidence"] or proposal_resp.confidence

        cost = self.consensus.estimate_cost(
            [proposal_resp, attack_resp, defense_resp, judgment_resp]
        )

        return {
            "question": question,
            "answer": final_answer,
            "confidence": final_confidence,
            "verdict": verdict["verdict"],
            "debate": {
                "proposal": {
                    "model": proposer_model,
                    "answer": proposal[:300],
                    "confidence": proposal_resp.confidence,
                },
                "attack": {"model": critic_model, "critique": attack[:300]},
                "defense": {"model": defender_model, "response": defense[:300]},
                "judgment": {
                    "model": judge_model,
                    "verdict": verdict["verdict"],
                    "reasoning": judgment[:300],
                },
            },
            "cost": round(cost, 6),
        }

    @staticmethod
    def _parse_verdict(judgment: str) -> dict:
        answer = None
        confidence = None
        verdict = "UPHELD"

        for line in judgment.strip().split("\n"):
            if line.upper().startswith("DECISION:"):
                answer = line.split(":", 1)[1].strip()
            elif line.upper().startswith("CONFIDENCE:"):
                try:
                    confidence = float(line.split(":", 1)[1].strip().replace("%", ""))
                except ValueError:
                    pass
            elif line.upper().startswith("VERDICT:"):
                v = line.split(":", 1)[1].strip().upper()
                for vt in ["OVERTURNED", "MODIFIED", "UPHELD"]:
                    if vt in v:
                        verdict = vt
                        break

        return {"answer": answer, "confidence": confidence, "verdict": verdict}
