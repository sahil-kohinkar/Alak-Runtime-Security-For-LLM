import asyncio

from app.fabrics.model.providers.base import BaseProvider, ModelResponse
from app.fabrics.model.providers.claude import ClaudeProvider
from app.fabrics.model.providers.gemini import GeminiProvider
from app.fabrics.model.providers.openai import OpenAIProvider
from app.fabrics.model.providers.opencode import OpenCodeProvider


class ConsensusEngine:
    """Multi-model consensus: queries multiple LLMs in parallel,
    detects agreement/disagreement, and resolves ties."""

    def __init__(self):
        self._providers: dict[str, BaseProvider] = {}

    def register(self, name: str, provider: BaseProvider):
        self._providers[name] = provider

    def get_provider(self, name: str) -> BaseProvider:
        if name not in self._providers:
            if name == "openai":
                self._providers[name] = OpenAIProvider()
            elif name == "claude":
                self._providers[name] = ClaudeProvider()
            elif name == "gemini":
                self._providers[name] = GeminiProvider()
            elif name in ("opencode-flash", "deepseek-v4-flash"):
                self._providers[name] = OpenCodeProvider("deepseek-v4-flash")
            elif name in ("opencode-pro", "deepseek-v4-pro"):
                self._providers[name] = OpenCodeProvider("deepseek-v4-pro")
            elif name in ("opencode-mimo", "mimo-v2.5"):
                self._providers[name] = OpenCodeProvider("mimo-v2.5")
            elif name.startswith("opencode:"):
                model = name.split(":", 1)[1]
                self._providers[name] = OpenCodeProvider(model)
            else:
                raise ValueError(f"Unknown provider: {name}")
        return self._providers[name]

    async def _query_single(
        self, name: str, prompt: str, context: str
    ) -> ModelResponse:
        provider = self.get_provider(name)
        return await provider.generate(prompt, context)

    async def query_all(
        self, prompt: str, context: str = "", providers: list[str] | None = None
    ) -> list[ModelResponse]:
        names = (
            providers
            or list(self._providers.keys())
            or ["opencode-flash", "opencode-mimo", "opencode-pro"]
        )
        tasks = [self._query_single(n, prompt, context) for n in names]
        return list(await asyncio.gather(*tasks, return_exceptions=False))

    def compute_agreement(self, responses: list[ModelResponse]) -> float:
        """Calculate how well models agree. 1.0 = perfect agreement."""
        if len(responses) < 2:
            return 1.0

        answers = [r.answer.lower().strip() for r in responses]
        unique = set(answers)

        if len(unique) == 1:
            return 1.0

        from collections import Counter

        majority_count = Counter(answers).most_common(1)[0][1]
        return majority_count / len(answers)

    def resolve_answer(self, responses: list[ModelResponse]) -> str:
        """Pick the majority answer. If tie, use the highest-confidence vote."""
        if not responses:
            return "Unable to determine"

        from collections import Counter

        answers = [r.answer for r in responses]
        counts = Counter(answers)
        top = counts.most_common()

        if len(top) == 1 or top[0][1] > top[1][1]:
            return top[0][0]

        # Tie: pick highest confidence among tied answers
        tied_answers = {a for a, c in top if c == top[0][1]}
        best = max(
            [r for r in responses if r.answer in tied_answers],
            key=lambda r: r.confidence,
        )
        return best.answer

    def estimate_cost(self, responses: list[ModelResponse]) -> float:
        total = 0.0
        for r in responses:
            provider = self.get_provider(r.provider)
            total += (r.input_tokens / 1000) * provider.cost_per_1k_input
            total += (r.output_tokens / 1000) * provider.cost_per_1k_output
        return total
