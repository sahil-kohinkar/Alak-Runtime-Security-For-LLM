from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class ModelResponse:
    provider: str
    answer: str
    confidence: float
    latency_ms: int
    input_tokens: int = 0
    output_tokens: int = 0


class BaseProvider(ABC):
    """Abstract base for all LLM providers."""

    @abstractmethod
    async def generate(self, prompt: str, context: str = "") -> ModelResponse: ...

    @property
    @abstractmethod
    def cost_per_1k_input(self) -> float: ...

    @property
    @abstractmethod
    def cost_per_1k_output(self) -> float: ...
