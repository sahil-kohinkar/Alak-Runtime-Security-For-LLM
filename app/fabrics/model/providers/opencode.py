"""OpenCode Go provider — single class for all OpenAI-compatible Go models.

Models: deepseek-v4-flash, deepseek-v4-pro, mimo-v2.5, glm-5.2, kimi-k2.7, etc.
All use the same endpoint: POST https://opencode.ai/zen/go/v1/chat/completions
"""

import time

import httpx

from app.config import settings
from app.fabrics.model.providers.base import BaseProvider, ModelResponse


class OpenCodeProvider(BaseProvider):
    """Generic provider for any OpenAI-compatible OpenCode Go model.
    Pass the model ID on init: 'deepseek-v4-flash', 'mimo-v2.5', etc."""

    # Per-model pricing (per 1K tokens)
    PRICING = {
        "deepseek-v4-flash": (0.00014, 0.00028),
        "deepseek-v4-pro": (0.00174, 0.00348),
        "mimo-v2.5": (0.00014, 0.00028),
        "mimo-v2.5-pro": (0.00174, 0.00348),
        "glm-5.2": (0.00140, 0.00440),
        "glm-5.1": (0.00140, 0.00440),
        "kimi-k2.7": (0.00095, 0.00400),
        "kimi-k2.6": (0.00095, 0.00400),
        "minimax-m3": (0.00030, 0.00120),
        "qwen3.7-plus": (0.00040, 0.00160),
    }

    def __init__(self, model: str = "deepseek-v4-flash"):
        self.model = model
        self.api_key = settings.opencode_api_key
        self.base_url = settings.opencode_base_url

    @property
    def cost_per_1k_input(self) -> float:
        return self.PRICING.get(self.model, (0.00014, 0.00028))[0]

    @property
    def cost_per_1k_output(self) -> float:
        return self.PRICING.get(self.model, (0.00014, 0.00028))[1]

    async def generate(self, prompt: str, context: str = "") -> ModelResponse:
        start = time.perf_counter()
        system_msg = (
            "You are Alak, a Trust & Decision Intelligence system. "
            "Provide a clear, reasoned DECISION with a confidence percentage (0-100). "
            "Format: DECISION: <your answer>\nCONFIDENCE: <number>\nREASONING: <brief>"
        )
        messages = [
            {"role": "system", "content": system_msg},
            {
                "role": "user",
                "content": f"Context:\n{context}\n\nQuestion:\n{prompt}"
                if context
                else prompt,
            },
        ]

        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.model,
                    "messages": messages,
                    "temperature": 0.3,
                    "max_tokens": 1024,
                },
            )
            data = resp.json()

        elapsed = int((time.perf_counter() - start) * 1000)
        content = data["choices"][0]["message"]["content"]
        input_tokens = data.get("usage", {}).get("prompt_tokens", 0)
        output_tokens = data.get("usage", {}).get("completion_tokens", 0)

        answer, confidence = self._parse(content)
        return ModelResponse(
            provider=f"opencode:{self.model}",
            answer=answer,
            confidence=confidence,
            latency_ms=elapsed,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def _parse(self, content: str) -> tuple[str, float]:
        lines = content.strip().split("\n")
        answer = ""
        confidence = 70.0
        for line in lines:
            if line.upper().startswith("DECISION:"):
                answer = line.split(":", 1)[1].strip()
            elif line.upper().startswith("CONFIDENCE:"):
                try:
                    confidence = float(line.split(":", 1)[1].strip().replace("%", ""))
                except ValueError:
                    pass
        if not answer:
            answer = content.strip()
        return answer, min(confidence, 100.0)
