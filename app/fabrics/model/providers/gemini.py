import time

import httpx

from app.config import settings
from app.fabrics.model.providers.base import BaseProvider, ModelResponse


class GeminiProvider(BaseProvider):
    def __init__(self, model: str = "gemini-2.0-flash"):
        self.model = model
        self.api_key = settings.gemini_api_key

    @property
    def cost_per_1k_input(self) -> float:
        return 0.000075

    @property
    def cost_per_1k_output(self) -> float:
        return 0.00030

    async def generate(self, prompt: str, context: str = "") -> ModelResponse:
        start = time.perf_counter()
        system_instruction = (
            "You are Alak, a Trust & Decision Intelligence system. "
            "Provide a clear, reasoned DECISION with a confidence percentage (0-100). "
            "Format: DECISION: <your answer>\nCONFIDENCE: <number>\nREASONING: <brief>"
        )
        contents = [
            {
                "parts": [
                    {
                        "text": f"Context:\n{context}\n\nQuestion:\n{prompt}"
                        if context
                        else prompt
                    }
                ]
            }
        ]

        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
                params={"key": self.api_key},
                json={
                    "system_instruction": {"parts": [{"text": system_instruction}]},
                    "contents": contents,
                    "generationConfig": {"temperature": 0.3, "maxOutputTokens": 1024},
                },
            )
            data = resp.json()

        elapsed = int((time.perf_counter() - start) * 1000)
        content = data["candidates"][0]["content"]["parts"][0]["text"]
        input_tokens = data.get("usageMetadata", {}).get("promptTokenCount", 0)
        output_tokens = data.get("usageMetadata", {}).get("candidatesTokenCount", 0)

        answer, confidence = self._parse(content)
        return ModelResponse(
            provider="gemini",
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
