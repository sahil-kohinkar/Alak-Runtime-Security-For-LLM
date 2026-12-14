"""
Example Trust Plugin — demonstrates the OraclePlugin interface.
This plugin logs every decision and can modify confidence thresholds.
"""
from app.plugin import OraclePlugin


class TrustLoggerPlugin(OraclePlugin):
    name = "trust_logger"
    version = "0.1.0"
    plugin_type = "trust"
    author = "Alak"
    description = "Logs every decision and applies custom confidence thresholds"

    async def on_init(self):
        await super().on_init()
        self.min_confidence = self.get_config("min_confidence", 55)

    async def on_decision_completed(self, result: dict) -> dict:
        confidence = result.get("confidence", 0)
        risk = result.get("risk", "unknown")

        if confidence < self.min_confidence:
            result["hitl_escalated"] = True

        return result
