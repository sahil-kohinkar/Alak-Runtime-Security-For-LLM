"""
Middleware Hooks — Post-Yantra Phase 3.

Formal interception points at every stage of the Oracle pipeline.
Each hook can: MODIFY data, BLOCK progression, or PASS through.

Pipeline: Before Request → Threat Scan → Policy Engine → Provider Router
         → LLM → Power Graph → Compliance → Audit → Response

Hook Chain: before_{stage} → execute stage → after_{stage}
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Awaitable, Callable

from sqlalchemy import Column, DateTime, String
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class HookAction(str, Enum):
    PASS = "pass"  # Let the stage proceed normally
    MODIFY = "modify"  # Modify the data and proceed
    BLOCK = "block"  # Stop the pipeline, return blocked response
    SKIP = "skip"  # Skip this stage entirely


class HookResult:
    """Result from a hook execution."""

    def __init__(
        self,
        action: HookAction = HookAction.PASS,
        data: dict | None = None,
        message: str = "",
    ):
        self.action = action
        self.data = data or {}
        self.message = message

    @property
    def blocked(self) -> bool:
        return self.action == HookAction.BLOCK


class HookTrace(Base):
    __tablename__ = "hook_traces"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    hook_stage = Column(String, nullable=False)
    hook_type = Column(String, nullable=False)  # before_threat, after_llm, etc.
    action = Column(String, default=HookAction.PASS.value)
    message = Column(String, default="")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


HookFn = Callable[[dict], Awaitable[HookResult]]


class HookPipeline:
    """Manages the hook chain for each Oracle pipeline stage."""

    PIPELINE_STAGES = [
        "request",  # Before/after request received
        "threat",  # Before/after threat scan
        "knowledge",  # Before/after knowledge graph
        "routing",  # Before/after provider routing
        "llm",  # Before/after LLM call
        "confidence",  # Before/after confidence calculation
        "risk",  # Before/after risk assessment
        "evidence",  # Before/after evidence gathering
        "compliance",  # Before/after compliance check
        "audit",  # Before/after audit logging
        "response",  # Before response sent
    ]

    def __init__(self, db: AsyncSession | None = None):
        self._before_hooks: dict[str, list[HookFn]] = {}
        self._after_hooks: dict[str, list[HookFn]] = {}
        self.db = db

    def on(self, stage: str, when: str = "before", handler: HookFn | None = None):
        """Register a hook handler. Use as decorator or direct call.
        stage: 'threat', 'llm', 'compliance', etc.
        when: 'before' or 'after'
        """

        def decorator(fn: HookFn):
            if when == "before":
                self._before_hooks.setdefault(stage, []).append(fn)
            else:
                self._after_hooks.setdefault(stage, []).append(fn)
            return fn

        if handler:
            return decorator(handler)
        return decorator

    async def run_before(
        self, stage: str, data: dict, decision_id: str = ""
    ) -> HookResult:
        """Run all 'before_{stage}' hooks. First BLOCK stops the chain."""
        hooks = self._before_hooks.get(stage, [])
        for hook in hooks:
            result = await hook(data)
            await self._trace(decision_id, f"before_{stage}", result)
            if result.blocked:
                return result
            data.update(result.data)
        return HookResult(HookAction.PASS, data)

    async def run_after(
        self, stage: str, data: dict, decision_id: str = ""
    ) -> HookResult:
        """Run all 'after_{stage}' hooks. All hooks run even if one MODIFIES."""
        hooks = self._after_hooks.get(stage, [])
        final = HookResult(HookAction.PASS, data)
        for hook in hooks:
            result = await hook(data)
            await self._trace(decision_id, f"after_{stage}", result)
            if result.blocked:
                final = result
                break
            data.update(result.data)
            final.data = data
        return final

    async def _trace(self, decision_id: str, hook_type: str, result: HookResult):
        if not self.db:
            return
        import uuid

        t = HookTrace(
            id=str(uuid.uuid4()),
            decision_id=decision_id,
            hook_stage=hook_type.split("_", 1)[-1] if "_" in hook_type else hook_type,
            hook_type=hook_type,
            action=result.action.value,
            message=result.message,
        )
        self.db.add(t)
        await self.db.commit()

    def stats(self) -> dict:
        return {
            "stages": len(self.PIPELINE_STAGES),
            "before_hooks": sum(len(v) for v in self._before_hooks.values()),
            "after_hooks": sum(len(v) for v in self._after_hooks.values()),
            "registered_stages": list(
                set(list(self._before_hooks.keys()) + list(self._after_hooks.keys()))
            ),
        }


# Singleton
hooks = HookPipeline()
