"""
Marketplace — Post-Yantra Phase 7.

Package registry for installable domain/vertical packs.
Each package contains: graph schema, policies, prompt templates,
compliance rules, risk models, evidence models, story patterns.

Third parties can publish Oracle packages independently.
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class MarketplacePackage(Base):
    __tablename__ = "marketplace_packages"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False, index=True)
    version = Column(String, default="1.0.0")
    category = Column(
        String, nullable=False
    )  # finance, legal, medical, cybersecurity, etc.
    author = Column(String, default="")
    description = Column(String, default="")
    graph_schema = Column(
        JSON, default=list
    )  # [{source, target, relation, weight, confidence}]
    policies = Column(JSON, default=list)  # [{name, type, condition, action, priority}]
    prompt_templates = Column(JSON, default=list)  # [{name, template, domain}]
    compliance_rules = Column(JSON, default=list)  # [{framework, rule, threshold}]
    risk_models = Column(
        JSON, default=dict
    )  # {domain_sensitivity, confidence_caps, etc.}
    install_count = Column(JSON, default=0)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class Marketplace:
    """Package registry and installer for domain verticals."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def publish(
        self,
        name: str,
        category: str,
        version: str = "1.0.0",
        author: str = "",
        description: str = "",
        graph_schema: list | None = None,
        policies: list | None = None,
    ) -> dict:
        import uuid

        pkg = MarketplacePackage(
            id=str(uuid.uuid4()),
            name=name,
            version=version,
            category=category,
            author=author,
            description=description,
            graph_schema=graph_schema or [],
            policies=policies or [],
        )
        self.db.add(pkg)
        await self.db.commit()
        return {
            "id": pkg.id,
            "name": pkg.name,
            "category": pkg.category,
            "version": pkg.version,
        }

    async def install(self, package_name: str, graphify) -> dict:
        """Install a marketplace package into the running Oracle."""
        result = await self.db.execute(
            select(MarketplacePackage).where(MarketplacePackage.name == package_name)
        )
        pkg = result.scalar_one_or_none()
        if not pkg:
            return {"status": "not_found"}

        # Load graph schema
        added = 0
        for edge in pkg.graph_schema or []:
            await graphify.add_fact(
                edge.get("source", ""),
                edge.get("target", ""),
                edge.get("relation", "RELATED_TO"),
                confidence=edge.get("confidence", 0.8),
                weight=edge.get("weight", 0.5),
            )
            added += 1

        # Register policies
        from app.policy import PolicyEngine

        pe = PolicyEngine(self.db)
        for pol in pkg.policies or []:
            await pe.add_policy(
                pol.get("name", ""),
                pol.get("type", "custom"),
                pol.get("condition", "*"),
                pol.get("action", "allow"),
                pol.get("priority", "medium"),
            )

        pkg.install_count = (pkg.install_count or 0) + 1
        await self.db.commit()

        return {
            "status": "installed",
            "package": package_name,
            "edges_added": added,
            "policies_added": len(pkg.policies or []),
        }

    async def list_packages(self, category: str | None = None) -> list[dict]:
        query = select(MarketplacePackage).order_by(
            MarketplacePackage.install_count.desc()
        )
        if category:
            query = query.where(MarketplacePackage.category == category)
        result = await self.db.execute(query)
        return [
            {
                "name": p.name,
                "version": p.version,
                "category": p.category,
                "author": p.author,
                "description": p.description,
                "installs": p.install_count or 0,
            }
            for p in result.scalars().all()
        ]

    async def seed_defaults(self):
        """Seed the marketplace with built-in domain packs."""
        defaults = [
            {
                "name": "finance-pack",
                "category": "finance",
                "description": "Banking, RBI, SEC, GDPR compliance",
                "graph_schema": [
                    {
                        "source": "rbi",
                        "target": "financial_data",
                        "relation": "regulates",
                        "weight": 0.95,
                        "confidence": 0.92,
                    }
                ],
                "policies": [
                    {
                        "name": "Finance High Risk",
                        "type": "compliance",
                        "condition": "risk_label == high AND domain == finance",
                        "action": "require_human_approval",
                        "priority": "critical",
                    }
                ],
            },
            {
                "name": "legal-pack",
                "category": "legal",
                "description": "Contract law, IP, NDA, GDPR, CCPA",
                "graph_schema": [
                    {
                        "source": "gdpr",
                        "target": "data_processor",
                        "relation": "regulates",
                        "weight": 0.95,
                        "confidence": 0.90,
                    }
                ],
                "policies": [
                    {
                        "name": "Legal High Risk",
                        "type": "compliance",
                        "condition": "risk_label == high AND domain == legal",
                        "action": "require_human_approval",
                        "priority": "critical",
                    }
                ],
            },
            {
                "name": "medical-pack",
                "category": "medical",
                "description": "HIPAA, FDA, clinical trials, patient data",
                "graph_schema": [
                    {
                        "source": "hipaa",
                        "target": "phi",
                        "relation": "protects",
                        "weight": 0.98,
                        "confidence": 0.95,
                    }
                ],
                "policies": [
                    {
                        "name": "Medical Critical",
                        "type": "compliance",
                        "condition": "domain == medical",
                        "action": "require_human_approval",
                        "priority": "critical",
                    }
                ],
            },
        ]
        for d in defaults:
            existing = await self.db.execute(
                select(MarketplacePackage).where(MarketplacePackage.name == d["name"])
            )
            if not existing.scalar_one_or_none():
                await self.publish(**d)
