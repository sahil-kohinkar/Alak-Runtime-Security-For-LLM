"""Async database session and engine setup."""

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.benchmark import ProviderBenchmark  # noqa: F401
from app.compliance.contestation import Contestation  # noqa: F401
from app.config import settings
from app.events.store import OracleEvent  # noqa: F401
from app.fabrics.knowledge.power_graph_v2 import GraphDriftSnapshot, TemporalEdge  # noqa: F401
from app.fabrics.model.drift import DriftSnapshot  # noqa: F401
from app.fabrics.model.senate import DebateRound  # noqa: F401
from app.fabrics.trust.dhumavati import FailurePrediction  # noqa: F401

# Register all models so metadata.create_all picks them up
from app.fabrics.trust.feedback import FeedbackRecord  # noqa: F401
from app.fabrics.trust.versioning import DecisionVersion  # noqa: F401
from app.hooks import HookTrace  # noqa: F401
from app.invariants import InvariantViolation  # noqa: F401
from app.marketplace import MarketplacePackage  # noqa: F401
from app.models.auth import APIKey, Tenant, UsageLog, User  # noqa: F401
from app.models.billing import StripeCustomer  # noqa: F401
from app.models.decision import Base
from app.plugin import PluginManifest  # noqa: F401
from app.policy import Policy, PolicyEvaluationResult  # noqa: F401
from app.registry import ProviderHealth  # noqa: F401
from app.workflow.webhook import WebhookDelivery, WebhookSubscription  # noqa: F401

engine = create_async_engine(
    settings.database_url,
    echo=False,
    connect_args={"check_same_thread": False, "timeout": 30}
    if "sqlite" in settings.database_url
    else {},
    pool_pre_ping=True,
)


@event.listens_for(engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Enable WAL mode and busy timeout for SQLite — allows concurrent access."""
    if "sqlite" in settings.database_url:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=15000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA wal_autocheckpoint=1000")
        cursor.close()


async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncSession:
    async with async_session() as session:
        yield session
