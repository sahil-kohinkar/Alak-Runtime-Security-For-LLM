"""Alembic environment config — async SQLAlchemy."""

import asyncio
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context
from app.benchmark import ProviderBenchmark  # noqa: F401
from app.compliance.contestation import Contestation  # noqa: F401
from app.config import settings
from app.events.store import OracleEvent  # noqa: F401
from app.fabrics.knowledge.power_graph_v2 import GraphDriftSnapshot, TemporalEdge  # noqa: F401
from app.fabrics.model.drift import DriftSnapshot  # noqa: F401
from app.fabrics.model.senate import DebateRound  # noqa: F401
from app.fabrics.trust.dhumavati import FailurePrediction  # noqa: F401

# Register all models so autogenerate detects them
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

config = context.config
config.set_main_option("sqlalchemy.url", settings.database_url)

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url, target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"}
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    config_section = config.get_section(config.config_ini_section, {})
    connectable = async_engine_from_config(config_section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
