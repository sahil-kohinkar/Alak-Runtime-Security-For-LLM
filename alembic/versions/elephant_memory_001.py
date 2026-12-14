"""Add threat_memory table for Elephant Memory persistent threat storage.

Revision ID: elephant_memory_001
Create Date: 2026-07-17
"""

from datetime import datetime, timezone

import sqlalchemy as sa

from alembic import op

revision = "elephant_memory_001"
down_revision = "3cfcb354bf81"


def upgrade():
    op.create_table(
        "threat_memory",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("prompt_hash", sa.String(64), unique=True, nullable=False, index=True),
        sa.Column("threat_score", sa.Float, nullable=False, default=0.0),
        sa.Column("reason", sa.String(500), default=""),
        sa.Column("fingerprint_hash", sa.String(64), default="", index=True),
        sa.Column("blocked_at", sa.DateTime, default=lambda: datetime.now(timezone.utc)),
    )


def downgrade():
    op.drop_table("threat_memory")
