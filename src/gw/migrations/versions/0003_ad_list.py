"""stage 1b: AD address list downloaded on a schedule (ADR-0010)

Revision ID: 0003
Revises: 0002
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ad_addresses",
        sa.Column("address", sa.String(320), primary_key=True),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "ad_unknown",
        sa.Column("address", sa.String(320), primary_key=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ad_unknown_first_seen_at", "ad_unknown", ["first_seen_at"])
    op.create_table(
        "ad_sync_state",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("last_ok_at", sa.DateTime(timezone=True)),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text),
        sa.Column("address_count", sa.Integer, nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("ad_sync_state")
    op.drop_index("ix_ad_unknown_first_seen_at", table_name="ad_unknown")
    op.drop_table("ad_unknown")
    op.drop_table("ad_addresses")
