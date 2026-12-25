"""ADR-0046: senders of outgoing mail over their limit

Revision ID: 0019
Revises: 0018
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "sender_blocks",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("sender", sa.String(320), nullable=False, unique=True),
        sa.Column("action", sa.String(8), nullable=False),
        sa.Column("since", TZ, nullable=False),
        sa.Column("last_at", TZ, nullable=False),
        sa.Column("recipients", sa.Integer, nullable=False),
        sa.Column("minutes", sa.Integer, nullable=False),
        sa.Column("notified_at", TZ),
    )


def downgrade() -> None:
    op.drop_table("sender_blocks")
