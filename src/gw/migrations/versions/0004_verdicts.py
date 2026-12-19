"""stage 2: verdicts of the checks

Revision ID: 0004
Revises: 0003
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "verdicts",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("gw_id", sa.String(32), sa.ForeignKey("messages.gw_id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("result", sa.String(32), nullable=False),
        sa.Column("score", sa.Float),
        sa.Column("detail", sa.Text),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_verdicts_gw_id", "verdicts", ["gw_id"])


def downgrade() -> None:
    op.drop_index("ix_verdicts_gw_id", table_name="verdicts")
    op.drop_table("verdicts")
