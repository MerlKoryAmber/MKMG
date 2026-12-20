"""stage 7: labels for the shadow model

Revision ID: 0007
Revises: 0006
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "labels",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("gw_id", sa.String(32), nullable=False, unique=True),
        sa.Column("label", sa.String(8), nullable=False),
        sa.Column("source", sa.String(320), nullable=False),
        sa.Column("at", TZ, nullable=False),
        sa.Column("received_at", TZ, nullable=False),
        sa.Column("features", sa.Text, nullable=False),
        sa.Column("features_version", sa.Integer, nullable=False),
        sa.CheckConstraint("label IN ('spam', 'ham')", name="ck_labels_label"),
    )
    op.create_index("ix_labels_received_at", "labels", ["received_at"])


def downgrade() -> None:
    op.drop_table("labels")
