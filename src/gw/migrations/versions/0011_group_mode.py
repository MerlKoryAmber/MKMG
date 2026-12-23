"""ADR-0034: how the objects of a group are combined (any, all, not all, none)

Revision ID: 0011
Revises: 0010
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("object_groups", sa.Column("mode", sa.String(8), nullable=False, server_default="any"))


def downgrade() -> None:
    op.drop_column("object_groups", "mode")
