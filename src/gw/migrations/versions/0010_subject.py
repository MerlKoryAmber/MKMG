"""ADR-0025: the subject of a message in the Tracking Center

Revision ID: 0010
Revises: 0009
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("messages", sa.Column("subject", sa.Text, nullable=True))


def downgrade() -> None:
    op.drop_column("messages", "subject")
