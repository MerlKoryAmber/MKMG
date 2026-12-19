"""stage 1b: messages.queue_id

Revision ID: 0002
Revises: 0001
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("messages", sa.Column("queue_id", sa.String(32), nullable=True))
    op.create_index("ix_messages_queue_id", "messages", ["queue_id"])


def downgrade() -> None:
    op.drop_index("ix_messages_queue_id", table_name="messages")
    op.drop_column("messages", "queue_id")
