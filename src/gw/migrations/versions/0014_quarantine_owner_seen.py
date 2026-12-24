"""ADR-0040: "read by the owner of the mailbox"; attachments held before are not reported all at once

Revision ID: 0014
Revises: 0013
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("quarantine_items", sa.Column("owner_seen_at", sa.DateTime(timezone=True), nullable=True))
    # until now attachments were in no letter: the first one must not list every one of them
    op.execute("UPDATE quarantine_items SET reported_at = CURRENT_TIMESTAMP "
               "WHERE kind = 'attachment' AND reported_at IS NULL")


def downgrade() -> None:
    op.drop_column("quarantine_items", "owner_seen_at")
