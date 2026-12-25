"""ADR-0042: a held message with a found virus is in the virus quarantine; mailboxes in any case of letters

Revision ID: 0016
Revises: 0015
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # the API looks for a mailbox whatever the case of its letters
    op.create_index("ix_quarantine_items_mailbox", "quarantine_items", [sa.text("lower(recipient)")])
    op.execute("UPDATE quarantine_items SET kind = 'virus' WHERE state = 'held' AND kind <> 'virus' "
               "AND EXISTS (SELECT 1 FROM verdicts v WHERE v.gw_id = quarantine_items.gw_id "
               "AND v.source = 'antivirus' AND v.result = 'virus') "
               "AND NOT EXISTS (SELECT 1 FROM quarantine_items o WHERE o.gw_id = quarantine_items.gw_id "
               "AND o.recipient = quarantine_items.recipient AND o.id <> quarantine_items.id)")


def downgrade() -> None:
    op.drop_index("ix_quarantine_items_mailbox", "quarantine_items")
