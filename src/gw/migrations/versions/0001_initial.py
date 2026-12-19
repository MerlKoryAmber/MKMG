"""stage 1a: messages, recipients, settings, audit

Revision ID: 0001
Revises:
Create Date: 2026-12-19
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "messages",
        sa.Column("gw_id", sa.String(32), primary_key=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("direction", sa.String(3), nullable=False),
        sa.Column("client_ip", sa.String(45)),
        sa.Column("env_from", sa.String(998)),
        sa.Column("size", sa.BigInteger),
        sa.Column("path", sa.Text),
        sa.Column("outcome", sa.String(32)),
        sa.CheckConstraint("direction IN ('in', 'out')", name="ck_messages_direction"),
    )
    op.create_index("ix_messages_received_at", "messages", ["received_at"])
    op.create_index("ix_messages_env_from", "messages", ["env_from"])

    op.create_table(
        "recipients",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("gw_id", sa.String(32), sa.ForeignKey("messages.gw_id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("address", sa.String(320), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
    )
    op.create_index("ix_recipients_gw_id", "recipients", ["gw_id"])
    op.create_index("ix_recipients_address", "recipients", ["address"])

    op.create_table(
        "settings",
        sa.Column("key", sa.String(128), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(128), nullable=False),
    )

    op.create_table(
        "audit",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("object", sa.String(256), nullable=False),
        sa.Column("old_value", sa.Text),
        sa.Column("new_value", sa.Text),
    )
    op.create_index("ix_audit_at", "audit", ["at"])


def downgrade() -> None:
    op.drop_table("audit")
    op.drop_table("settings")
    op.drop_index("ix_recipients_address", "recipients")
    op.drop_index("ix_recipients_gw_id", "recipients")
    op.drop_table("recipients")
    op.drop_index("ix_messages_env_from", "messages")
    op.drop_index("ix_messages_received_at", "messages")
    op.drop_table("messages")
