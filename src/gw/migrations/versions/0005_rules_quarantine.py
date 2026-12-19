"""stages 3–4: rules, object groups, rule versions and hits, quarantine, actions log, AD owners/groups

Revision ID: 0005
Revises: 0004
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("ad_addresses", sa.Column("owner_dn", sa.String(1024)))
    op.create_index("ix_ad_addresses_owner_dn", "ad_addresses", ["owner_dn"])
    op.create_table(
        "object_groups",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("updated_at", TZ, nullable=False),
        sa.Column("updated_by", sa.String(128), nullable=False, server_default=""),
    )
    op.create_table(
        "object_items",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("group_id", sa.Integer, sa.ForeignKey("object_groups.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("value", sa.JSON),
    )
    op.create_index("ix_object_items_group_id", "object_items", ["group_id"])
    op.create_table(
        "rules",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("direction", sa.String(4), nullable=False),
        sa.Column("priority", sa.Integer, nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("body", sa.JSON, nullable=False),
        sa.Column("updated_at", TZ, nullable=False),
        sa.Column("updated_by", sa.String(128), nullable=False, server_default=""),
    )
    op.create_table(
        "rule_versions",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("rule_id", sa.Integer, sa.ForeignKey("rules.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("snapshot", sa.JSON, nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("at", TZ, nullable=False),
        sa.UniqueConstraint("rule_id", "version"),
    )
    op.create_index("ix_rule_versions_rule_id", "rule_versions", ["rule_id"])
    op.create_table(
        "rule_hits",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("gw_id", sa.String(32), sa.ForeignKey("messages.gw_id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("recipient", sa.String(320), nullable=False),
        sa.Column("rule_id", sa.Integer),
        sa.Column("rule_name", sa.String(128), nullable=False),
        sa.Column("rule_version", sa.Integer, nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("at", TZ, nullable=False),
    )
    op.create_index("ix_rule_hits_gw_id", "rule_hits", ["gw_id"])
    op.create_table(
        "quarantine_items",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("gw_id", sa.String(32), sa.ForeignKey("messages.gw_id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("recipient", sa.String(320), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("path", sa.Text, nullable=False),
        sa.Column("subject", sa.Text, nullable=False, server_default=""),
        sa.Column("sender", sa.String(998), nullable=False, server_default=""),
        sa.Column("score", sa.Float),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("expires_at", TZ, nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("reported_at", TZ),
        sa.Column("changed_at", TZ),
        sa.UniqueConstraint("gw_id", "recipient", "kind"),
    )
    for col in ("gw_id", "recipient", "created_at", "expires_at", "state"):
        op.create_index(f"ix_quarantine_items_{col}", "quarantine_items", [col])
    op.create_table(
        "actions_log",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("at", TZ, nullable=False),
        sa.Column("actor", sa.String(320), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("gw_id", sa.String(32)),
        sa.Column("recipient", sa.String(320)),
        sa.Column("detail", sa.Text),
    )
    op.create_index("ix_actions_log_at", "actions_log", ["at"])
    op.create_index("ix_actions_log_gw_id", "actions_log", ["gw_id"])
    op.create_table(
        "ad_owners",
        sa.Column("dn", sa.String(1024), primary_key=True),
        sa.Column("sam", sa.String(256)),
        sa.Column("upn", sa.String(320)),
    )
    op.create_index("ix_ad_owners_sam", "ad_owners", ["sam"])
    op.create_index("ix_ad_owners_upn", "ad_owners", ["upn"])
    op.create_table(
        "ad_group_members",
        sa.Column("group_dn", sa.String(1024), primary_key=True),
        sa.Column("owner_dn", sa.String(1024), primary_key=True),
        sa.Column("group_name", sa.String(256), nullable=False),
    )
    op.create_index("ix_ad_group_members_group_name", "ad_group_members", ["group_name"])


def downgrade() -> None:
    for t in ("ad_group_members", "ad_owners", "actions_log", "quarantine_items", "rule_hits",
              "rule_versions", "rules", "object_items", "object_groups"):
        op.drop_table(t)
    op.drop_index("ix_ad_addresses_owner_dn", table_name="ad_addresses")
    op.drop_column("ad_addresses", "owner_dn")
