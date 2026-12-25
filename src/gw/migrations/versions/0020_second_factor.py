"""ADR-0047: the second factor of console accounts

Revision ID: 0020
Revises: 0019
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("console_users",
                  sa.Column("second_factor", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("console_users", sa.Column("mfa_login", sa.String(128), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("console_users", "mfa_login")
    op.drop_column("console_users", "second_factor")
