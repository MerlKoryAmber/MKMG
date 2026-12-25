"""ADR-0043: recipients are compared with AD by a rule, not by a setting

Revision ID: 0018
Revises: 0017

A gateway where the check was on and AD is connected gets the rule "Unknown recipients" turned on, the first
of all, so nothing changes for the mail. The setting ad.recipient_check is gone.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
settings = sa.table("settings", sa.column("key", sa.String), sa.column("value", sa.Text))
groups = sa.table("object_groups", sa.column("id", sa.Integer), sa.column("name", sa.String),
                  sa.column("kind", sa.String), sa.column("description", sa.Text),
                  sa.column("mode", sa.String),
                  sa.column("updated_at", TZ), sa.column("updated_by", sa.String))
items = sa.table("object_items", sa.column("group_id", sa.Integer), sa.column("type", sa.String),
                 sa.column("value", sa.JSON))
rules = sa.table("rules", sa.column("id", sa.Integer), sa.column("name", sa.String),
                 sa.column("direction", sa.String), sa.column("priority", sa.Integer),
                 sa.column("enabled", sa.Boolean), sa.column("version", sa.Integer),
                 sa.column("body", sa.JSON),
                 sa.column("updated_at", TZ), sa.column("updated_by", sa.String))
versions = sa.table("rule_versions", sa.column("rule_id", sa.Integer), sa.column("version", sa.Integer),
                    sa.column("snapshot", sa.JSON), sa.column("actor", sa.String), sa.column("at", TZ))
WHO = "migration 0018"


def _free(name: str, taken: set[str]) -> str:
    return next(n for n in (name, *(f"{name}-{i}" for i in range(2, 1000))) if n not in taken)


def upgrade() -> None:
    conn = op.get_bind()
    now = datetime.now(UTC)
    have = {k: json.loads(v) for k, v in conn.execute(sa.select(settings.c.key, settings.c.value).where(
        settings.c.key.in_(("ad.recipient_check", "ad.servers"))))}
    rows = conn.execute(sa.select(rules.c.id, rules.c.priority, rules.c.name)).all()
    # without any rules the installation is not finished: the starter set comes with this rule, turned off
    on = have.get("ad.recipient_check", "on") == "on" and bool(have.get("ad.servers")) and bool(rows)
    if on:
        group = _free("ad-unknown", {n for (n,) in conn.execute(sa.select(groups.c.name))})
        gid = conn.execute(groups.insert().values(
            name=group, kind="who", mode="any", updated_at=now, updated_by=WHO,
            description="Addresses of our domains that are not in Active Directory.",
        ).returning(groups.c.id)).scalar_one()
        conn.execute(items.insert().values(group_id=gid, type="ad_unknown", value=None))
        top = max((r.priority for r in rows), default=98) + 1
        if top > 100:  # the order stays, the numbers move
            rows = sorted(rows, key=lambda r: (-r.priority, r.name))
            step = max(1, 100 // (len(rows) + 1))
            for i, r in enumerate(rows, 1):
                conn.execute(rules.update().where(rules.c.id == r.id)
                             .values(priority=max(0, 100 - i * step)))
            top = 100
        name = _free("Unknown recipients", {r.name for r in rows})
        body = {"from": [], "to": [group], "what": [], "when": [], "actions": ["block"]}
        rid = conn.execute(rules.insert().values(
            name=name, direction="in", priority=top, enabled=True, version=1, body=body, updated_at=now,
            updated_by=WHO).returning(rules.c.id)).scalar_one()
        conn.execute(versions.insert().values(rule_id=rid, version=1, actor=WHO, at=now, snapshot={
            "name": name, "direction": "in", "priority": top, "enabled": True, "body": body}))
    conn.execute(settings.delete().where(settings.c.key == "ad.recipient_check"))
    print(f"0018: rule Unknown recipients {'added, on' if on else 'not needed'}")


def downgrade() -> None:
    pass  # the rule stays; the setting is on by default, as it was
