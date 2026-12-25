"""One action "Quarantine" in the rules (owner 25.12.2026): the three old names become one

Revision ID: 0017
Revises: 0016

Data only. The kind of a held message now follows from the message and the rule (gw.rules.engine).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

OLD = ("quarantine-spam", "quarantine-virus", "quarantine-attachment")
rules = sa.table("rules", sa.column("id", sa.Integer), sa.column("body", sa.JSON))
groups = sa.table("object_groups", sa.column("id", sa.Integer), sa.column("name", sa.String),
                  sa.column("kind", sa.String))


def _new(action, own: str):
    if isinstance(action, dict):
        return {"type": "quarantine"} if action.get("type") == "quarantine" else action
    return "quarantine" if action in OLD else own if action == "quarantine" else action


def upgrade() -> None:
    conn = op.get_bind()
    names = {n for (n,) in conn.execute(sa.select(groups.c.name))}
    # an action object of the administrator with the name of the new built-in action would stop the filter
    mine = conn.execute(sa.select(groups.c.id).where(groups.c.name == "quarantine",
                                                     groups.c.kind == "action")).first()
    other = next(f"quarantine-{n}" for n in range(2, 1000) if f"quarantine-{n}" not in names)
    if mine is not None:
        conn.execute(groups.update().where(groups.c.id == mine.id).values(name=other))
    changed = 0
    for rid, body in conn.execute(sa.select(rules.c.id, rules.c.body)).all():
        old = list((body or {}).get("actions") or [])
        new = [_new(a, other if mine is not None else "quarantine") for a in old]
        if new != old:
            conn.execute(rules.update().where(rules.c.id == rid).values(body={**body, "actions": new}))
            changed += 1
    print(f"0017: rules changed {changed}")


def downgrade() -> None:
    conn = op.get_bind()
    for rid, body in conn.execute(sa.select(rules.c.id, rules.c.body)).all():
        old = list((body or {}).get("actions") or [])
        new = ["quarantine-spam" if a == "quarantine" else a for a in old]
        if new != old:
            conn.execute(rules.update().where(rules.c.id == rid).values(body={**body, "actions": new}))
