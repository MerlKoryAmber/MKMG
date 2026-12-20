"""ADR-0019: the actions of every rule become names — built-in final actions and action objects

Revision ID: 0008
Revises: 0007

Data only, no table changes: object_groups.kind gets 'action' (String(8)). The decision of the filter does not
change: the names resolve to the same descriptions (gw.rules.actions). Counts are printed for the log.
Downgrade puts the descriptions back into the rules and removes the action objects.
"""

from __future__ import annotations

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

groups = sa.table("object_groups", sa.column("id", sa.Integer), sa.column("name", sa.String),
                  sa.column("kind", sa.String), sa.column("description", sa.Text),
                  sa.column("updated_at", sa.DateTime(timezone=True)), sa.column("updated_by", sa.String))
items = sa.table("object_items", sa.column("id", sa.Integer), sa.column("group_id", sa.Integer),
                 sa.column("type", sa.String), sa.column("value", sa.JSON))
rules = sa.table("rules", sa.column("id", sa.Integer), sa.column("name", sa.String),
                 sa.column("body", sa.JSON), sa.column("enabled", sa.Boolean))


def _objects(conn) -> dict[str, dict]:
    from gw.rules import actions

    out = {}
    for gid, name in conn.execute(sa.select(groups.c.id, groups.c.name).where(groups.c.kind == actions.KIND)):
        row = conn.execute(sa.select(items.c.type, items.c.value).where(items.c.group_id == gid)).first()
        if row is not None:
            out[name] = actions.describe(row.type, row.value)
    return out


def upgrade() -> None:
    from gw.rules import actions

    conn = op.get_bind()
    objects = _objects(conn)
    before = set(objects)
    taken = {n for (n,) in conn.execute(sa.select(groups.c.name).where(groups.c.kind != actions.KIND))}
    changed = 0
    # the order of the rules is the order of the YAML export (priority, name): the same names as an import
    for rid, body in conn.execute(sa.select(rules.c.id, rules.c.body)
                                  .order_by(sa.text("priority desc"), rules.c.name)).all():
        body = dict(body or {})
        old = list(body.get("actions") or [])
        new = actions.to_objects(old, objects, taken)
        if new != old:
            body["actions"] = new
            conn.execute(rules.update().where(rules.c.id == rid).values(body=body))
            changed += 1
    now = datetime.now(UTC)
    for name in sorted(set(objects) - before):
        desc = dict(objects[name])
        t = desc.pop("type")
        gid = conn.execute(groups.insert().values(name=name, kind=actions.KIND, description="",
                                                  updated_at=now, updated_by="migration 0008")
                           .returning(groups.c.id)).scalar_one()
        conn.execute(items.insert().values(group_id=gid, type=t, value=desc))
    print(f"0008: rules changed {changed}, action objects added {len(set(objects) - before)}")


def downgrade() -> None:
    from gw.rules import actions

    conn = op.get_bind()
    objects = _objects(conn)
    for rid, name, body in conn.execute(sa.select(rules.c.id, rules.c.name, rules.c.body)).all():
        body = dict(body or {})
        body["actions"] = actions.resolve(body.get("actions") or [], objects, name)
        values: dict = {"body": body}
        if not body["actions"]:  # the code before 0008 wants an action: an empty rule comes back off
            body["actions"] = [{"type": "accept"}]
            values["enabled"] = False
        conn.execute(rules.update().where(rules.c.id == rid).values(**values))
    ids = [r[0] for r in conn.execute(sa.select(groups.c.id).where(groups.c.kind == actions.KIND))]
    if ids:
        conn.execute(items.delete().where(items.c.group_id.in_(ids)))
        conn.execute(groups.delete().where(groups.c.id.in_(ids)))
