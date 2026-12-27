"""Single rule and group changes from the console (stage 5). Same checks as the YAML import: a rule or
group that the filter could not load is never saved. Every save writes a rule version and ``audit``.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from gw.db.models import utcnow
from gw.db.models_rules import ObjectGroup, ObjectItem, Rule, RuleVersion
from gw.i18n import N_
from gw.rules.engine import RuleError, prepare_group, prepare_rule
from gw.rules.store import _audit, _group_dict, _norm_group, _norm_rule, _rule_dict, lock
from gw.settings import SettingsService


def _prepared_groups(
    session: Session, s: SettingsService, replace: dict[str, Any] | None = None, drop: str | None = None
):
    out = {}
    for g in session.scalars(select(ObjectGroup)):
        if g.name == drop:
            continue
        out[g.name] = prepare_group(g.name, g.kind, [(i.type, i.value) for i in g.items], s.get, g.mode)
    if replace is not None:
        out[replace["name"]] = prepare_group(
            replace["name"], replace["kind"], [(i["type"], i["value"]) for i in replace["items"]], s.get,
            replace.get("mode", "any")
        )
    return out


def _write_rule(session: Session, row: Rule, r: dict[str, Any], actor: str, old: Any) -> None:
    row.direction, row.priority, row.enabled, row.body = (
        r["direction"],
        r["priority"],
        r["enabled"],
        r["body"],
    )
    row.version = (row.version or 0) + 1
    row.updated_by, row.updated_at = actor, utcnow()
    session.flush()
    session.add(RuleVersion(rule_id=row.id, version=row.version, snapshot=r, actor=actor, at=utcnow()))
    _audit(session, actor, "rule.set", r["name"], old, r)


def check(session: Session, data: dict[str, Any], rule_id: int | None) -> dict[str, Any]:
    """The rule in its stored form, or ``RuleError`` when the filter could not load it."""
    if not str(data.get("name") or "").strip():
        raise RuleError(N_("Give the rule a name"))
    r = _norm_rule(data)
    prepare_rule(rule_id, r["name"], 1, r["direction"], r["priority"], r["body"],
                 _prepared_groups(session, SettingsService(session)))
    clash = session.scalars(select(Rule).where(Rule.name == r["name"])).first()
    if clash is not None and clash.id != rule_id:
        raise RuleError(f"a rule named {r['name']!r} already exists",
                        N_("A rule named {name} already exists"), name=r["name"])
    return r


def save_rule(session: Session, data: dict[str, Any], actor: str, rule_id: int | None = None) -> Rule:
    """Create (``rule_id`` None) or change a rule; renaming is allowed, names stay unique."""
    lock(session)
    r = check(session, data, rule_id)
    if rule_id is None:
        row, old = Rule(name=r["name"], version=0), None
        session.add(row)
    else:
        row = session.get(Rule, rule_id)
        if row is None:
            raise RuleError("no such rule")
        old = _rule_dict(row)
        if old == r:
            return row
        row.name = r["name"]
    _write_rule(session, row, r, actor, old)
    session.commit()
    return row


MAX_ORDERED = 101  # priorities 0..100, one per rule


def ordered(session: Session) -> list[Rule]:
    """Rules in the order the filter runs them (higher priority first, then by name)."""
    return sorted(session.scalars(select(Rule)), key=lambda r: (-r.priority, r.name))


def reorder(session: Session, ids: list[int], actor: str, audit: bool = True, commit: bool = True) -> None:
    """The console's order (drag and drop) becomes the priorities: 100, 90, 80… (closer with many rules).
    The rule bodies and versions do not change; one audit line keeps the order before and after."""
    lock(session)
    rows = ordered(session)
    if sorted(ids) != sorted(r.id for r in rows) or len(set(ids)) != len(ids):
        raise RuleError("the rule list changed meanwhile: open it again")
    if len(rows) > MAX_ORDERED:
        raise RuleError("at most 101 rules can be ordered")
    by_id = {r.id: r for r in rows}
    before = [r.name for r in rows]
    step = 10 if len(ids) <= 11 else max(1, 100 // (len(ids) - 1))
    for i, rid in enumerate(ids):
        by_id[rid].priority = 100 - i * step
    after = [by_id[i].name for i in ids]
    if audit and after != before:
        _audit(session, actor, "rule.order", N_("Order of rules"), {"order": before}, {"order": after})
    if commit:
        session.commit()


def delete_rule(session: Session, rule_id: int, actor: str) -> None:
    lock(session)
    row = session.get(Rule, rule_id)
    if row is None:
        raise RuleError("no such rule")
    _audit(session, actor, "rule.delete", row.name, _rule_dict(row), None)
    session.execute(delete(RuleVersion).where(RuleVersion.rule_id == row.id))
    session.delete(row)
    session.commit()


def rules_using(session: Session, group: str) -> list[str]:
    return sorted(
        r.name
        for r in session.scalars(select(Rule))
        if any(group in (r.body or {}).get(f, []) for f in ("from", "to", "what", "when", "actions"))
    )


def save_group(
    session: Session, data: dict[str, Any], actor: str, group_id: int | None = None
) -> ObjectGroup:
    """Create or change a group. A rename is carried into every rule that uses the group (new versions)."""
    g = _norm_group(data)
    lock(session)  # the same order of locks everywhere: no deadlock with an import
    s = SettingsService(session)
    row = session.get(ObjectGroup, group_id) if group_id is not None else None
    if group_id is not None and row is None:
        raise RuleError("no such group")
    clash = session.scalars(select(ObjectGroup).where(ObjectGroup.name == g["name"])).first()
    if clash is not None and clash.id != group_id:
        raise RuleError(f"a group named {g['name']!r} already exists",
                        N_("A group named {name} already exists"), name=g["name"])
    if row is not None and row.kind != g["kind"]:
        raise RuleError("the kind of a group (who / what / when / action) cannot change")
    old_name = row.name if row is not None else None
    groups = _prepared_groups(session, s, replace=g, drop=old_name)
    users = rules_using(session, old_name) if old_name else []
    renamed = []
    for rule in session.scalars(select(Rule).where(Rule.name.in_(users))):
        body = {
            f: [g["name"] if x == old_name else x for x in v] if isinstance(v, list) else v
            for f, v in (rule.body or {}).items()
        }
        prepare_rule(rule.id, rule.name, 1, rule.direction, rule.priority, body, groups)
        renamed.append((rule, body))
    old = _group_dict(row) if row is not None else None
    if row is None:
        row = ObjectGroup(name=g["name"], kind=g["kind"])
        session.add(row)
    elif old == g:
        return row
    row.name, row.description, row.mode = g["name"], g["description"], g.get("mode", "any")
    row.updated_by, row.updated_at = actor, utcnow()
    if row.id is not None:
        session.execute(delete(ObjectItem).where(ObjectItem.group_id == row.id))
        session.expire(row, ["items"])
    row.items = [ObjectItem(type=i["type"], value=i["value"]) for i in g["items"]]
    _audit(session, actor, "group.set", g["name"], old, g)
    if old_name and old_name != g["name"]:
        for rule, body in renamed:
            before = _rule_dict(rule)
            new = {**before, "body": body}
            _write_rule(session, rule, new, actor, before)
    session.commit()
    return row


def delete_group(session: Session, group_id: int, actor: str) -> None:
    lock(session)
    row = session.get(ObjectGroup, group_id)
    if row is None:
        raise RuleError("no such group")
    users = rules_using(session, row.name)
    if users:
        raise RuleError(f"group {row.name!r} is used by rules: {', '.join(users)}",
                        N_("The group {name} is used by rules: {rules}"), name=row.name,
                        rules=", ".join(users))
    _audit(session, actor, "group.delete", row.name, _group_dict(row), None)
    session.delete(row)
    session.commit()


# --- the rule built step by step in the console (ADR-0019) -------------------------------------
FIELDS = ("from", "to", "what", "when", "actions")


def _data(row: Rule) -> dict[str, Any]:
    return {"name": row.name, "direction": row.direction, "priority": row.priority,
            "enabled": bool(row.enabled),
            **{f: list((row.body or {}).get(f) or []) for f in FIELDS},
            **({"modes": dict(row.body["modes"])} if (row.body or {}).get("modes") else {})}


def create_rule(session: Session, name: str, direction: str, actor: str) -> Rule:
    """A new rule with nothing in it, turned off: a half-built rule (a final action before its From / To)
    never touches mail. It runs last until it is dragged up."""
    row = save_rule(session, {"name": name.strip(), "direction": direction, "priority": 0, "enabled": False,
                              "actions": []}, actor)
    reorder(session, [r.id for r in ordered(session) if r.id != row.id] + [row.id], actor, audit=False)
    return row


def draft(row: Rule, name: str, direction: str, enabled: bool,
          blocks: dict[str, list[str]], modes: dict[str, str] | None = None) -> dict[str, Any]:
    """The rule as the page wants it. An action that is not a name (an old import) cannot be shown as an
    object, so it is kept."""
    old = _data(row)
    out = {**old, "name": name.strip(), "direction": direction, "enabled": enabled,
           **{f: list(dict.fromkeys(blocks.get(f) or [])) for f in FIELDS}}
    out.pop("modes", None)
    kept = {f: m for f, m in (modes or {}).items() if m != "any" and out.get(f)}
    if kept:
        out["modes"] = kept
    names = [a for a in old["actions"] if isinstance(a, str)]
    out["actions"] = (old["actions"] if out["actions"] == names  # not touched: the order stays too
                      else [a for a in old["actions"] if not isinstance(a, str)] + out["actions"])
    return out


def widening(row: Rule, new: dict[str, Any]) -> list[str]:
    """What to ask before saving: the blocks of a rule that is on that turn into "any", or ``["all"]`` when
    the rule would act on all mail of its direction. Empty: nothing to ask."""
    old = _data(row)
    if not (new["enabled"] and new["actions"]):
        return []
    blocks = FIELDS[:4]
    if not any(new[f] for f in blocks):
        return ["all"] if {**new, "name": ""} != {**old, "name": ""} else []
    return [f for f in blocks if old["enabled"] and old[f] and not new[f]]


def save_draft(session: Session, rule_id: int, version: int, new: dict[str, Any], actor: str) -> Rule:
    """The whole rule in one step: one version, one audit line (owner 22.12.2026). ``version`` is the one the
    page was opened with: what somebody else saved meanwhile is never overwritten."""
    lock(session)
    row = session.get(Rule, rule_id, with_for_update=True, populate_existing=True)
    if row is None:
        raise RuleError("no such rule")
    new = {**new, "priority": row.priority}  # the order is saved apart and does not raise the version
    if row.version != version:
        if check(session, new, rule_id) == _rule_dict(row):
            return row  # the same form sent twice (a double click, "Back" and Save again): saved already
        raise RuleError(f"rule {row.name!r} was changed meanwhile",
                        N_("The rule was changed by someone else meanwhile. Nothing is saved: close "
                           "the rule and open it again to see it as it is now."))
    return save_rule(session, new, actor, rule_id)


def save_action(session: Session, name: str, type_: str, params: dict[str, Any], actor: str,
                group_id: int | None = None) -> ObjectGroup:
    """Create or change an action object; a rename is carried into the rules that use it."""
    return save_group(session, {"name": name.strip(), "kind": "action", "description": "",
                                "items": [{"type": type_, "value": params}]}, actor, group_id)
