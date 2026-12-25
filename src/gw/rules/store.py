"""Rules in the database: load a rule set for the filter, AD directory lookups, YAML import / export.

YAML is the supported way to edit rules until the console (stage 5):

    groups:
      - {name: blocklist, kind: who, items: [{type: domain, value: spam.example}]}
    rules:
      - {name: Blocklist, direction: in, priority: 98, from: [blocklist], actions: [{type: block}]}

Import is a dry run unless ``apply`` is set (CLAUDE.md §5): it reports what would change. Every
changed rule gets a new version in ``rule_versions``; every change is in ``audit``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from importlib import resources
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import delete, or_, select
from sqlalchemy import text as sql
from sqlalchemy.orm import Session

from gw.db.models import AdAddress, AdSyncState, Audit, utcnow
from gw.db.models_rules import AdGroupMember, AdOwner, ObjectGroup, ObjectItem, Rule, RuleVersion
from gw.i18n import N_
from gw.rules import objects
from gw.rules.engine import Group, PreparedRule, RuleError, RuleSet, check_modes, prepare_group, prepare_rule
from gw.settings import SettingsService

STARTER = "starter.yaml"


# --- rule set for the filter --------------------------------------------------------------------------------
def load(session: Session) -> RuleSet:
    """Enabled rules, prepared. A broken rule raises RuleError: the filter defers, never skips a rule."""
    s = SettingsService(session)
    groups = _groups(session, s)
    rules = []
    for r in session.scalars(select(Rule).where(Rule.enabled.is_(True))):
        rules.append(prepare_rule(r.id, r.name, r.version, r.direction, r.priority, r.body or {}, groups))
    rules.sort(key=lambda x: (-x.priority, x.name))
    return RuleSet(tuple(rules), ZoneInfo(s.get("rules.timezone")))


def _groups(session: Session, s: SettingsService) -> dict[str, Group]:
    return {g.name: prepare_group(g.name, g.kind, [(i.type, i.value) for i in g.items], s.get, g.mode)
            for g in session.scalars(select(ObjectGroup))}


class DbDirectory:
    """AD lookups for one message, from the downloaded tables (AD itself is never asked here)."""

    def __init__(self, session: Session, now: datetime | None = None, stale: bool = False) -> None:
        """``stale``: a list that is out of date counts too (on receipt the sender is told to come later)."""
        self.session, self.stale, self.now = session, stale, now or utcnow()
        self._ready: bool | None = None

    def listed(self, address: str) -> bool:
        return self.session.get(AdAddress, address.lower()) is not None

    def list_ready(self) -> bool:
        if self._ready is None:
            state = self.session.get(AdSyncState, 1)
            at = state.last_ok_at if state is not None else None
            if at is not None and at.tzinfo is None:
                at = at.replace(tzinfo=UTC)  # SQLite returns naive UTC
            hours = SettingsService(self.session).get("ad.max_list_age_hours")
            self._ready = at is not None and (self.stale or self.now - at <= timedelta(hours=hours))
        return self._ready

    @lru_cache(maxsize=256)  # noqa: B019 — one instance per message
    def owner(self, address: str) -> str | None:
        row = self.session.get(AdAddress, address.lower())
        return row.owner_dn if row is not None else None

    @lru_cache(maxsize=256)  # noqa: B019
    def user_owner(self, ident: str) -> str | None:
        ident = ident.lower()
        if "=" in ident and self.session.get(AdOwner, ident) is not None:
            return ident
        q = select(AdOwner).where((AdOwner.sam == ident) | (AdOwner.upn == ident))
        row = self.session.scalars(q).first()
        return row.dn if row is not None else self.owner(ident)

    @lru_cache(maxsize=256)  # noqa: B019
    def in_group(self, owner_dn: str, group: str) -> bool:
        col = AdGroupMember.group_dn if "=" in group else AdGroupMember.group_name
        q = select(AdGroupMember).where(AdGroupMember.owner_dn == owner_dn, col == group.lower())
        return self.session.scalars(q).first() is not None


def prepare_one(session: Session, name: str, direction: str, body: dict[str, Any]):
    """One rule as the filter would load it."""
    return prepare_rule(None, name, 1, direction, 0, body, _groups(session, SettingsService(session)))


def by_ad_list(session: Session) -> bool:
    """Is there an enabled inbound rule about addresses that are, or are not, in AD (ADR-0043)?"""
    names = set(session.scalars(select(ObjectGroup.name)
                                .join(ObjectItem, ObjectItem.group_id == ObjectGroup.id)
                                .where(ObjectItem.type.in_(objects.AD_LIST_TYPES))))
    return bool(names) and any(
        names & {*((r.body or {}).get("from") or ()), *((r.body or {}).get("to") or ())}
        for r in session.scalars(select(Rule).where(Rule.enabled.is_(True), Rule.direction != "out")))


# --- import / export ---------------------------------------------------------------------------------------
@dataclass
class ImportReport:
    groups_added: list[str] = field(default_factory=list)
    groups_changed: list[str] = field(default_factory=list)
    groups_removed: list[str] = field(default_factory=list)
    rules_added: list[str] = field(default_factory=list)
    rules_changed: list[str] = field(default_factory=list)
    rules_removed: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return any(getattr(self, k) for k in self.__dataclass_fields__)

    def lines(self) -> list[str]:
        out = []
        for k in self.__dataclass_fields__:
            names = getattr(self, k)
            out.append(f"{k.replace('_', ' ')}: {len(names)}" + (f" ({', '.join(names)})" if names else ""))
        return out


def starter_text() -> str:
    return resources.files("gw.rules").joinpath(STARTER).read_text(encoding="utf-8")


def parse_yaml(text: str) -> dict[str, Any]:
    import yaml

    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise RuleError(f"not valid YAML: {exc}", N_("The file is not valid YAML")) from exc
    if not isinstance(data, dict) or not set(data) <= {"groups", "rules"}:
        raise RuleError("expected a mapping with 'groups' and 'rules'")
    return {"groups": data.get("groups") or [], "rules": data.get("rules") or []}


def _norm_group(g: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(g, dict) or not g.get("name"):
        raise RuleError(f"group without a name: {g!r}")
    items = [{"type": i.get("type"), "value": i.get("value")} for i in g.get("items") or []]
    return {"name": str(g["name"]), "kind": g.get("kind"), "description": str(g.get("description", "")),
            "items": items, **_mode(g.get("mode"))}


def _mode(mode: Any) -> dict[str, Any]:
    """Written only when it is not "any": files and audit lines without modes stay as they were."""
    return {} if mode in (None, "any") else {"mode": str(mode)}


def _norm_rule(r: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(r, dict) or not r.get("name"):
        raise RuleError(f"rule without a name: {r!r}")
    body = {f: list(r.get(f) or []) for f in ("from", "to", "what", "when")}
    body["actions"] = list(r.get("actions") or [])
    modes = {f: m for f, m in check_modes(r.get("modes"), str(r["name"])).items() if body[f]}
    if modes:
        body["modes"] = modes
    return {"name": str(r["name"]), "direction": r.get("direction"), "priority": r.get("priority"),
            "enabled": bool(r.get("enabled", True)), "body": body}


def validate(data: dict[str, Any], s: SettingsService) -> tuple[list[dict], list[dict]]:
    """Normalise and check everything before anything is written (one bad item rejects the file)."""
    groups = [_norm_group(g) for g in data["groups"]]
    rules = [_norm_rule(r) for r in data["rules"]]
    _actions_to_objects(groups, rules)
    for kind, seq in (("group", groups), ("rule", rules)):
        names = [x["name"] for x in seq]
        dup = sorted({n for n in names if names.count(n) > 1})
        if dup:
            raise RuleError(f"duplicate {kind} names: {', '.join(dup)}")
    prepared = {g["name"]: prepare_group(g["name"], g["kind"], [(i["type"], i["value"]) for i in g["items"]],
                                         s.get, g.get("mode", "any")) for g in groups}
    for r in rules:
        prepare_rule(None, r["name"], 1, r["direction"], r["priority"], r["body"], prepared)
    return groups, rules


def _actions_to_objects(groups: list[dict], rules: list[dict]) -> None:
    """An old file names no action objects: its action descriptions become names and objects (ADR-0019)."""
    from gw.rules import actions

    objects = {g["name"]: actions.describe(g["items"][0]["type"], g["items"][0]["value"])
               for g in groups if g["kind"] == actions.KIND and len(g["items"]) == 1}
    before = set(objects)
    taken = {g["name"] for g in groups if g["kind"] != actions.KIND}
    for r in rules:
        r["body"]["actions"] = actions.to_objects(r["body"]["actions"], objects, taken)
    for name in sorted(set(objects) - before):
        desc = dict(objects[name])
        t = desc.pop("type")
        groups.append({"name": name, "kind": actions.KIND, "description": "",
                       "items": [{"type": t, "value": desc}]})


def import_rules(session: Session, text: str, actor: str, apply: bool = False,
                 commit: bool = True) -> ImportReport:
    """Make the database hold exactly the groups and rules of the file (``--replace`` semantics)."""
    if apply:
        lock(session)
    s = SettingsService(session)
    groups, rules = validate(parse_yaml(text), s)
    rep = ImportReport()
    have_g = {g.name: g for g in session.scalars(select(ObjectGroup))}
    have_r = {r.name: r for r in session.scalars(select(Rule))}
    for g in groups:
        old = have_g.get(g["name"])
        if old is None:
            rep.groups_added.append(g["name"])
        elif _group_dict(old) != g:
            rep.groups_changed.append(g["name"])
    rep.groups_removed = sorted(set(have_g) - {g["name"] for g in groups})
    for r in rules:
        old = have_r.get(r["name"])
        if old is None:
            rep.rules_added.append(r["name"])
        elif _rule_dict(old) != r:
            rep.rules_changed.append(r["name"])
    rep.rules_removed = sorted(set(have_r) - {r["name"] for r in rules})
    if not apply or not rep.changed:
        return rep
    for name in rep.rules_removed:
        _audit(session, actor, "rule.delete", name, _rule_dict(have_r[name]), None)  # content kept here
        # versions go with the rule explicitly (not only by the FK cascade, which SQLite does not enforce)
        session.execute(delete(RuleVersion).where(RuleVersion.rule_id == have_r[name].id))
        session.delete(have_r[name])
    for name in rep.groups_removed:
        _audit(session, actor, "group.delete", name, _group_dict(have_g[name]), None)
        session.delete(have_g[name])
    for g in groups:
        if g["name"] in rep.groups_added or g["name"] in rep.groups_changed:
            row = have_g.get(g["name"]) or ObjectGroup(name=g["name"])
            old = _group_dict(row) if g["name"] in have_g else None
            row.kind, row.description, row.mode = g["kind"], g["description"], g.get("mode", "any")
            row.updated_by, row.updated_at = actor, utcnow()
            if row.id is not None:
                session.execute(delete(ObjectItem).where(ObjectItem.group_id == row.id))
                session.expire(row, ["items"])
            row.items = [ObjectItem(type=i["type"], value=i["value"]) for i in g["items"]]
            session.add(row)
            _audit(session, actor, "group.set", g["name"], old, g)
    for r in rules:
        if r["name"] in rep.rules_added or r["name"] in rep.rules_changed:
            row = have_r.get(r["name"])
            old = _rule_dict(row) if row is not None else None
            if row is None:
                row = Rule(name=r["name"], version=0)
                session.add(row)
            row.direction, row.priority = r["direction"], r["priority"]
            row.enabled, row.body = r["enabled"], r["body"]
            row.version = (row.version or 0) + 1
            row.updated_by, row.updated_at = actor, utcnow()
            session.flush()
            session.add(RuleVersion(rule_id=row.id, version=row.version, snapshot=r, actor=actor,
                                    at=utcnow()))
            _audit(session, actor, "rule.set", r["name"], old, r)
    session.flush()
    if commit:
        session.commit()
    return rep


def lock(session: Session) -> None:
    """Until the end of the transaction nobody else writes rules and objects (mail goes on reading them)."""
    if session.get_bind().dialect.name == "postgresql":
        session.execute(sql("LOCK TABLE rules, object_groups, object_items IN SHARE ROW EXCLUSIVE MODE"))


def add_missing(session: Session, text: str, actor: str, apply: bool = False) -> ImportReport:
    """Add the groups and rules of ``text`` that the database does not have (by name). Existing ones are not
    changed; added rules are switched off, so an update never changes mail handling on its own (ADR-0014)."""
    import yaml

    if apply:
        lock(session)
    have = parse_yaml(export_rules(session))
    new = parse_yaml(text)
    g_names = {g["name"] for g in have.get("groups") or []}
    r_names = {r["name"] for r in have.get("rules") or []}
    groups = list(have.get("groups") or []) + [g for g in new.get("groups") or [] if g["name"] not in g_names]
    added = [dict(r, enabled=False) for r in new.get("rules") or [] if r["name"] not in r_names]
    merged = {"groups": groups, "rules": list(have.get("rules") or []) + added}
    text = yaml.safe_dump(merged, allow_unicode=True, sort_keys=False)
    return import_rules(session, text, actor, apply=apply)


def export_rules(session: Session) -> str:
    import yaml

    groups = session.scalars(select(ObjectGroup).order_by(ObjectGroup.name))
    data = {"groups": [_group_dict(g) for g in groups],
            "rules": [{"name": d["name"], "direction": d["direction"], "priority": d["priority"],
                       "enabled": d["enabled"], **d["body"]}
                      for d in (_rule_dict(r) for r in session.scalars(
                          select(Rule).order_by(Rule.priority.desc(), Rule.name)))]}
    return yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=110)


def _group_dict(g: ObjectGroup) -> dict[str, Any]:
    return {"name": g.name, "kind": g.kind, "description": g.description or "",
            "items": [{"type": i.type, "value": i.value} for i in g.items], **_mode(g.mode)}


def _rule_dict(r: Rule) -> dict[str, Any]:
    return {"name": r.name, "direction": r.direction, "priority": r.priority, "enabled": bool(r.enabled),
            "body": r.body}


def _audit(session: Session, actor: str, action: str, obj: str, old: Any, new: Any) -> None:
    def dump(x: Any) -> str | None:
        return None if x is None else json.dumps(x, ensure_ascii=False, sort_keys=True)

    session.add(Audit(actor=actor, action=action, object=obj, old_value=dump(old), new_value=dump(new)))


def has_rules(session: Session) -> bool:
    return session.scalars(select(Rule.id).limit(1)).first() is not None


def is_new_host(session: Session) -> bool:
    """Nobody has had rules or groups here yet; an administrator who removed all rules is no new host."""
    return not (has_rules(session) or session.scalars(select(ObjectGroup.id).limit(1)).first() is not None
                or session.scalars(select(Audit.id).where(or_(
                    Audit.action.like("rule.%"), Audit.action.like("group.%"))).limit(1)).first() is not None)


__all__ = ["DbDirectory", "ImportReport", "PreparedRule", "RuleError", "export_rules", "has_rules",
           "import_rules", "load", "starter_text"]
