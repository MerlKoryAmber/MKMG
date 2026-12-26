"""What an import from the other gateway would change here, and the import of what was chosen (ADR-0034).

The page shows sections with rows; a row is written when both it and its section are ticked. Everything is
written in one transaction: an error leaves the gateway as it was.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models import Audit, utcnow
from gw.db.models_console import UserList
from gw.db.models_rules import Rule
from gw.i18n import N_
from gw.mail import dkim_sign
from gw.rules import actions as action_objects
from gw.rules import edit, store
from gw.rules.engine import RuleError
from gw.settings import SettingsService
from gw.transfer import config, rules
from gw.transfer.backup import Backup
from gw.transfer.rules import Converted, Group, ImportedRule, Note
from gw.web import setting_forms

MODES = ("add", "replace")
# (id, title, what the section means, ticked at first)
SECTIONS: tuple[tuple[str, str, str, bool], ...] = (
    ("rules", N_("Rules"), N_("Rules with their objects and actions, in the order they run."), True),
    ("groups", N_("Objects no rule uses"),
     N_("Who, What and When objects that are in no rule there."), True),
    ("lists", N_("Personal lists"),
     N_("Welcomelists and blocklists of the users, added to those here."), True),
    ("path", N_("Domains, networks and routes"),
     N_("Which mail is accepted and where it goes. Lists are added to those here, a next hop replaces ours: "
        "a wrong one stops mail."), False),
    ("smtp", N_("Receiving mail"), N_("Limits and checks of the SMTP session, the queue."), True),
    ("connect", N_("DNS blocklists and SPF"),
     N_("The blocklists of the other gateway take the place of those here, with their weights and the "
        "threshold."), True),
    ("spam", N_("Spam check"), N_("Own scores of SpamAssassin rules are added to those here."), True),
    ("virus", N_("Virus check"), N_("Limits for archives."), True),
    ("quarantine", N_("Quarantine"), N_("How long messages are kept, the report to the users."), True),
    ("dkim", N_("DKIM"),
     N_("The signature of outgoing mail with the key of that gateway: the same key under the same selector, "
        "so the record in DNS stays as it is."), True),
    ("ldap", N_("Active Directory"),
     N_("Servers and the search base, without the password: enter it under User Management. Until then the "
        "list of mailboxes is not updated."), False),
    ("admin", N_("Administrator"), N_("Address for notices and the daily report."), True),
)
TOGETHER = N_("Together with the weight for a refusal on connect: {num}.")
MARK_TOO = N_("The weight for rules is lowered to the same number: it cannot be above this one.")
KEY = "dkim-key"  # the row of the key; the key itself is written by root before the settings
KEY_REPLACED = N_("Another key is here under the selector {selector}: this one takes its place.")
OTHER_KEY = N_("Another key is here under the selector {selector}, and the record in DNS is for the key of "
               "that gateway. Tick the DKIM key too, or untick the signature and the selector.")
KEY_SELECTOR = N_("Selector: {selector}.")
NO_KEY = N_("The signature would be on without a key for the selector {selector}, and outgoing mail would "
            "wait. Tick the DKIM key too, or untick the signature and the selector.")
CHANGED = N_("The rules were changed by someone else just now, try again.")
TOO_MANY = N_("There would be more than {num} rules: choose fewer or replace the whole set.")


class PlanError(ValueError):
    def __init__(self, ui: str, **params: object) -> None:
        super().__init__(ui)
        self.ui = ui
        self.params = params


@dataclass
class Source:
    """The translated backup: what is kept in memory between the upload and the import."""

    version: str
    rules: Converted
    settings: config.Settings


@dataclass
class Row:
    id: str
    title: str  # a name, or a msgid when ``key`` / ``kind`` says so
    state: str = "new"  # new | changed | same
    key: str = ""  # a setting
    now: Any = ""
    new: Any = ""
    added: list[str] | None = None  # entries of a list that come in or change
    direction: str = ""
    enabled: bool | None = None  # of a rule: as it would be written
    enabled_there: bool | None = None
    broken: bool = False
    objects: list[tuple[str, Any]] = field(default_factory=list)
    count: tuple[int, int] | None = None  # personal lists: (entries, of them new)
    notes: list[Note] = field(default_factory=list)


@dataclass
class Section:
    id: str
    title: str
    hint: str
    ticked: bool
    rows: list[Row]

    @property
    def changes(self) -> list[Row]:
        return [r for r in self.rows if r.state != "same"]


@dataclass
class Report:
    rules: int = 0
    groups: int = 0
    settings: int = 0
    lists: int = 0
    off: int = 0  # of the rules: written switched off
    dkim: int = 0  # the key

    def counts(self) -> dict[str, int]:
        return {k: v for k, v in self.__dict__.items() if v}


def translate(backup: Backup) -> Source:
    conv = rules.convert(backup)
    return Source(backup.version, conv, config.convert(backup, conv))


# --- names: ours and theirs side by side -------------------------------------------------------------------
class _Names:
    """Gives every object of the other gateway its name here. The same object under the same name is
    used as it is; another
    one under a taken name becomes "name (imported)"."""

    def __init__(self, session: Session, replace: bool) -> None:
        data = {"groups": [], "rules": []} if replace else store.parse_yaml(store.export_rules(session))
        self.have = {g["name"]: g for g in data["groups"]}
        self.rules = {r["name"]: r for r in data["rules"]}
        self.actions = {action_objects.canonical(action_objects.describe(i["type"], i["value"])): n
                        for n, g in self.have.items() if g["kind"] == action_objects.KIND
                        for i in g["items"][:1]}
        self.groups: dict[str, dict[str, Any]] = {}  # to be written

    @staticmethod
    def _free(name: str, taken, same) -> tuple[str, bool]:
        """(the name to use, it is there already)."""
        out, n = name, 1
        while out in taken or out in action_objects.BUILTIN:
            if out in taken and same(taken[out]):
                return out, True
            out, n = f"{name} (imported)" if n == 1 else f"{name} (imported {n})", n + 1
        return out, False

    def group(self, g: Group) -> str:
        data = g.data()

        def same(other: dict[str, Any]) -> bool:
            return all(other.get(k) == data.get(k) for k in ("kind", "items", "mode"))

        name, there = self._free(g.name, {**self.have, **self.groups}, same)
        if not there:
            self.groups[name] = {**data, "name": name}
        return name

    def action(self, desc: dict[str, Any], source_name: str) -> str:
        built_in = action_objects.builtin_name(desc)
        if built_in:
            return built_in
        key = action_objects.canonical(desc)
        if key not in self.actions:
            name, _there = self._free(source_name or action_objects.suggested_name(desc),
                                      {**self.have, **self.groups}, lambda _o: False)
            value = {k: v for k, v in desc.items() if k != "type"}
            self.groups[name] = {"name": name, "kind": action_objects.KIND, "description": "",
                                 "items": [{"type": desc["type"], "value": value}]}
            self.actions[key] = name
        return self.actions[key]

    def rule(self, r: ImportedRule, by_name: dict[str, Group]) -> tuple[dict[str, Any], bool]:
        """(the rule as it would be written, it is there already)."""
        data: dict[str, Any] = {"direction": r.direction}
        for block in ("from", "to", "what", "when"):
            data[block] = [self.group(by_name[n]) for n in r.fields.get(block, [])]
        data["actions"] = [self.action(d, n) for d, n in zip(r.actions, r.action_names, strict=True)]
        if r.modes:
            data["modes"] = r.modes

        def same(other: dict[str, Any]) -> bool:
            return all((other.get(k) or None) == (data.get(k) or None)
                       for k in ("direction", "from", "to", "what", "when", "actions", "modes"))

        name, there = self._free(r.name, self.rules, same)
        out = {**data, "name": name}
        if not there:
            self.rules[name] = out
        return out, there


# --- the page ----------------------------------------------------------------------------------------------
def preview(session: Session, src: Source, mode: str = "add") -> list[Section]:
    """Every section that has something in the backup."""
    replace = mode == "replace"
    rows: dict[str, list[Row]] = {s[0]: [] for s in SECTIONS}
    by_name = {g.name: g for g in src.rules.groups}
    names = _Names(session, replace)
    in_rules: set[str] = set()
    for r in src.rules.rules:
        in_rules |= {n for block in r.fields.values() for n in block}
        data, there = names.rule(r, by_name)
        rows["rules"].append(Row(
            f"rule:{r.source_id}", data["name"], "same" if there else "new", direction=r.direction,
            enabled=replace and r.enabled and not r.broken, enabled_there=r.enabled, broken=r.broken,
            notes=r.notes))
    for g in src.rules.groups:
        if g.name in in_rules or g.source_id < 0:
            continue
        before = len(names.groups)
        name = names.group(g)
        rows["groups"].append(Row(f"group:{g.source_id}", name, "new" if len(names.groups) > before
        else "same",
                                  broken=g.broken, objects=[(i["type"], i["value"]) for i in g.items],
                                  notes=g.notes))
    svc = SettingsService(session)
    for s in src.settings.settings:
        now = svc.get(s.key)
        values, added = _values(svc, s)
        rows[s.section].append(Row(
            f"set:{s.key}", s.key, "changed" if _differs(svc, values) else "same", key=s.key, now=now,
            new=values[s.key], added=added,
            notes=([s.note] if s.note else [])
            + ([(TOGETHER, {"num": values[LIMIT]})] if LIMIT in values else [])
            + ([(MARK_TOO, {})] if MARK in values else [])))
    if src.settings.key:
        rows["dkim"].insert(0, _key_row(src.settings.key))
    for kind, entries in src.settings.lists.items():
        new = len(_missing(session, kind, entries))
        rows["lists"].append(Row(f"list:{kind}", kind, "new" if new else "same",
                                 count=(len(set(entries)), new)))
    return [Section(i, title, hint, ticked, rows[i]) for i, title, hint, ticked in SECTIONS if rows[i]]


def _key_row(key: config.DkimKey) -> Row:
    """``now`` and ``new``: bits of the keys, 0 when there is none."""
    ours = dkim_sign.present(key.selector)
    state = "new" if ours is None else "same" if ours[0] == key.pem else "changed"
    note = KEY_REPLACED if state == "changed" else KEY_SELECTOR
    return Row(KEY, config.DKIM_KEY, state, now=ours[1] if ours else 0, new=key.bits,
               notes=[(note, {"selector": key.selector})])


def _need_key(svc: SettingsService, src: Source, values: dict[str, Any], comes: bool) -> None:
    """Signing without a key holds all outgoing mail back, with a wrong one it is worse than none: such an
    import is refused. ``comes``: only a trial, the chosen key will be in place before the settings."""
    if not {"dkim.sign", "dkim.selector"} & set(values):
        return
    selector = values.get("dkim.selector", svc.get("dkim.selector"))
    if values.get("dkim.sign", svc.get("dkim.sign")) != "on":
        return
    theirs = src.settings.key if src.settings.key and src.settings.key.selector == selector else None
    if comes and theirs:
        return
    ours = dkim_sign.present(selector)
    if ours is None:
        raise PlanError(NO_KEY, selector=selector)
    if theirs and ours[0] != theirs.pem:
        raise PlanError(OTHER_KEY, selector=selector)


LIMIT, MARK = "dnsbl.threshold", "dnsbl.mark_threshold"


def _differs(svc: SettingsService, values: dict[str, Any]) -> bool:
    return any(v != svc.get(k) for k, v in values.items() if not k.endswith(".comments"))


def _ident(key: str, row: list[str]) -> str:
    return (f"{row[0]}={row[1]}" if key == setting_forms.DNSBL else row[0]).lower()


def _values(svc: SettingsService, s: config.Setting) -> tuple[dict[str, Any], list[str] | None]:
    """(settings to write, entries of a list that come in or change)."""
    from gw.settings.registry import REGISTRY, get_def

    if s.rows is None:
        return {s.key: get_def(s.key).coerce(s.value)}, None
    notes = setting_forms.comments_key(s.key)
    ours = setting_forms.rows(s.key, svc.get(s.key), svc.get(notes) if notes in REGISTRY else "")
    have = {_ident(s.key, r): r for r in ours}
    out = {} if s.replace else dict(have)
    added = []
    for row in s.rows:
        ident = _ident(s.key, row)
        old = have.get(ident)
        comment = notes in REGISTRY
        if old is not None and comment and not row[-1]:
            row = [*row[:-1], old[-1]]
        cells = row[:-1] if comment else row
        if old is None or cells != (old[:-1] if comment else old):
            added.append(setting_forms.join_rows(s.key, [row])[0])
        elif not s.replace:
            row = old  # the same entry: our comment stays
        out[ident] = row
    value, comments = setting_forms.join_rows(s.key, list(out.values()))
    if not added and len(out) == len(have):
        value = svc.get(s.key)  # written another way, the same list
    result = {s.key: value}
    if notes in REGISTRY:
        result[notes] = comments
    if s.key == setting_forms.DNSBL:  # the weights mean nothing without their threshold
        result[LIMIT] = get_def(LIMIT).coerce(s.value)
        if svc.get(MARK) > result[LIMIT]:
            result[MARK] = result[LIMIT]  # the lower threshold may not be above the refusal (ADR-0020)
    return result, added


def _missing(session: Session, kind: str, entries: list[tuple[str, str]]) -> list[tuple[str, str]]:
    rows = session.execute(select(UserList.owner, UserList.pattern).where(UserList.kind == kind))
    have = {tuple(r) for r in rows}
    return [e for e in dict.fromkeys(entries) if e not in have]


# --- the import --------------------------------------------------------------------------------------------
def apply(session: Session, src: Source, chosen: set[str], mode: str, actor: str,
          write: bool = True, key_written: bool = False) -> Report:
    """Write the chosen rows (ids of ``preview``) at once; an exception leaves everything as it was.
    ``write=False``: do the same and take it back, to know before our own backup that it will succeed.
    ``key_written``: root has put the DKIM key in place already, for the report."""
    try:
        rep = Report(dkim=int(key_written))
        _apply_rules(session, src, chosen, mode, actor, rep)
        for kind, entries in src.settings.lists.items():
            if f"list:{kind}" in chosen:
                for owner, pattern in _missing(session, kind, entries):
                    session.add(UserList(owner=owner, kind=kind, pattern=pattern, created_by=actor,
                                         created_at=utcnow()))
                    rep.lists += 1
        svc = SettingsService(session)
        values: dict[str, Any] = {}
        for s in src.settings.settings:
            if f"set:{s.key}" in chosen:
                new, _added = _values(svc, s)
                rep.settings += _differs(svc, new)
                values |= new
        _need_key(svc, src, values, comes=not write and KEY in chosen)
        errors = svc.set_many(values, actor, commit=False)
        if errors:
            raise next(iter(errors.values()))
        session.add(Audit(actor=actor, action="import.run", object=src.version or "backup", old_value=None,
                          new_value=json.dumps(rep.counts(), sort_keys=True)))
        if write:
            session.commit()
        else:
            session.flush()
            session.rollback()
        return rep
    except BaseException:
        session.rollback()
        raise


def _apply_rules(session: Session, src: Source, chosen: set[str], mode: str, actor: str, rep: Report) -> None:
    import yaml

    picked = [r for r in src.rules.rules if f"rule:{r.source_id}" in chosen]
    loose = [g for g in src.rules.groups if f"group:{g.source_id}" in chosen]
    if not picked and not loose:
        return
    store.lock(session)  # nobody adds a rule between our reading and writing
    replace = mode == "replace" and bool(picked)
    by_name = {g.name: g for g in src.rules.groups}
    names = _Names(session, replace)
    new = []
    for r in picked:
        data, there = names.rule(r, by_name)
        if not there:
            enabled = replace and r.enabled and not r.broken
            new.append({**data, "enabled": enabled, "priority": 0})
            rep.off += not enabled
    for g in loose:
        names.group(g)
    before = [r.id for r in edit.ordered(session)]
    old = {"groups": [], "rules": []} if replace else store.parse_yaml(store.export_rules(session))
    if len(old["rules"]) + len(new) > edit.MAX_ORDERED:
        raise PlanError(TOO_MANY, num=edit.MAX_ORDERED)
    merged = {"groups": [*old["groups"], *names.groups.values()], "rules": [*old["rules"], *new]}
    if replace:  # the order of the other gateway at once: every rule is written anyway
        step = 10 if len(new) <= 11 else max(1, 100 // max(1, len(new) - 1))
        for i, r in enumerate(new):
            r["priority"] = 100 - i * step
    text = yaml.safe_dump(merged, allow_unicode=True, sort_keys=False)
    done = store.import_rules(session, text, actor, apply=True, commit=False)
    if not replace and (done.rules_removed or done.groups_removed):
        raise PlanError(CHANGED)
    rep.rules, rep.groups = len(new), len(done.groups_added) + (len(done.groups_changed) if replace else 0)
    if new and not replace:  # below ours, in the order of the other gateway
        ids = {r.name: r.id for r in session.scalars(select(Rule))}
        edit.reorder(session, before + [ids[r["name"]] for r in new], actor, audit=False, commit=False)


# --- between the upload and the import ----------------------------------------------------------------------
@dataclass
class Job:
    """One uploaded backup. It lives in the memory of the console and is gone with it."""

    source: Source
    actor: str
    filename: str
    used: datetime = field(default_factory=lambda: datetime.now(UTC))
    mode: str = "add"
    chosen: set[str] | None = None  # row ids; None until the choice is sent
    ticked: set[str] = field(default_factory=set)  # sections
    backup: str = ""  # the request of our own backup before the import
    key_request: str = ""  # then of the DKIM key: the settings are written only when it is in place
    report: Report | None = None


__all__ = ["Job", "PlanError", "Report", "RuleError", "Section", "Source", "apply", "preview", "translate"]
