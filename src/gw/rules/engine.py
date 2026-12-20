"""Rule engine (PLAN.md §5, ADR-0012): rules by priority, decision per recipient.

* direction must match (``both`` matches either; an ``in`` rule never sees port 26 and vice versa);
* inside a field (from / to / what / when) groups and their items are OR-linked; fields are AND-linked;
  an empty field matches everything in that direction;
* actions of a matching rule run in a fixed order: changes to the message first, then the final action
  (accept / block / bounce / drop / quarantine), which stops the evaluation for this recipient;
* a tag only marks the message in the Tracking Center (stored with the rule hit);
* no final action matched → accept;
* actions are named (ADR-0019): built-in final actions and action objects (gw.rules.actions).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from zoneinfo import ZoneInfo

from gw.i18n import N_
from gw.rules import objects
from gw.rules.facts import Facts
from gw.rules.objects import Directory, Item, ObjectError

# block: report to the sender as the setting rules.ndr_on_block says; bounce: always; drop: never (other gateway)
FINAL = ("accept", "block", "bounce", "drop", "quarantine")
BLOCKING = ("block", "bounce", "drop")
# redirect (another recipient) and route (another delivery host) change where the message goes
MODIFY = ("header", "header_remove", "subject_tag", "remove_attachments", "disclaimer", "redirect", "route")
SIDE = ("notify", "bcc")  # separate messages; never change the decision
LOG = ("tag",)  # only a mark in the Tracking Center
NOTIFY_TARGETS = ("__SENDER__", "__ADMIN__", "__RCPT__")
_EMAIL = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,75}$")
# a message without these is broken or unreadable: never removed by a rule
PROTECTED_HEADERS = ("from", "to", "cc", "date", "message-id", "mime-version", "content-type",
                     "content-transfer-encoding", "content-disposition")
ROUTE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
TAG = re.compile(r"^[\w][\w .:-]{0,23}$")
ALL = FINAL + MODIFY + SIDE + LOG
QUARANTINE_KINDS = ("spam", "virus", "attachment")
DIRECTIONS = ("in", "out", "both")
FIELDS = ("from", "to", "what", "when")
FIELD_KIND = {"from": "who", "to": "who", "what": "what", "when": "when"}


class RuleError(ValueError):
    """A rule or group that cannot be loaded; the message is deferred, never let through unchecked."""

    def __init__(self, message: str, ui: str | None = None, **params: object) -> None:
        super().__init__(message)
        self.ui = ui
        self.params = params


@dataclass(frozen=True)
class Group:
    name: str
    kind: str
    items: tuple[Item, ...]


@dataclass(frozen=True)
class Action:
    type: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PreparedRule:
    id: int | None
    name: str
    version: int
    direction: str
    priority: int
    fields: dict[str, tuple[Group, ...]]
    actions: tuple[Action, ...]  # changes first, then at most one final action

    @property
    def attachment_items(self) -> tuple[Item, ...]:
        return tuple(i for g in self.fields["what"] for i in g.items if i.type in objects.ATTACHMENT_TYPES)


@dataclass(frozen=True)
class Hit:
    rule_id: int | None
    rule_name: str
    rule_version: int
    action: str  # the action type; "tag:<text>" and "route:<name>" carry their argument (32 characters)


def hit_label(a: Action) -> str:
    if a.type == "tag":
        return f"tag:{a.params.get('tag')}"
    if a.type == "route":
        return f"route:{a.params.get('host')}"
    return a.type


@dataclass(frozen=True)
class Change:
    """A change to the message: header or attachment removal (with the items that select attachments)."""

    type: str
    params: tuple[tuple[str, Any], ...]
    items: tuple[Item, ...] = ()
    rule_name: str = ""


@dataclass(frozen=True)
class Decision:
    final: str  # accept | block | bounce | drop | quarantine
    kind: str | None  # quarantine kind
    changes: tuple[Change, ...]
    hits: tuple[Hit, ...]
    side: tuple[Change, ...] = ()  # notify / bcc of the matched rules, in rule order


@dataclass(frozen=True)
class RuleSet:
    rules: tuple[PreparedRule, ...]
    tz: ZoneInfo

    @property
    def empty(self) -> bool:
        return not self.rules


def check_actions(raw: list[dict[str, Any]]) -> tuple[Action, ...]:
    if not isinstance(raw, list):
        raise RuleError("actions must be a list")  # empty: the rule does nothing yet (built step by step)
    out, finals = [], 0
    for a in raw:
        if not isinstance(a, dict) or a.get("type") not in ALL:
            raise RuleError(f"unknown action {a!r} (expected one of: {', '.join(ALL)})",
                            N_("Unknown action type"))
        params = {k: v for k, v in a.items() if k != "type"}
        _check_new(a["type"], params)
        if a["type"] == "quarantine" and params.get("kind") not in QUARANTINE_KINDS:
            raise RuleError(f"quarantine needs kind: one of {', '.join(QUARANTINE_KINDS)}",
                            N_("Quarantine needs a kind: spam, virus or attachment"))
        if a["type"] == "header" and not (str(params.get("field", "")).strip() and "value" in params):
            raise RuleError("header needs field and value", N_("Add header needs a header name and a value"))
        if a["type"] == "header" and str(params["field"]).lower().startswith("x-mkmg-"):
            raise RuleError("header: X-MKMG-* headers belong to the gateway",
                            N_("Headers starting with X-MKMG- belong to the gateway."))
        if a["type"] == "disclaimer" and not str(params.get("text", "")).strip():
            raise RuleError("disclaimer needs a text", N_("The disclaimer needs a text"))
        if a["type"] in SIDE:
            to = str(params.get("to", "")).strip()
            if not (to in NOTIFY_TARGETS and a["type"] == "notify") and not _EMAIL.match(to):
                raise RuleError("notify and bcc need an address (notify also __SENDER__/__ADMIN__/__RCPT__)",
                                N_("Enter an e-mail address"))
        finals += a["type"] in FINAL
        out.append(Action(a["type"], params))
    if finals > 1:
        raise RuleError("a rule may have only one final action")
    # changes first, then copies, notices and tags, the final action last
    return tuple(sorted(out, key=lambda x: 2 if x.type in FINAL else 1 if x.type in SIDE + LOG else 0))


def _check_new(kind: str, params: dict[str, Any]) -> None:
    """Checks of the actions added after stage 6 (owner 20.12.2026:)."""
    if kind == "header_remove":
        name = str(params.get("field", "")).strip()
        if not _HEADER_NAME.match(name):
            raise RuleError("header_remove needs a header name (letters, digits, hyphens)",
                            N_("Header name: letters, digits and hyphens"))
        if name.lower() in PROTECTED_HEADERS or name.lower().startswith(("x-mkmg-", "content-")):
            raise RuleError(
                "header_remove: From, To, Cc, Date, Message-ID, MIME, Content-* and X-MKMG-* stay",
                N_("These headers cannot be removed: From, To, Cc, Date, Message-ID, MIME, Content-* and "
                   "X-MKMG-*"),
            )
    elif kind == "subject_tag":
        tag = str(params.get("tag", ""))
        if not tag.strip() or len(tag) > 64 or any(c in tag for c in "\r\n"):
            raise RuleError("subject_tag needs a tag of one line, at most 64 characters",
                            N_("The subject tag is one line of at most 64 characters"))
        if params.get("position", "prefix") not in ("prefix", "suffix"):
            raise RuleError("subject_tag: position is prefix or suffix",
                            N_("Position: before or after the subject"))
    elif kind == "redirect" and not _EMAIL.match(str(params.get("to", "")).strip()):
        raise RuleError("redirect needs an address", N_("Enter an e-mail address"))
    elif kind == "route" and not ROUTE_NAME.match(str(params.get("host", ""))):
        raise RuleError("route needs a delivery host from the list",
                        N_("Choose a delivery host from the list"))
    elif kind == "tag" and not TAG.match(str(params.get("tag", ""))):
        raise RuleError("tag: letters, digits, spaces and . : - only, at most 24 characters",
                        N_("Tag: letters, digits, spaces and . : - only, at most 24 characters"))


def prepare_rule(rid: int | None, name: str, version: int, direction: str, priority: int, body: dict,
                 groups: dict[str, Group]) -> PreparedRule:
    if direction not in DIRECTIONS:
        raise RuleError(f"{name}: direction must be in, out or both")
    if not isinstance(priority, int) or not 0 <= priority <= 100:
        raise RuleError(f"{name}: priority must be a number 0..100")
    fields: dict[str, tuple[Group, ...]] = {}
    for f in FIELDS:
        names = body.get(f) or []
        resolved = []
        for g in names:
            if g not in groups:
                raise RuleError(f"{name}: {f}: unknown group {g!r}")
            if groups[g].kind != FIELD_KIND[f]:
                raise RuleError(f"{name}: {f}: group {g!r} is a {groups[g].kind} group")
            if f == "to" and any(i.type == "network" for i in groups[g].items):
                raise RuleError(f"{name}: to: group {g!r} has a network; networks are for \"from\" only")
            resolved.append(groups[g])
        fields[f] = tuple(resolved)
    from gw.rules import actions as action_objects

    named = {g.name: g.items[0].compiled for g in groups.values() if g.kind == action_objects.KIND}
    try:
        actions = check_actions(action_objects.resolve(body.get("actions"), named, name))
    except RuleError as exc:
        raise RuleError(f"{name}: {exc}", exc.ui or str(exc), **exc.params) from exc
    return PreparedRule(rid, name, version, direction, priority, fields, actions)


def prepare_group(name: str, kind: str, items: list[tuple[str, Any]],
                  setting: Callable[[str], Any]) -> Group:
    if kind == "action":  # an action object (ADR-0019): one change, notice or tag; final actions are built in
        from gw.rules import actions as action_objects

        if len(items) != 1 or items[0][0] not in MODIFY + SIDE + LOG:
            raise RuleError(f"action object {name}: one action of: {', '.join(MODIFY + SIDE + LOG)}")
        if name in action_objects.BUILTIN:
            raise RuleError(f"action object {name}: the name belongs to a built-in action")
        desc = action_objects.describe(*items[0])
        try:
            check_actions([desc])
        except RuleError as exc:
            raise RuleError(f"action object {name}: {exc}", exc.ui or str(exc), **exc.params) from exc
        return Group(name, kind, (Item(items[0][0], items[0][1], desc),))
    if kind not in objects.TYPES:
        raise RuleError(f"group {name}: kind must be who, what, when or action")
    try:
        return Group(name, kind, tuple(objects.prepare(kind, t, v, setting) for t, v in items))
    except ObjectError as exc:
        raise RuleError(f"group {name}: {exc}") from exc


def _field(groups: tuple[Group, ...], test: Callable[[Item], bool]) -> bool:
    return not groups or any(test(i) for g in groups for i in g.items)


def evaluate(rs: RuleSet, facts: Facts, recipient: str, directory: Directory | None) -> Decision:
    changes: list[Change] = []
    side: list[Change] = []
    hits: list[Hit] = []
    sender_ip = facts.client_ip
    for r in rs.rules:
        if r.direction not in (facts.direction, "both"):
            continue
        f = r.fields
        if not (_field(f["from"], lambda i: objects.match_address(i, facts.sender, sender_ip, directory))
                and _field(f["to"], lambda i: objects.match_address(i, recipient, None, directory))
                and _field(f["what"], lambda i: objects.match_what(i, facts))
                and _field(f["when"], lambda i: objects.match_when(i, facts.received_at, rs.tz))):
            continue
        for a in r.actions:
            hits.append(Hit(r.id, r.name, r.version, hit_label(a)))
            if a.type in FINAL:
                return Decision(a.type, a.params.get("kind"), tuple(changes), tuple(hits), tuple(side))
            if a.type in LOG:
                continue
            if a.type in SIDE:
                side.append(Change(a.type, tuple(sorted(a.params.items())), (), r.name))
                continue
            changes.append(Change(a.type, tuple(sorted(a.params.items())),
                                  r.attachment_items if a.type == "remove_attachments" else (), r.name))
    return Decision("accept", None, tuple(changes), tuple(hits), tuple(side))
