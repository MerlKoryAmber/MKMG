"""Rule engine (PLAN.md §5, ADR-0012): rules by priority, decision per recipient.

* direction must match (``both`` matches either; an ``in`` rule never sees port 26 and vice versa);
* inside a field (from / to / what / when) groups and their items are OR-linked unless the group or the
  field has another mode (ADR-0034): all, not all, none; fields are AND-linked; an empty field
  matches everything in that direction, whatever its mode;
* What objects with a mode are combined for every part of the message separately (each attachment, and the
  message text, which no attachment object matches); see ``_what_group``;
* actions of a matching rule run in a fixed order: changes to the message first, then the final action
  (accept / block / bounce / drop / quarantine), which stops the evaluation for this recipient;
* points (ADR-0041) change the spam score that the rules **below** compare, for this recipient; when the
  sender is on a personal list of the recipient, the list decides and the points are not counted;
* a tag only marks the message in the Tracking Center (stored with the rule hit);
* no final action matched → accept;
* actions are named (ADR-0019): built-in final actions and action objects (gw.rules.actions).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from gw.i18n import N_
from gw.rules import objects
from gw.rules.facts import Attachment, Facts
from gw.rules.objects import Directory, Item, ObjectError

# block: report to the sender as the setting rules.ndr_on_block says; bounce: always; drop: never (other gateway)
FINAL = ("accept", "block", "bounce", "drop", "quarantine")
BLOCKING = ("block", "bounce", "drop")
# redirect (another recipient) and route (another delivery host) change where the message goes
MODIFY = ("header", "header_remove", "subject_tag", "remove_attachments", "disclaimer", "redirect", "route")
SIDE = ("notify", "bcc")  # separate messages; never change the decision
LOG = ("tag",)  # only a mark in the Tracking Center
SCORE = ("add_points",)  # inbound only: changes the spam score for the rules below
MAX_POINTS = 10.0
NOTIFY_TARGETS = ("__SENDER__", "__ADMIN__", "__RCPT__")
_EMAIL = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,75}$")
# a message without these is broken or unreadable: never removed by a rule
PROTECTED_HEADERS = ("from", "to", "cc", "date", "message-id", "mime-version", "content-type",
                     "content-transfer-encoding", "content-disposition")
ROUTE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
TAG = re.compile(r"^[\w][\w .:-]{0,23}$")
OWN = MODIFY + SIDE + LOG + SCORE  # the types of the action objects
ALL = FINAL + OWN
DIRECTIONS = ("in", "out", "both")
FIELDS = ("from", "to", "what", "when")
MODES = ("any", "all", "not_all", "none")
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
    mode: str = "any"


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
    modes: dict[str, str] = field(default_factory=dict)  # field → mode, only when it is not "any"

    @property
    def uses_ad_list(self) -> bool:
        return any(i.type in objects.AD_LIST_TYPES for f in ("from", "to")
                   for g in self.fields[f] for i in g.items)

    @property
    def refuses_on_receipt(self) -> bool:
        """The rule only blocks, and needs nothing of the message to decide: Postfix refuses the recipient at
        once instead (ADR-0043). Only there: a message that was taken is never thrown away by it, the sender
        would not know, and a mailbox made just now is not in the list yet."""
        return (self.direction in ("in", "both") and not self.fields["what"]
                and any(i.type in objects.AD_LIST_TYPES for g in self.fields["to"] for i in g.items)
                and len(self.actions) == 1 and self.actions[0].type in ("block", "bounce"))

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
    if a.type == "add_points":
        return f"add_points:{points_of(a):+.1f}"
    return a.type


def quarantine_kind(r: PreparedRule, facts: Facts) -> str:
    """One action "Quarantine" (owner 25.12.2026), the kind follows from the message and the rule: a found
    virus is only for administrators; the model learns only from what was held as spam."""
    if facts.result("antivirus") == "virus":
        return "virus"
    files = any(i.type in objects.NOT_SPAM_TYPES for g in r.fields["what"] for i in g.items)
    return "attachment" if files else "spam"


def points_of(a: Action) -> float:
    return float(a.params["points"])


@dataclass(frozen=True)
class Change:
    """A change to the message: header or attachment removal (with the items that select attachments)."""

    type: str
    params: tuple[tuple[str, Any], ...]
    items: tuple[Item, ...] = ()
    rule_name: str = ""
    only: frozenset[Attachment] | None = None  # the attachments a rule with modes selected, instead of items


@dataclass(frozen=True)
class Decision:
    final: str  # accept | block | bounce | drop | quarantine
    kind: str | None  # quarantine kind
    changes: tuple[Change, ...]
    hits: tuple[Hit, ...]
    side: tuple[Change, ...] = ()  # notify / bcc of the matched rules, in rule order
    points: float | None = None  # what the rules added to the spam score; None: nothing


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
    elif kind == "add_points":
        value = params.get("points")
        good = isinstance(value, (int, float)) and not isinstance(value, bool)
        # the comparison is false for nan and inf
        if not good or not 0.1 <= abs(value) <= MAX_POINTS or round(value, 1) != value:
            raise RuleError("add_points: a number from -10 to 10, not 0, at most one decimal",
                            N_("Points: a number from −10 to 10, not 0, at most one digit after the point"))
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

    modes = check_modes(body.get("modes"), name)
    named = {g.name: g.items[0].compiled for g in groups.values() if g.kind == action_objects.KIND}
    try:
        actions = check_actions(action_objects.resolve(body.get("actions"), named, name))
    except RuleError as exc:
        raise RuleError(f"{name}: {exc}", exc.ui or str(exc), **exc.params) from exc
    if direction != "in" and any(a.type in SCORE for a in actions):
        raise RuleError(f"{name}: add_points works only in inbound rules (direction: in)",
                        N_("Points can be added only by an inbound rule: choose the direction Inbound"))
    return PreparedRule(rid, name, version, direction, priority, fields, actions, modes)


def check_modes(raw: Any, name: str) -> dict[str, str]:
    """Modes of the fields of a rule; "any" is the default and is not kept."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or any(k not in FIELDS or v not in MODES for k, v in raw.items()):
        raise RuleError(f"{name}: modes: a mapping of {', '.join(FIELDS)} to {', '.join(MODES)}")
    return {k: raw[k] for k in FIELDS if raw.get(k, "any") != "any"}


def prepare_group(name: str, kind: str, items: list[tuple[str, Any]],
                  setting: Callable[[str], Any], mode: str = "any") -> Group:
    if mode not in MODES or (kind == "action" and mode != "any"):
        raise RuleError(f"group {name}: mode must be one of: {', '.join(MODES)}")
    if kind == "action":  # an action object (ADR-0019): one change, notice or tag; final actions are built in
        from gw.rules import actions as action_objects

        if len(items) != 1 or items[0][0] not in OWN:
            raise RuleError(f"action object {name}: one action of: {', '.join(OWN)}")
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
        return Group(name, kind, tuple(objects.prepare(kind, t, v, setting) for t, v in items), mode)
    except ObjectError as exc:
        raise RuleError(f"group {name}: {exc}") from exc


def _combine(results: Iterable[bool], mode: str) -> bool:
    """An empty list matches nothing, so "none" and "not all" of it match (an empty list of exceptions).
    Stops at the first result that decides: a group of AD costs a query."""
    if mode in ("any", "none"):
        return any(results) != (mode == "none")
    seen = False
    for r in results:
        seen = True
        if not r:
            return mode == "not_all"
    return seen != (mode == "not_all")


def _field(groups: tuple[Group, ...], mode: str, test: Callable[[Item], bool]) -> bool:
    return not groups or _combine((_combine((test(i) for i in g.items), g.mode) for g in groups), mode)


def _what_group(g: Group, facts: Facts) -> tuple[bool, frozenset[Attachment]]:
    """(the group matches, the attachments it selects). The items are combined for every part separately: an
    object about the whole message (score, virus, header) is the same for all parts, an object about an
    attachment is false for the message text. So "none of: *.pdf" matches a message without attachments, as
    in the other gateway, and selects every attachment that is not a PDF."""
    of_parts = [i for i in g.items if i.type in objects.ATTACHMENT_TYPES]
    whole = {id(i): objects.match_what(i, facts) for i in g.items if i.type not in objects.ATTACHMENT_TYPES}

    def part(att: Attachment | None) -> bool:
        return _combine([whole[id(i)] if id(i) in whole else
                         att is not None and objects.attachment_matches(i, att) for i in g.items], g.mode)

    if not of_parts:
        return part(None), frozenset()
    chosen = frozenset(a for a in facts.attachments if part(a))
    matched = bool(chosen) or part(None)
    if g.mode == "any":  # a message object next to it does not select the attachments
        chosen = frozenset(a for a in chosen if any(objects.attachment_matches(i, a) for i in of_parts))
    return matched, chosen


def _what(r: PreparedRule, facts: Facts) -> tuple[bool, frozenset[Attachment] | None]:
    """(the field matches, the attachments selected by it; None: by ``attachment_items``, no modes used)."""
    groups, mode = r.fields["what"], r.modes.get("what", "any")
    if mode == "any" and all(g.mode == "any" for g in groups):
        return _field(groups, mode, lambda i: objects.match_what(i, facts)), None
    results = [_what_group(g, facts) for g in groups]
    chosen = frozenset(a for matched, atts in results if matched for a in atts)
    return _combine([m for m, _a in results], mode), chosen if r.attachment_items else None


def _addressed(r: PreparedRule, sender: str, sender_ip: str | None, recipient: str, at: datetime,
               tz: ZoneInfo, directory: Directory | None) -> bool:
    """From, To and When of the rule. A rule about the AD list does nothing without a list: with "none must
    match" it would act on everybody."""
    if r.uses_ad_list and (directory is None or not directory.list_ready()):
        return False
    f, m = r.fields, r.modes
    return (_field(f["from"], m.get("from", "any"),
                   lambda i: objects.match_address(i, sender, sender_ip, directory))
            and _field(f["to"], m.get("to", "any"),
                       lambda i: objects.match_address(i, recipient, None, directory))
            and _field(f["when"], m.get("when", "any"), lambda i: objects.match_when(i, at, tz)))


def refused_on_receipt(rs: RuleSet, sender: str, sender_ip: str | None, recipient: str, at: datetime,
                       directory: Directory | None) -> PreparedRule | None:
    """The rule that refuses this recipient before the message is taken, or None: take it, the rules decide
    then. A rule above that ends the way of the message for this recipient, or may accept it by its content,
    goes first."""
    for r in rs.rules:
        if r.direction not in ("in", "both"):
            continue
        if not _addressed(r, sender, sender_ip, recipient, at, rs.tz, directory):
            continue
        if r.refuses_on_receipt:
            return r
        final = r.actions[-1].type if r.actions and r.actions[-1].type in FINAL else None
        if final == "accept" or final and not r.fields["what"]:
            return None
    return None


def evaluate(rs: RuleSet, facts: Facts, recipient: str, directory: Directory | None) -> Decision:
    changes: list[Change] = []
    side: list[Change] = []
    hits: list[Hit] = []
    for r in rs.rules:
        if r.direction not in (facts.direction, "both"):
            continue
        if r.refuses_on_receipt:
            continue  # it has done its work before the message was taken
        if not _addressed(r, facts.sender, facts.client_ip, recipient, facts.received_at, rs.tz, directory):
            continue
        matched, chosen = _what(r, facts)
        if not matched:
            continue
        for a in r.actions:
            if a.type == "remove_attachments" and chosen is not None and not (chosen or a.params.get("all")):
                continue  # the rule matched by its other parts: nothing to remove, no copy to keep
            if a.type in SCORE:
                counted = not facts.score_adjust  # a personal list of the recipient outranks any points
                hits.append(Hit(r.id, r.name, r.version, hit_label(a) + ("" if counted else ":list")))
                if counted:
                    facts = replace(facts, points=round((facts.points or 0.0) + points_of(a), 1))
                continue
            hits.append(Hit(r.id, r.name, r.version, hit_label(a)))
            if a.type in FINAL:
                kind = quarantine_kind(r, facts) if a.type == "quarantine" else None
                return Decision(a.type, kind, tuple(changes), tuple(hits), tuple(side),
                                facts.points)
            if a.type in LOG:
                continue
            if a.type in SIDE:
                side.append(Change(a.type, tuple(sorted(a.params.items())), (), r.name))
                continue
            changes.append(Change(a.type, tuple(sorted(a.params.items())),
                                  r.attachment_items if a.type == "remove_attachments" else (), r.name,
                                  chosen if a.type == "remove_attachments" else None))
    return Decision("accept", None, tuple(changes), tuple(hits), tuple(side), facts.points)
