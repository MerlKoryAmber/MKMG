"""Rules and objects of a the other gateway backup → groups and rules of the gateway (ADR-0034).

Object types and values as the rule database writes them. What cannot be carried over exactly is said in a note;
a rule that lost an object or an action is ``broken``: it is imported switched off whatever the other gateway had.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from gw.i18n import N_
from gw.transfer.backup import Backup, Row, bytea, number, text
from gw.rules import actions as action_objects
from gw.rules import engine
from gw.settings.validators import items as split_items

FIELDS = {0: "from", 1: "to", 2: "when", 3: "what", 4: "actions"}  # RuleGroup.Grouptype
KINDS = ("who", "what", "when", "action")
BLOCK_KIND = {"from": "who", "to": "who", "when": "when", "what": "what", "actions": "action"}
DIRECTIONS = {0: "in", 1: "out", 2: "both"}

LOST_OBJECT = N_("Object left out: {what}")
LOST_ACTION = N_("Action left out: {what}")
MISSING = N_("a group of objects that is not in the backup or does not belong in this block")
REGEX = N_("a regular expression that only Perl understands ({value})")
LDAP_ANY = N_("\"any\" or \"no\" account of LDAP")
UNKNOWN = N_("an unknown object (type {value})")
BAD_VALUE = N_("a value the gateway does not accept ({value})")
CONTENT = N_("The content type is compared as the letter names it; the other gateway also looks at the file itself.")
MESSAGE_TEXT = N_("The content type is compared for attachments only, not for the text of the message.")
IN_ARCHIVES = N_("The content types of files inside archives are not compared, only that of the archive "
                 "itself.")
PART_HEADERS = N_("Only the headers of the message are compared, not those of its parts.")
OWN_NAME = N_("The name is looked for inside archives only, not among the attachments themselves.")
NETWORK_TO = N_("IP networks are left out of \"To\": a recipient has no address, they matched nothing before either.")
NOTICE_TEXT = N_("The notice uses the text of the gateway, not that of the other one.")
NOTICE_COPY = N_("The notice does not attach the message.")
REMOVED_TEXT = N_("The notice in place of an attachment is that of the gateway.")
HTML = N_("The disclaimer is carried over as plain text, without HTML.")
ON_TOP = N_("The disclaimer goes to the end of the message, it was at the top before.")
MACRO = N_("a header with a variable the gateway does not have ({value})")
QUARANTINE = N_("This rule puts everything into the spam quarantine; the other gateway puts infected mail into the virus "
                "quarantine by itself. Keep a rule about viruses above it.")
QUARANTINE_VIRUS = N_("This rule puts everything into the virus quarantine; the other gateway does so only with infected "
                      "mail.")
ONE_FINAL = N_("Only the first final action is kept, the other gateway would stop there too.")

Note = tuple[str, dict[str, Any]]  # msgid and its parameters; a parameter may be a Note itself


@dataclass
class Group:
    source_id: int
    name: str
    kind: str
    description: str
    mode: str
    items: list[dict[str, Any]] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    broken: bool = False

    def data(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "description": self.description, "items": self.items,
                **({} if self.mode == "any" else {"mode": self.mode})}


@dataclass
class ImportedRule:
    source_id: int
    name: str
    direction: str
    enabled: bool
    fields: dict[str, list[str]] = field(default_factory=dict)  # from / to / what / when → group names
    modes: dict[str, str] = field(default_factory=dict)
    actions: list[dict[str, Any]] = field(default_factory=list)  # descriptions, with the the other gateway name
    action_names: list[str] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    broken: bool = False


@dataclass
class Converted:
    groups: list[Group] = field(default_factory=list)
    rules: list[ImportedRule] = field(default_factory=list)  # in the order they run
    skip_networks: list[str] = field(default_factory=list)  # exceptions of the mail proxy: networks
    skip_other: list[str] = field(default_factory=list)  # and what else is there


def _mode(attrs: dict[str, str], prefix: str = "") -> str:
    """the other gateway keeps two switches, "and" and "invert"."""
    both = attrs.get(f"{prefix}and", "0") not in ("", "0"), attrs.get(f"{prefix}invert", "0") not in ("", "0")
    return {(False, False): "any", (True, False): "all", (False, True): "none", (True, True): "not_all"}[both]


# --- regular expressions -----------------------------------------------------------------------------------
_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
            "space": r"\s", "word": r"\w", "xdigit": "0-9A-Fa-f", "blank": r" \t", "punct": r"!-/:-@\[-`{-~"}
_PERL_ONLY = re.compile(r"\\[QEKhHRXGCNpPlLuUg]|\\k[{<']|\(\?(?:[|{?&R+]|-?\d|\(DEFINE)|\(\*|\[\[[:.=]")


def regex(pattern: str) -> str | None:
    """The same expression for Python, None when it means something only to Perl."""
    pattern = re.sub(r"^\(\?i\)", "", pattern)  # case never matters here
    out = re.sub(r"\[:(\w+):\]", lambda m: _CLASSES.get(m[1], m[0]), pattern)
    out = re.sub(r"(?<!\\)((?:\\\\)*)\\z", r"\1\\Z", out)
    if _PERL_ONLY.search(re.sub(r"\\\\", "", out)) or "[:" in out:
        return None
    try:
        re.compile(out, re.IGNORECASE)
    except (re.error, OverflowError, RecursionError):
        return None
    return out


def _alternatives(rx: str) -> list[str]:
    """The choices of ``a|b|c`` outside brackets and classes; ``^`` in them also means "after a folder"."""
    start_here = "(?:^|(?<=/))"
    out, start, depth, in_class, i = [], 0, 0, False, 0
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            if not in_class and rx[i + 1:i + 2] == "A":
                rx = rx[:i] + start_here + rx[i + 2:]
                i += len(start_here)
                continue
            i += 1
        elif c == "^" and not in_class:
            rx = rx[:i] + start_here + rx[i + 1:]
            i += len(start_here)
            continue
        elif in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            i += rx[i + 1:i + 2] == "^"
            i += rx[i + 1:i + 2] == "]"  # a "]" that comes first is a member of the class
        elif c in "()":
            depth += 1 if c == "(" else -1
        elif c == "|" and depth == 0:
            out.append(rx[start:i])
            start = i + 1
        i += 1
    return [*out, rx[start:]]


def _in_archive(rx: str) -> str:
    """``^rx$`` for the last part of a path. As in the other gateway the anchors belong to the first and the last choice."""
    parts = [f"(?:{p})" for p in _alternatives(rx)]
    parts[1:] = [f"[^/]*?{p}" for p in parts[1:]]
    parts[-1] += "$"
    return f"(?:^|/)(?=[^/]*$)(?:{'|'.join(parts)})"


# --- objects -----------------------------------------------------------------------------------------------
class _Skip(Exception):
    def __init__(self, msgid: str, value: str = "") -> None:
        self.note: Note = (msgid, {"value": value[:80]} if value else {})


def _need_regex(value: str) -> str:
    out = regex(value)
    if out is None or not value:
        raise _Skip(REGEX, value)
    return out


def _network(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError as exc:
        raise _Skip(BAD_VALUE, value) from exc


def _who(otype: int, value: str) -> dict[str, Any]:
    value = value.strip()
    if otype == 1000:
        rx = _need_regex(value)
        # the other gateway compares with ^value$: with "a|b" the anchors belong to the ends of it, not to each choice
        return {"type": "regex", "value": rf"(?s:.*?)(?:^{rx}$)(?s:.*)" if "|" in rx else rx}
    if otype == 1001:
        return {"type": "email", "value": value}
    if otype == 1002:
        return {"type": "domain", "value": value.lower()}
    if otype in (1003, 1004):
        return {"type": "network", "value": _network(value)}
    if otype in (1005, 1006):
        name = value.partition(":")[2].strip()
        if otype == 1005 and name in ("", "-"):
            raise _Skip(LDAP_ANY)
        return {"type": "ad_group" if otype == 1005 else "ad_user", "value": name}
    raise _Skip(UNKNOWN, str(otype))


def _what(otype: int, value: str, attrs: dict[str, str], alone: bool,
          notes: list[Note]) -> list[dict[str, Any]]:
    if otype == 3000:
        try:
            return [{"type": "spam_score", "value": {"min": float(value or 5)}}]
        except ValueError as exc:
            raise _Skip(BAD_VALUE, value) from exc
    if otype == 3001:
        return [{"type": "virus", "value": None}]
    if otype in (3002, 3003, 3005):
        name, _colon, rx = value.partition(":")
        rx = _need_regex(rx)
        if otype == 3002:
            if attrs.get("top_part_only", "0") in ("", "0"):
                notes.append((PART_HEADERS, {}))
            return [{"type": "header", "value": {"field": name.strip(), "regex": rx}}]
        notes.append((CONTENT if otype == 3003 else IN_ARCHIVES, {}))
        if any(re.search(rx, t, re.IGNORECASE) for t in ("text/plain", "text/html")):
            notes.append((MESSAGE_TEXT, {}))
        return [{"type": "content_type", "value": {"regex": rx}}]
    if otype in (3004, 3006):
        rx = _need_regex(value)
        named = {"type": "filename", "value": {"regex": f"^{rx}$"}}
        if otype == 3004:
            return [named]
        inside = {"type": "archive_filename", "value": {"regex": _in_archive(rx)}}
        if alone:  # the other gateway looks at the attachment and at the files in it; two objects say the same
            return [named, inside]
        notes.append((OWN_NAME, {}))
        return [inside]
    raise _Skip(UNKNOWN, str(otype))


def _when(otype: int, value: str) -> dict[str, Any]:
    if otype != 2000:
        raise _Skip(UNKNOWN, str(otype))
    m = re.fullmatch(r"\s*(\d+):(\d+)\s*-\s*(\d+):(\d+)\s*", value)
    if m:
        start, end = int(m[1]) * 60 + int(m[2]), int(m[3]) * 60 + int(m[4])
    elif m := re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", value):
        start, end = int(m[1]), int(m[2])
    else:
        raise _Skip(BAD_VALUE, value)
    if start >= 1440 or end > 1440:
        raise _Skip(BAD_VALUE, value)
    end = min(1440, end + 1)  # the other gateway takes the last minute in, the gateway stops before it
    if end == start:  # round the clock
        start, end = 0, 1440
    return {"type": "timeframe", "value": {"days": [1, 2, 3, 4, 5, 6, 7], "start": f"{start // 60:02}:"
                                           f"{start % 60:02}", "end": f"{end // 60:02}:{end % 60:02}"}}


# --- actions ----------------------------------------------------------------------------------------------
_VARIABLES = {"__SPAMLEVEL__": "__SCORE__"}
_KNOWN = ("__SCORE__", "__SUBJECT__")
_FINAL_ORDER = ("quarantine", "block", "accept")  # their priority in the other gateway
_RECIPIENTS = {"__SENDER__": "__SENDER__", "__ADMIN__": "__ADMIN__", "__RECEIVERS__": "__RCPT__"}


def _variables(value: str) -> str:
    for theirs, ours in _VARIABLES.items():
        value = value.replace(theirs, ours)
    left = [v for v in re.findall(r"__[A-Z][A-Z_]*__", value) if v not in _KNOWN]
    if left:
        raise _Skip(MACRO, left[0])
    return value


def _plain(value: str) -> str:
    import html

    out = re.sub(r"(?i)<br\s*/?>|</(?:p|div|li|tr|h\d)>", "\n", value)
    return re.sub(r"\n{3,}", "\n\n", html.unescape(re.sub(r"<[^<>]*>", "", out))).strip()


def _action(otype: int, value: str, attrs: dict[str, str], notes: list[Note]) -> list[dict[str, Any]]:
    if otype in (4000, 4001):
        return [{"type": "accept" if otype == 4000 else "block"}]
    if otype == 4006:
        return [{"type": "quarantine"}]  # spam or virus: known only in the rule
    if otype == 4002:
        notes.append((NOTICE_TEXT, {}))
        if attrs.get("attach", "N") == "O":
            notes.append((NOTICE_COPY, {}))
        return [{"type": "notify", "to": _RECIPIENTS.get(to, to)} for to in split_items(value)]
    if otype == 4005:
        m = re.fullmatch(r"([01]):(.*)", value, re.DOTALL)
        original, targets = (m[1] == "1", m[2]) if m else (True, value)
        return [{"type": "bcc", "to": to, "original": original} for to in split_items(targets)]
    if otype == 4003:
        name, _colon, new = value.partition(":")
        name, new = name.strip(), _variables(new.strip())
        if name.lower() == "subject" and new.count("__SUBJECT__") == 1:
            before, _s, after = new.partition("__SUBJECT__")
            if bool(before.strip()) != bool(after.strip()):
                tag = before or after
                return [{"type": "subject_tag", "tag": tag.strip(),
                         "position": "prefix" if before.strip() else "suffix"}]
        return [{"type": "header", "field": name, "value": new}]
    if otype == 4007:
        m = re.match(r"([01])(?:,([01]))?(?::(.*))?", value, re.DOTALL)
        if not m:
            raise _Skip(BAD_VALUE, value)
        if (m[3] or "").strip():
            notes.append((REMOVED_TEXT, {}))
        return [{"type": "remove_attachments", "quarantine": m[2] == "1",
                 **({"all": True} if m[1] == "1" else {})}]
    if otype == 4009:
        if attrs.get("top", "0") not in ("", "0"):
            notes.append((ON_TOP, {}))
        if re.search(r"<\w+[^<>]*>", value):
            notes.append((HTML, {}))
            value = _plain(value)
        return [{"type": "disclaimer", "text": value.strip(),
                 "separator": attrs.get("separator", "1") not in ("", "0")}]
    raise _Skip(UNKNOWN, str(otype))


# --- the whole database -----------------------------------------------------------------------------------
def _attributes(rows: list[Row], key: str) -> dict[int, dict[str, str]]:
    out: dict[int, dict[str, str]] = {}
    for r in rows:
        out.setdefault(number(r.get(key)), {})[text(r.get("name"))] = bytea(r.get("value"))
    return out


def _unique(name: str, taken: set[str], fallback: str) -> str:
    base = " ".join(name.split())[:110] or fallback
    out, n = base, 2
    while out in taken or out in action_objects.BUILTIN:
        out, n = f"{base} {n}", n + 1
    taken.add(out)
    return out


def _note(notes: list[Note], note: Note) -> None:
    if note not in notes:
        notes.append(note)


def _group(g: Group, objs: list[tuple[int, int, str]], attrs: dict[int, dict[str, str]]) -> None:
    """Fill a who / what / when group. With one object "all" is the same as "any". An empty who or when group
    with "all" matches in the other gateway, here nothing empty does: the same is said by the opposite mode."""
    if not objs and g.kind != "what":
        g.mode = {"all": "none", "not_all": "any"}.get(g.mode, g.mode)
    if len(objs) == 1:
        g.mode = {"all": "any", "not_all": "none"}.get(g.mode, g.mode)
    for oid, otype, value in objs:
        try:
            if g.kind == "who":
                new = [_who(otype, value)]
            elif g.kind == "when":
                new = [_when(otype, value)]
            else:
                new = _what(otype, value, attrs.get(oid, {}), g.mode in ("any", "none"), found := [])
                for n in found:
                    _note(g.notes, n)
            for item in new:
                engine.prepare_group(g.name, g.kind, [(item["type"], item["value"])], lambda _k: "")
            g.items += [i for i in new if i not in g.items]
        except _Skip as exc:
            _note(g.notes, (LOST_OBJECT, {"what": exc.note}))
            g.broken = True
        except engine.RuleError:
            _note(g.notes, (LOST_OBJECT, {"what": (BAD_VALUE, {"value": value[:80]})}))
            g.broken = True


def convert(backup: Backup) -> Converted:
    t = backup.tables
    out = Converted()
    attrs = _attributes(t.get("attribut", []), "object_id")
    group_attrs = _attributes(t.get("objectgroup_attributes", []), "objectgroup_id")
    rule_attrs = _attributes(t.get("rule_attributes", []), "rule_id")
    objs: dict[int, list[tuple[int, int, str]]] = {}
    for r in sorted(t["object"], key=lambda r: number(r.get("id"))):
        objs.setdefault(number(r.get("objectgroup_id")), []).append(
            (number(r.get("id")), number(r.get("objecttype")), bytea(r.get("value"))))
    taken: set[str] = set()
    groups: dict[int, Group] = {}
    actions: dict[int, tuple[str, list[dict[str, Any]], list[Note], bool]] = {}
    for r in sorted(t["objectgroup"], key=lambda r: number(r.get("id"))):
        gid, kind = number(r.get("id")), text(r.get("class"))
        mine = objs.get(gid, [])
        if kind == "greylist":
            _exceptions(mine, out)
            continue
        if kind not in KINDS:
            continue
        name = text(r.get("name"))
        if kind == "action":
            actions[gid] = (" ".join(name.split())[:100], *_actions(mine, attrs))
            continue
        g = Group(gid, _unique(name, taken, f"Imported {gid}"), kind, text(r.get("info")).strip(" -")[:500],
                  _mode(group_attrs.get(gid, {})))
        _group(g, mine, attrs)
        groups[gid] = g
        out.groups.append(g)
    used: dict[int, list[tuple[int, int]]] = {}
    for r in t.get("rulegroup", []):
        used.setdefault(number(r.get("rule_id")), []).append(
            (number(r.get("grouptype"), -1), number(r.get("objectgroup_id"))))
    names: set[str] = set()
    for r in sorted(t["rule"], key=lambda r: (-number(r.get("priority")), -number(r.get("id")))):
        rid = number(r.get("id"))
        rule = ImportedRule(rid, _unique(text(r.get("name")), names, f"Imported {rid}"),
                            DIRECTIONS.get(number(r.get("direction"), 2), "both"),
                            number(r.get("active")) > 0)
        _rule(rule, sorted(used.get(rid, [])), groups, actions, rule_attrs.get(rid, {}), out, taken)
        out.rules.append(rule)
    return out


def _exceptions(objs: list[tuple[int, int, str]], out: Converted) -> None:
    for _id, otype, value in objs:
        try:
            if otype not in (1003, 1004):
                raise _Skip(UNKNOWN)
            out.skip_networks.append(_network(value))
        except _Skip:
            out.skip_other.append(value[:100])


def _actions(objs: list[tuple[int, int, str]],
             attrs: dict[int, dict[str, str]]) -> tuple[list[dict[str, Any]], list[Note], bool]:
    found: list[dict[str, Any]] = []
    notes: list[Note] = []
    broken = False
    for oid, otype, value in objs:
        try:
            new = _action(otype, value, attrs.get(oid, {}), notes)
            if not new:
                raise _Skip(BAD_VALUE, value or "—")
            engine.check_actions([{**a, "kind": "spam"} if a["type"] == "quarantine" else a for a in new])
            found += new
        except _Skip as exc:
            _note(notes, (LOST_ACTION, {"what": exc.note}))
            broken = True
        except engine.RuleError:
            _note(notes, (LOST_ACTION, {"what": (BAD_VALUE, {"value": value[:80]})}))
            broken = True
    return found, notes, broken


def _rule(rule: ImportedRule, used: list[tuple[int, int]], groups: dict[int, Group], actions: dict,
          attrs: dict[str, str], out: Converted, taken: set[str]) -> None:
    by_name = {g.name: g for g in out.groups}
    finals: list[dict[str, Any]] = []
    for gtype, gid in used:
        block = FIELDS.get(gtype)
        if block == "actions" and gid in actions:
            name, descs, notes, broken = actions[gid]
            rule.broken |= broken
            for n in notes:
                _note(rule.notes, n)
            for d in descs:
                if d["type"] in engine.FINAL:
                    finals.append(d)
                elif d not in rule.actions:
                    rule.actions.append(d)
                    rule.action_names.append(name)
        elif gid in groups and groups[gid].kind == BLOCK_KIND.get(block or ""):
            g = groups[gid]
            if block == "to" and any(i["type"] == "network" for i in g.items):
                g = _without_networks(g, out, by_name, taken)
                _note(rule.notes, (NETWORK_TO, {}))
            rule.fields.setdefault(block, []).append(g.name)
            rule.broken |= g.broken
            for n in g.notes:
                _note(rule.notes, n)
        else:  # without it the rule would work on more mail
            rule.broken = True
            _note(rule.notes, (LOST_OBJECT if block != "actions" else LOST_ACTION, {"what": (MISSING, {})}))
    for block, names in rule.fields.items():
        mode = _mode(attrs, f"{block}-")
        if len(names) == 1:
            mode = {"all": "any", "not_all": "none"}.get(mode, mode)
        if mode != "any":
            rule.modes[block] = mode
    if finals:
        final = min(finals, key=lambda d: _FINAL_ORDER.index(d["type"]))
        if len({d["type"] for d in finals}) > 1:
            _note(rule.notes, (ONE_FINAL, {}))
        if final["type"] == "quarantine":  # the other gateway chooses by what it found; here the rule says it
            what = [by_name[n] for n in rule.fields.get("what", [])]
            virus = rule.modes.get("what", "any") in ("any", "all") and any(
                i["type"] == "virus" for g in what if g.mode in ("any", "all") for i in g.items)
            only = virus and all(i["type"] == "virus" for g in what for i in g.items)
            if not only:
                _note(rule.notes, (QUARANTINE_VIRUS if virus else QUARANTINE, {}))
            final = {"type": "quarantine", "kind": "virus" if virus else "spam"}
        rule.actions.append(final)
        rule.action_names.append("")


def _without_networks(g: Group, out: Converted, by_name: dict[str, Group], taken: set[str]) -> Group:
    """The group for "To". Under "all" a network, which never matches, makes the whole group not match:
    there the rest is not the same group, so nothing is left in it."""
    have = next((x for x in out.groups if x.source_id == -g.source_id), None)
    if have is not None:
        return have
    left = [] if g.mode in ("all", "not_all") else [i for i in g.items if i["type"] != "network"]
    new = Group(-g.source_id, _unique(f"{g.name} (To)", taken, "To"), "who", g.description, g.mode, left,
                list(g.notes), g.broken)
    out.groups.append(new)
    by_name[new.name] = new
    return new
