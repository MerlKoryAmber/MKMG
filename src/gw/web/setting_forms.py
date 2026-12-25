"""How settings are shown and edited in the console (owner 20.12.2026).

Option tabs are a property grid (name | value): select a row, "Edit" opens a window with that one field.
Lists (relay domains, networks, routes) are grids with Create / Edit / Remove and a Comment column; a list
inside an option (blocklists, domain controllers, domains to sign, extensions) is edited one entry per row.
A next hop is host + port + "Use MX" (stored as Postfix writes it: ``[host]:port`` without MX lookup,
``host:port`` with it). Comments live in ``<list>.comments`` (JSON: entry → text); Postfix never sees them.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from typing import Any

from gw.i18n import N_, tr
from gw.settings.validators import WEEK_DAYS, items

LIST_KEYS = {
    "mail.relay_domains",
    "mail.trusted_networks",
    "dnsbl.skip_networks",
    "ad.servers",
    "dkim.domains",
    "rules.dangerous_extensions",
    "learn.networks",
    "learn.senders",
    "quarantine.report_times",
    "smtp.skip_senders",
    "out.sender_limit_skip",
}
DAYS_KEY = "quarantine.report_days"  # a box per day of the week
TIME_KEYS = {"quarantine.report_times"}  # rows of a list that are a time of the day
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
ROUTES = "mail.transports"
HOSTS = "mail.delivery_hosts"  # same columns as ROUTES: name instead of domain
SCORES = "spam.custom_scores"  # SpamAssassin rule=score
TLS = "tls.domains"  # domain=outgoing/incoming (ADR-0044)
DNSBL = "dnsbl.sites"  # postscreen zone[=codes][*weight]
_DNSBL_ENTRY = re.compile(r"^(?P<zone>[^=*]+)(?:=(?P<codes>[^*]*))?(?:\*(?P<weight>-?\d+))?$")
HOP_KEYS = {"mail.inbound_next_hop", "mail.outbound_next_hop"}
COMMA_JOINED = {"rules.dangerous_extensions"}  # stored with commas (its default), the others with spaces
GRIDS: dict[tuple[str, str], list[str]] = {
    ("mailproxy", "domains"): ["mail.relay_domains"],
    ("mailproxy", "networks"): ["mail.trusted_networks", "dnsbl.skip_networks", "smtp.skip_senders"],
    ("mailproxy", "tls"): [TLS],
    ("mailproxy", "transports"): [ROUTES, HOSTS],
    ("spam", "scores"): [SCORES],
    ("mailproxy", "dnsbl"): [DNSBL],
    ("spam", "learn"): ["learn.networks"],
    ("spam", "senders"): ["learn.senders"],
}
# grid columns: (label msgid, kind); kinds: text, port, score, mx (checkbox), comment, or one of CHOICES
CHOICES: dict[str, list[tuple[str, str]]] = {
    "tls_out": [("encrypt", N_("Encryption")), ("verify", N_("Encryption and a valid certificate")),
                ("none", N_("Not required"))],
    "tls_in": [("encrypt", N_("Encryption")), ("none", N_("Not required"))],
}
COLUMNS: dict[str, list[tuple[str, str]]] = {
    "mail.relay_domains": [("Relay Domain", "text"), ("Comment", "comment")],
    "mail.trusted_networks": [("Trusted Network", "text"), ("Comment", "comment")],
    "dnsbl.skip_networks": [("Network", "text"), ("Comment", "comment")],
    "learn.networks": [("Network", "text"), ("Comment", "comment")],
    "learn.senders": [("Address or domain", "text"), ("Comment", "comment")],
    "smtp.skip_senders": [("Address or domain", "text"), ("Comment", "comment")],
    TLS: [("Domain", "text"), ("Outgoing mail", "tls_out"), ("Incoming mail", "tls_in"),
          ("Comment", "comment")],
    ROUTES: [("Domain", "text"), ("Host", "text"), ("Port", "port"), ("Use MX", "mx"),
             ("Comment", "comment")],
    HOSTS: [("Name", "text"), ("Host", "text"), ("Port", "port"), ("Use MX", "mx"), ("Comment", "comment")],
    SCORES: [("SpamAssassin rule", "text"), ("Points", "score"), ("Comment", "comment")],
    DNSBL: [("Blocklist zone", "text"), ("Return codes", "codes"), ("Weight", "weight"),
            ("Comment", "comment")],
}
PAIRED = (ROUTES, HOSTS)  # name=next hop entries
_HOP = re.compile(r"^(?:\[(?P<b>[^\]]*)\]|(?P<h>[^\[\]:]+))(?::(?P<port>\d{1,5}))?$")


def comments_key(key: str) -> str:
    return f"{key}.comments"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_hop(value: str) -> tuple[str, str, bool]:
    """(host, port, MX lookup) of ``[host]:port`` / ``host:port``."""
    m = _HOP.match(value.strip())
    if not m:
        return value.strip(), "", False
    return (m.group("b") or m.group("h") or ""), (m.group("port") or ""), m.group("h") is not None


def join_hop(host: Any, port: Any, mx: Any = False) -> str:
    host = str(host or "").strip().strip("[]").strip()
    port = str(port or "").strip()
    if not host:
        return ""
    head = host if mx and not _is_ip(host) else f"[{host}]"
    return head + (f":{port}" if port else "")


def comments_of(raw: str) -> dict[str, str]:
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def rows(key: str, value: str, comments: str = "") -> list[list[str]]:
    """Grid rows: the cells in column order ("1" / "" for a checkbox)."""
    notes = comments_of(comments)
    out = []
    for entry in items(value):
        if key in PAIRED:
            domain, _eq, hop = entry.partition("=")
            host, port, mx = split_hop(hop)
            cells = [domain, host, port, "1" if mx else ""]
            ident = domain.lower()
        elif key == TLS:
            domain, _eq, need = entry.partition("=")
            out_, _slash, in_ = need.partition("/")
            cells, ident = [domain, out_, in_], domain.lower()
        elif key == SCORES:
            name, _eq, score = entry.partition("=")
            cells, ident = [name, score], name.lower()
        elif key == DNSBL:
            m = _DNSBL_ENTRY.match(entry)
            zone, codes, weight = (m.group("zone"), m.group("codes") or "", m.group("weight") or "1") if m \
                else (entry, "", "1")
            cells, ident = [zone, codes, weight], f"{zone}={codes}".lower()
        else:
            cells, ident = [entry], entry.lower()
        if any(kind == "comment" for _l, kind in COLUMNS.get(key, [])):
            cells.append(notes.get(ident, ""))
        out.append(cells)
    return out


def join_rows(key: str, entries: list[list[str]]) -> tuple[str, str]:
    """(setting value, comments JSON) from grid rows."""
    notes: dict[str, str] = {}
    parts = []
    for e in entries:
        if key in PAIRED:
            domain, host, port, mx = (e + ["", "", "", ""])[:4]
            if not (domain.strip() or host.strip()):
                continue
            ident = domain.strip().lower()
            parts.append(f"{ident}={join_hop(host, port, mx == '1')}")
            note = e[4] if len(e) > 4 else ""
        elif key == DNSBL:
            zone, codes, weight = ((e + ["", "", ""])[:3])
            zone, codes, weight = zone.strip().lower(), codes.strip(), weight.strip() or "1"
            if not zone:
                continue
            # a space or comma inside a cell would split one list into two: make it fail the check instead
            zone, codes, weight = (re.sub(r"[\s,]+", "_", x) for x in (zone, codes, weight))
            parts.append(zone + (f"={codes}" if codes else "") + ("" if weight == "1" else f"*{weight}"))
            ident = f"{zone}={codes}".lower()
            note = e[3] if len(e) > 3 else ""
        elif key == TLS:
            domain, out_, in_ = ((e + ["", "", ""])[:3])
            ident = re.sub(r"[\s,]+", "_", domain.strip().lower())
            if not ident:
                continue
            parts.append(f"{ident}={out_ or 'none'}/{in_ or 'none'}")
            note = e[3] if len(e) > 3 else ""
        elif key == SCORES:
            name, score = (e + ["", ""])[:2]
            if not name.strip():
                continue
            parts.append(f"{name.strip()}={score.strip().replace(',', '.')}")
            ident = name.strip().lower()
            note = e[2] if len(e) > 2 else ""
        else:
            ident = (e[0] if e else "").strip()
            if not ident:
                continue
            parts.append(ident)
            ident = ident.lower()
            note = e[1] if len(e) > 1 else ""
        if note.strip():
            notes[ident] = " ".join(note.split())[:200]
    sep = "," if key in COMMA_JOINED else " "
    return sep.join(parts), (json.dumps(notes, ensure_ascii=False, sort_keys=True) if notes else "")


def _aslist(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def apply_op(key: str, current: str, data: dict[str, Any], comments: str = "") -> tuple[str, str] | None:
    """Create / Edit / Remove one grid entry; None for a request that names no valid entry."""
    entries = rows(key, current, comments)
    cols = COLUMNS.get(key, [("", "text")])
    entry = []
    for i, (_label, kind) in enumerate(cols):
        raw = str(data.get(f"c{i}", "")).strip()
        entry.append(("1" if raw in ("1", "on") else "") if kind == "mx" else raw)
    op = data.get("__op")
    try:
        idx = int(str(data.get("__idx", "")))
    except ValueError:
        idx = -1
    if op == "add":
        if not any(v for (_l, kind), v in zip(cols, entry, strict=True) if kind in ("text", "port", "score")):
            return None
        entries.append(entry)
    elif op in ("edit", "remove"):
        if not 0 <= idx < len(entries):
            return None
        if op == "edit":
            entries[idx] = entry
        else:
            entries.pop(idx)
    else:
        return None
    return join_rows(key, entries)


def collect(data: dict[str, Any], keys: list[str], current: Callable[[str], str]) -> dict[str, str]:
    """The settings one posted form changes: a single field, a list, a next hop or one grid operation."""
    target = data.get("__key")
    out: dict[str, str] = {}
    for k in keys:
        if k in HOP_KEYS and f"{k}.host" in data:
            out[k] = join_hop(data.get(f"{k}.host"), data.get(f"{k}.port"), data.get(f"{k}.mx") == "1")
        elif k in data:
            out[k] = str(data[k])
        elif k == target and "__op" in data:
            has_notes = any(kind == "comment" for _l, kind in COLUMNS.get(k, []))
            done = apply_op(k, current(k), data, current(comments_key(k)) if has_notes else "")
            if done is not None:
                out[k] = done[0]
                if has_notes:
                    out[comments_key(k)] = done[1]
        elif k == target:
            out[k] = join_rows(k, [[x] for x in _aslist(data.get(f"{k}[]"))])[0]
    return out


def decorate(view: dict[str, Any], key: str, value: Any, lang: str) -> dict[str, Any]:
    """Add what the property grid and the edit window need to a field view."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    if key in LIST_KEYS:
        view["kind"], view["items"] = "list", [r[0] for r in rows(key, text)]
        # a set of short words reads as one line, addresses stay one per line
        short = key in COMMA_JOINED and view["items"]
        view["display"] = [", ".join(view["items"])] if short else view["items"]
        view["input"] = "time" if key in TIME_KEYS else "text"
    elif key == DAYS_KEY:
        chosen = items(text)
        view["kind"] = "days"
        view["days"] = [(d, tr(n, lang), d in chosen) for d, n in zip(WEEK_DAYS, DAY_NAMES, strict=True)]
        names = [n for _d, n, on in view["days"] if on]
        view["display"] = [tr("Every day", lang) if len(names) == 7 else ", ".join(names)] if names else []
    elif key in HOP_KEYS:
        view["kind"] = "hop"
        view["host"], view["port"], view["mx"] = split_hop(text)
        shown = f"{view['host']}:{view['port'] or 25}" + (f" ({tr('MX lookup', lang)})" if view["mx"] else "")
        view["display"] = [shown] if view["host"] else []
    else:
        view["kind"] = "field"
        if view["choices"]:
            shown = next((label for v, label in view["choices"] if v == text), text)
        else:
            shown = f"{text} {view['unit']}".strip() if text != "" else ""
        view["display"] = [shown] if shown else []
    if not view["display"]:
        view["empty"] = tr("not set", lang)
    return view


def grid_view(key: str, label: str, hint: str, value: str, comments: str, lang: str,
              error: str = "", posted: dict[str, Any] | None = None) -> dict[str, Any]:
    reopen = None
    if posted and posted.get("__op") in ("add", "edit"):  # refused: window again, with what was typed
        typed = [str(posted.get(f"c{i}", "")) for i in range(len(COLUMNS[key]))]
        reopen = {"op": posted["__op"], "idx": str(posted.get("__idx", "")), "cells": typed}
    return {
        "reopen": reopen,
        "key": key,
        "label": label,
        "hint": hint,
        "columns": [{"label": tr(c, lang), "kind": kind,
                     "choices": [(code, tr(name, lang)) for code, name in CHOICES.get(kind, [])]}
                    for c, kind in COLUMNS[key]],
        "rows": rows(key, value, comments),
        "error": error,
    }
