"""How settings are shown and edited in the console (owner 20.12.2026).

Option tabs are a property grid (name | value): select a row, "Edit" opens a window with that one field.
Lists (relay domains, networks, routes) are grids with Create / Edit / Remove; a list inside an option
(blocklists, domain controllers, domains to sign, extensions) is edited one entry per row. Storage is
unchanged: a list is still one setting string, a next hop is still ``[host]:port``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from gw.i18n import tr
from gw.settings.validators import items

# lists inside a property grid: one entry per row in the edit window
LIST_KEYS = {
    "mail.relay_domains",
    "mail.trusted_networks",
    "dnsbl.skip_networks",
    "dnsbl.sites",
    "ad.servers",
    "dkim.domains",
    "rules.dangerous_extensions",
}
ROUTES = "mail.transports"
HOP_KEYS = {"mail.inbound_next_hop", "mail.outbound_next_hop"}
COMMA_JOINED = {"rules.dangerous_extensions"}  # stored with commas (its default), the others with spaces
# tabs shown as grids of entries: setting → column labels
GRIDS: dict[tuple[str, str], list[str]] = {
    ("mailproxy", "domains"): ["mail.relay_domains"],
    ("mailproxy", "networks"): ["mail.trusted_networks", "dnsbl.skip_networks"],
    ("mailproxy", "transports"): [ROUTES],
}
COLUMNS = {
    "mail.relay_domains": ["Relay Domain"],
    "mail.trusted_networks": ["Trusted Network"],
    "dnsbl.skip_networks": ["Network"],
    ROUTES: ["Domain", "Host", "Port"],
}
_HOP = re.compile(r"^\[(?P<host>[^\]]*)\](?::(?P<port>\d{1,5}))?$")


def split_hop(value: str) -> tuple[str, str]:
    m = _HOP.match(value.strip())
    return (m.group("host"), m.group("port") or "") if m else (value.strip(), "")


def join_hop(host: Any, port: Any) -> str:
    host = str(host or "").strip().strip("[]").strip()
    port = str(port or "").strip()
    if not host:
        return ""
    return f"[{host}]" + (f":{port}" if port else "")


def rows(key: str, value: str) -> list[list[str]]:
    if key == ROUTES:
        out = []
        for entry in items(value):
            domain, _eq, hop = entry.partition("=")
            out.append([domain, *split_hop(hop)])
        return out
    return [[x] for x in items(value)]


def join_rows(key: str, entries: list[list[str]]) -> str:
    if key == ROUTES:
        return " ".join(f"{d.strip().lower()}={join_hop(h, p)}"
                        for d, h, p in entries if d.strip() or h.strip())
    sep = "," if key in COMMA_JOINED else " "
    return sep.join(e[0].strip() for e in entries if e and e[0].strip())


def _aslist(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def apply_op(key: str, current: str, data: dict[str, Any]) -> str | None:
    """Create / Edit / Remove one entry of a grid; None for a request that names no valid entry."""
    entries = rows(key, current)
    width = len(COLUMNS.get(key, [""]))
    entry = [str(data.get(f"c{i}", "")).strip() for i in range(width)]
    op = data.get("__op")
    try:
        idx = int(str(data.get("__idx", "")))
    except ValueError:
        idx = -1
    if op == "add":
        if not any(entry):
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
            out[k] = join_hop(data.get(f"{k}.host"), data.get(f"{k}.port"))
        elif k in data:
            out[k] = str(data[k])
        elif k == target and "__op" in data:
            value = apply_op(k, current(k), data)
            if value is not None:
                out[k] = value
        elif k == target:
            out[k] = join_rows(k, [[x] for x in _aslist(data.get(f"{k}[]"))])
    return out


def decorate(view: dict[str, Any], key: str, value: Any, lang: str) -> dict[str, Any]:
    """Add what the property grid and the edit window need to a field view."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    if key in LIST_KEYS:
        view["kind"], view["items"] = "list", [r[0] for r in rows(key, text)]
        view["display"] = view["items"]
    elif key in HOP_KEYS:
        view["kind"] = "hop"
        view["host"], view["port"] = split_hop(text)
        view["display"] = [f"{view['host']}:{view['port'] or 25}"] if view["host"] else []
    else:
        view["kind"] = "field"
        if view["choices"]:
            shown = next((label for v, label in view["choices"] if v == text), text)
        else:
            shown = f"{text} {view['unit']}".strip() if text != "" else ""
        view["display"] = [shown] if shown else []
    if not view["display"]:
        view["display"] = []
        view["empty"] = tr("not set", lang)
    return view


def grid_view(key: str, label: str, hint: str, value: str, lang: str, error: str = "") -> dict[str, Any]:
    return {
        "key": key,
        "label": label,
        "hint": hint,
        "columns": [tr(c, lang) for c in COLUMNS[key]],
        "rows": rows(key, value),
        "error": error,
    }
