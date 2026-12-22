"""The domain a reader sees in ``From`` (RFC 9989: the Author Domain).

Not the standard library parser: for ``b@bank.example <a@evil.example>`` it answers ``bank.example``, while
mail clients use the address in the angle brackets. Whatever is ambiguous is reported as such, never guessed.
"""

from __future__ import annotations

import re

import idna

_HEADER = re.compile(rb"^from[ \t]*:", re.IGNORECASE)
_END = re.compile(rb"\r?\n\r?\n")
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_SPACES = re.compile(r"\s+")
_SPACED = re.compile(r" ?([@.]) ?")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_ROUTE = re.compile(r"^\s*@[^:]*:")  # <@relay:a@b>: obsolete, still an address of b
_MAX = 20000  # characters of one From header that are looked at


def ascii_domain(text: str) -> str | None:
    """Lower-case A-label form without the final dot; None when it is not a domain name."""
    text = text.strip()
    if len(text) > 1000:
        return None
    if text.endswith("."):
        text = text[:-1]
    try:
        out = text.lower() if text.isascii() else idna.encode(text, uts46=True).decode("ascii")
    except UnicodeError:
        return None
    if not out or len(out) > 253 or not all(_LABEL.match(p) for p in out.split(".")):
        return None
    return out


def _values(raw: bytes) -> list[bytes]:
    head = _END.split(raw, maxsplit=1)[0]
    out: list[bytes] = []
    current = False
    for line in head.split(b"\n"):
        line = line.rstrip(b"\r")
        if line[:1] in (b" ", b"\t"):
            if current:
                out[-1] += b" " + line.strip()
            continue
        m = _HEADER.match(line)
        current = m is not None
        if m:
            out.append(line[m.end():].strip())
    return out


def _parts(value: str) -> tuple[list[str], list[str]] | None:
    """None when a quote or a comment has no end or brackets are nested: clients then disagree on the address.

    Otherwise (texts in angle brackets, texts outside split at , ; :) without quoted strings and comments."""
    angles: list[str] = []
    outside = [""]
    inside: str | None = None
    quoted, comment, skip = False, 0, False
    for ch in value:
        if skip:
            skip = False
        elif (quoted or comment) and ch == "\\":
            skip = True
        elif quoted:
            quoted = ch != '"'
        elif ch == "(":
            comment += 1
        elif comment:
            comment -= ch == ")"
        elif ch == '"':
            quoted = True
        elif ch == "<":
            if inside is not None:
                return None
            inside = ""
        elif ch == ">" and inside is not None:
            angles.append(inside)
            inside = None
            outside.append("\0")  # what stood before the brackets was a display name
        elif inside is not None:
            inside += ch
        elif ch in ",;:":
            outside.append("")
        else:
            outside[-1] += ch
    if quoted or comment:
        return None
    if inside is not None:  # no closing bracket: clients still show the address
        angles.append(inside)
        outside.append("\0")
    names = {i - 1 for i, part in enumerate(outside) if part.startswith("\0")}
    return angles, [p.lstrip("\0") for i, p in enumerate(outside) if i not in names]


def author_domain(raw: bytes) -> tuple[str | None, str]:
    """(domain, "") or (None, reason): no ``From``, several of them, several domains, not an address."""
    values = _values(raw)
    if len(values) != 1:
        return None, "no From header" if not values else f"{len(values)} From headers"
    # a name in an old 8-bit charset is common in honest mail; a damaged domain is refused below
    value = values[0].decode("utf-8", errors="replace")
    if _CONTROL.search(value):  # clients cut or skip them differently; _parts marks names with one of them
        return None, "control characters in From"
    if len(value) > _MAX:
        return None, "From is too long"
    parts = _parts(value)
    if parts is None:
        return None, "From with an unclosed quote, comment or bracket"
    angles, outside = parts
    addresses = [_ROUTE.sub("", a) for a in angles]
    for part in outside:
        addresses += [w for w in _SPACED.sub(r"\1", _SPACES.sub(" ", part)).split() if "@" in w]
    found = [a.partition("@")[2] for a in addresses]  # a second "@" stays and is no domain
    if not found:
        return None, "no address in From"
    domains = {ascii_domain(d) for d in found}
    if None in domains:
        return None, "an address in From without a valid domain"
    if len(domains) > 1:
        return None, f"{len(domains)} different domains in From"
    return domains.pop(), ""
