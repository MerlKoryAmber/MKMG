"""Validators for structured string settings. Each returns an error text, or None when the value is fine.

Values end up in Postfix configuration, so they are checked strictly: no spaces inside items,
no characters that Postfix would read as syntax.
"""

from __future__ import annotations

import ipaddress
import re
import ssl

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(rf"^(?:{_LABEL}\.)+{_LABEL}$")
_HOST = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}$")
# [host] = no MX lookup (as Postfix); a bare host name = MX lookup. An IP is always bracketed.
_NEXT_HOP = re.compile(
    rf"^(?:\[(?P<host>[A-Za-z0-9.\-:]+)\]|(?P<mx>(?:{_LABEL}\.)+{_LABEL}))(?::(?P<port>\d{{1,5}}))?$"
)
# postscreen_dnsbl_sites: zone[=d.d.d.d][*weight]; an octet is n or [n;n..m;...]
# (postscreen dies on bad syntax, and postfix check does not see it)
_DNSBL = re.compile(r"^(?P<zone>[^=*]+)(?:=(?P<codes>[^*]+))?(?:\*(?P<weight>-?\d{1,3}))?$")
DNSBL_ENTRY = _DNSBL  # also parsed by the filter (gw.mail.dnsbl)
# the last label is not numeric: "127.0.0.3" is a stray code, not a zone
_ZONE = re.compile(rf"^(?:{_LABEL}\.)+[A-Za-z](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?$")
_DN = re.compile(r"^(?:[A-Za-z]+=[^,=]+)(?:,[A-Za-z]+=[^,=]+)*$")


def pem_or_empty(value: str) -> str | None:
    if not value:
        return None
    try:
        ssl.create_default_context(cadata=value)
    except (ssl.SSLError, ValueError):
        return "expected a certificate in PEM form"
    return None


def items(value: str) -> list[str]:
    """Split a list setting written with spaces and/or commas."""
    return [p for p in re.split(r"[\s,]+", value.strip()) if p]


def domain_list(value: str) -> str | None:
    bad = [d for d in items(value) if not _DOMAIN.match(d)]
    return f"not a domain name: {', '.join(bad)}" if bad else None


def network_list(value: str) -> str | None:
    bad = []
    for n in items(value):
        try:
            ipaddress.ip_network(n, strict=False)
        except ValueError:
            bad.append(n)
    return f"not an IP network: {', '.join(bad)}" if bad else None


def next_hop(value: str) -> str | None:
    """Empty (= not configured, mail waits in the queue) or ``[host]`` / ``[host]:port``."""
    if value == "":
        return None
    m = _NEXT_HOP.match(value)
    if not m:
        return "expected [host] or [host]:port, e.g. [10.0.0.5]:25"
    if m.group("mx"):
        try:
            ipaddress.ip_address(m.group("mx"))
            return "an IP address cannot be looked up in MX: turn MX lookup off"
        except ValueError:
            pass
    port = m.group("port")
    if port is not None and not 1 <= int(port) <= 65535:
        return f"port out of range: {port}"
    return None


def hostname_or_empty(value: str) -> str | None:
    if value == "":
        return None
    return None if _DOMAIN.match(value) else "expected a fully qualified host name, e.g. mx.example.local"


def host_or_empty(value: str) -> str | None:
    """A host name (a short one too) or an IP address without brackets."""
    if value == "" or _HOST.match(value):
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "expected a host name or an IP address, e.g. siem.example.local"
    return None


def _octet(text: str) -> bool:
    def num(s: str) -> int | None:
        return int(s) if s.isdigit() and len(s) <= 3 and int(s) <= 255 else None

    if num(text) is not None:
        return True
    if not (text.startswith("[") and text.endswith("]")) or len(text) < 3:
        return False
    for part in text[1:-1].split(";"):
        low, dots, high = part.partition("..")
        a, b = num(low), (num(high) if dots else num(low))
        if a is None or b is None or a > b:
            return False
    return True


def _dnsbl_entry(entry: str) -> bool:
    m = _DNSBL.match(entry)
    if not m or not _ZONE.match(m.group("zone")):
        return False
    codes = m.group("codes")
    if codes is None:
        return True
    parts = re.findall(r"\[[^\]]*\]|[^.\[\]]+", codes)  # a range [2..11] holds dots of its own
    return len(parts) == 4 and ".".join(parts) == codes and all(_octet(o) for o in parts)


def dnsbl_sites(value: str) -> str | None:
    bad = [s for s in items(value) if not _dnsbl_entry(s)]
    if bad:
        return f"not a DNSBL entry (zone, zone=ip, zone*weight): {', '.join(bad)}"
    heavy = [s for s in items(value) if "*" in s and abs(int(s.rpartition("*")[2])) > 20]
    if heavy:
        return f"weight from -20 to 20: {', '.join(heavy)}"
    seen: set[str] = set()
    for s in items(value):
        key = s.partition("*")[0].lower()
        if key in seen:
            return f"listed twice: {key}"
        seen.add(key)
    return None


def ad_servers(value: str) -> str | None:
    bad = []
    for s in items(value):
        host, _, port = s.partition(":")
        if not _HOST.match(host) or (port and not (port.isdigit() and 1 <= int(port) <= 65535)):
            bad.append(s)
    return f"expected host or host:port: {', '.join(bad)}" if bad else None


def dn_or_empty(value: str) -> str | None:
    if value == "":
        return None
    return None if _DN.match(value) else "expected a DN like DC=example,DC=local"


def ldap_filter(value: str) -> str | None:
    if not (value.startswith("(") and value.endswith(")")):
        return "the filter must be enclosed in parentheses"
    depth = 0
    for ch in value:
        depth += ch == "("
        depth -= ch == ")"
        if depth < 0:
            break
    return None if depth == 0 else "unbalanced parentheses"

def banner(value: str) -> str | None:
    if not value or len(value) > 200:
        return "1 to 200 characters"
    if re.fullmatch(r"[A-Za-z0-9 .,:_()/+-]+", value):
        return None
    return "letters, digits, spaces and .,:_()/+- only"

_EXT = re.compile(r"^[A-Za-z0-9]{1,16}$")
_EMAIL = re.compile(rf"^[A-Za-z0-9._%+-]+@(?:{_LABEL}\.)+{_LABEL}$")


WEEK_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_TIME = re.compile(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
MAX_TIMES = 24


def week_days(value: str) -> str | None:
    days = items(value)
    bad = [d for d in days if d not in WEEK_DAYS]
    if bad or not days:
        return f"not a day of the week: {', '.join(bad)}" if bad else "choose at least one day"
    return None


def times_of_day(value: str) -> str | None:
    times = items(value)
    bad = [t for t in times if not _TIME.match(t)]
    if bad or not times:
        return f"not a time (expected HH:MM): {', '.join(bad)}" if bad else "at least one time is needed"
    return None if len(times) <= MAX_TIMES else f"at most {MAX_TIMES} times"


def extension_list(value: str) -> str | None:
    bad = [e for e in items(value) if not _EXT.match(e.lstrip("."))]
    return f"not a file extension: {', '.join(bad)}" if bad else None


def timezone_name(value: str) -> str | None:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError):
        return "unknown time zone (expected e.g. Europe/Moscow or UTC)"
    return None


def email_or_empty(value: str) -> str | None:
    return None if value == "" or _EMAIL.match(value) else "expected an e-mail address"


def https_url_or_empty(value: str) -> str | None:
    if value == "":
        return None
    m = re.fullmatch(r"https://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?", value)
    path = m.group(3) or "" if m else ""
    port = int(m.group(2) or 443) if m else 0
    if not 1 <= port <= 65535 or not _DOMAIN.match(m.group(1)) or ".." in path.split("/"):
        return "expected https://host, https://host:port or https://host/path"
    return None


# loopback ports of the gateway's own services: web, policy, resolver, antivirus, SpamAssassin, KAM
INTERNAL_PORTS = frozenset({783, 3310, 5353, 8600, 10027, 10040})


def service_port(value: int) -> str | None:
    return f"port {value} belongs to an internal service of the gateway" if value in INTERNAL_PORTS else None


def sender_list(value: str) -> str | None:
    """Addresses, domains and ``*.domain`` (the domain with its subdomains)."""
    bad = [s for s in items(value)
           if not (_EMAIL.match(s) if "@" in s else _DOMAIN.match(s.removeprefix("*.")))]
    return f"not an address or a domain: {', '.join(bad)}" if bad else None


TLS_OUT = ("none", "encrypt", "verify")
TLS_IN = ("none", "encrypt")


def tls_domains(value: str) -> str | None:
    """``domain=outgoing/incoming`` entries (ADR-0044); a domain at most once."""
    seen: set[str] = set()
    for entry in items(value):
        domain, _eq, need = entry.partition("=")
        out, _slash, incoming = need.partition("/")
        if not _DOMAIN.match(domain):
            return f"not a domain name: {domain}"
        if out not in TLS_OUT or incoming not in TLS_IN:
            return f"{domain}: expected domain=none|encrypt|verify/none|encrypt"
        if out == incoming == "none":
            return f"{domain}: choose a requirement for outgoing or for incoming mail"
        if domain.lower() in seen:
            return f"{domain} given twice"
        seen.add(domain.lower())
    return None


_SELECTOR = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def dkim_selector(value: str) -> str | None:
    return None if _SELECTOR.match(value) else "expected letters, digits and dashes, e.g. mkmg or mail2026"


def transports(value: str) -> str | None:
    """``domain=[host]:port`` entries; a domain at most once."""
    seen: set[str] = set()
    for entry in items(value):
        domain, eq, hop = entry.partition("=")
        domain = domain.strip().lower()
        if not eq or not _DOMAIN.match(domain):
            return f"expected domain=[host]:port, got {entry!r}"
        if domain in seen:
            return f"route for {domain} given twice"
        seen.add(domain)
        if hop.strip() == "" or next_hop(hop.strip()) is not None:
            return f"{domain}: expected [host] or [host]:port, e.g. [10.0.0.5]:25"
    return None


_HOST_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")


def delivery_hosts(value: str) -> str | None:
    """``name=[host]:port`` entries: hosts a rule may send a message to."""
    seen: set[str] = set()
    for entry in items(value):
        name, eq, hop = entry.partition("=")
        name = name.strip().lower()
        if not eq or not _HOST_NAME.match(name):
            return f"expected name=[host]:port with a name of a-z, 0-9 and -, got {entry!r}"
        if name in seen:
            return f"delivery host {name} given twice"
        seen.add(name)
        if hop.strip() == "" or next_hop(hop.strip()) is not None:
            return f"{name}: expected [host] or [host]:port, e.g. [10.0.0.5]:25"
    return None


_SA_RULE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SA_SCORE = re.compile(r"^-?\d{1,3}(?:\.\d{1,3})?$")


def sa_scores(value: str) -> str | None:
    """``RULE=score`` entries for SpamAssassin (``score RULE value``): a rule at most once, -100..100."""
    seen: set[str] = set()
    for entry in items(value):
        name, eq, score = entry.partition("=")
        if not eq or not _SA_RULE.match(name):
            return f"expected RULE=score with a rule name of letters, digits and _, got {entry!r}"
        if name in seen:
            return f"score for {name} given twice"
        seen.add(name)
        if not _SA_SCORE.match(score):
            return f"{name}: the score is a number, e.g. 2.5 or -1"
        number = float(score)
        if not -100 <= number <= 100 or number != number:
            return f"{name}: the score is from -100 to 100"
    return None


def comments(value: str) -> str | None:
    """Comments of list entries: a JSON object, entry → one line of text."""
    import json

    if value == "":
        return None
    try:
        data = json.loads(value)
    except ValueError:
        return "not a JSON object"
    if not isinstance(data, dict):
        return "not a JSON object"
    for k, c in data.items():
        if not isinstance(c, str) or len(c) > 200 or any(ch in c for ch in "\r\n\x00"):
            return f"{k}: a comment is one line of at most 200 characters"
    return None


def hex_or_empty(value: str) -> str | None:
    return None if all(c in "0123456789abcdef" for c in value) else "expected hexadecimal digits"
