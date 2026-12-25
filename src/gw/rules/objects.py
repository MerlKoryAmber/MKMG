"""Objects of rules (the other gateway model): who / what / when items and how each one matches.

Who: ``email``, ``domain`` (``*.example.com`` also matches subdomains), ``regex`` (whole address, case
ignored), ``network`` (client address; "from" only), ``ad_user`` (sAMAccountName, UPN, DN or any of its
addresses), ``ad_group`` (cn or DN; nested membership).
What: ``spam_score`` ({min} or {setting}), ``virus``, ``av_partial``, ``mime`` ({result}), ``spf`` /
``dkim`` ({result}), ``dmarc`` ({results: [...]}, ADR-0021),
``header`` ({field, regex}), ``content_type`` ({regex}), ``filename`` ({regex}),
``dangerous_attachment`` (extensions from the setting ``rules.dangerous_extensions``),
``archive_filename`` ({regex}: a file in an archive), ``archive_dangerous`` (the same extensions, in an
archive), ``archive_encrypted``, ``archive_partial`` (only while "Archive check" is on, ADR-0023),
``macros``, ``macros_unseen`` (a document with macros, one not checked; "Macro check", ADR-0033),
``model_score``
({min} 0..1: the model's probability of spam; present only when the model may influence mail, ADR-0018),
``dnsbl_score`` ({min} or {setting}: sum of the blocklist weights asked by the filter, ADR-0020; a threshold
of 0 or less never matches), ``kam_score`` ({min}: what the KAM rules add; present only when
"KAM rules" is on, ADR-0022).
When: {days: [1..7] (Monday = 1), start: "HH:MM", end: "HH:MM"}; start > end wraps over midnight.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol
from zoneinfo import ZoneInfo

from gw.mail.dmarc import RESULTS as DMARC_RESULTS
from gw.rules.facts import Attachment, Facts

WHO_TYPES = ("email", "domain", "regex", "network", "ad_user", "ad_group", "ad_known", "ad_unknown",
             "external", "internal")
# compared with the list of mailboxes from AD: nothing to compare without a list
AD_LIST_TYPES = ("ad_known", "ad_unknown")
WHO_WITHOUT_VALUE = ("external", "internal", *AD_LIST_TYPES)
WHAT_TYPES = ("spam_score", "virus", "av_partial", "mime", "spf", "dkim", "dmarc", "header", "size_over",
              "content_type", "filename", "dangerous_attachment",
              "archive_filename", "archive_dangerous", "archive_encrypted", "archive_partial",
              "macros", "macros_unseen", "model_score", "dnsbl_score", "kam_score")
WHEN_TYPES = ("timeframe",)
TYPES = {"who": WHO_TYPES, "what": WHAT_TYPES, "when": WHEN_TYPES}
# what-items that describe attachments: remove_attachments removes the parts they match
ATTACHMENT_TYPES = ("content_type", "filename", "dangerous_attachment", "archive_filename",
                    "archive_dangerous", "archive_encrypted", "archive_partial", "macros", "macros_unseen")
# a message held by these is held for its files or its form, not as spam: the model does not learn from it
NOT_SPAM_TYPES = (*ATTACHMENT_TYPES, "virus", "av_partial", "mime", "size_over")
WITHOUT_VALUE = ("virus", "av_partial", "archive_encrypted", "archive_partial", "macros", "macros_unseen")
DANGEROUS = ("dangerous_attachment", "archive_dangerous")
_HHMM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


class ObjectError(ValueError):
    """An object item that cannot be used (bad type, bad value)."""


class Directory(Protocol):
    def owner(self, address: str) -> str | None: ...
    def user_owner(self, ident: str) -> str | None: ...
    def in_group(self, owner_dn: str, group: str) -> bool: ...
    def listed(self, address: str) -> bool: ...
    def list_ready(self) -> bool: ...


@dataclass(frozen=True)
class Item:
    type: str
    value: Any = field(compare=False, hash=False)  # as written (may be a mapping); not part of identity
    # resolved at load time (compiled regex, numbers from settings, extension set)
    compiled: Any = None


def _regex(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ObjectError(f"bad regular expression {pattern!r}: {exc}") from exc


def prepare(kind: str, type_: str, value: Any, setting: Callable[[str], Any]) -> Item:
    """Check one item and resolve what it needs; raises ObjectError with a clear reason."""
    if type_ not in TYPES.get(kind, ()):
        allowed = ", ".join(TYPES.get(kind, ()))
        raise ObjectError(f"{type_!r} is not a {kind} object (expected one of: {allowed})")
    if kind == "who" and type_ in WHO_WITHOUT_VALUE:
        # our domains: exactly those of mail.relay_domains, as Postfix routes them; a subdomain that is
        # not listed is outside: its mail goes to the Internet
        ours = re.split(r"[\s,]+", setting("mail.relay_domains") or "")
        domains = frozenset(d.strip().lower() for d in ours if d.strip())
        return Item(type_, None, domains)
    if kind == "who":
        if not isinstance(value, str) or not value.strip():
            raise ObjectError(f"{type_}: a non-empty text value is required")
        value = value.strip()
        if type_ == "regex":
            return Item(type_, value, _regex(value))
        if type_ == "network":
            try:
                return Item(type_, value, ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise ObjectError(f"network: {exc}") from exc
        return Item(type_, value, value.lower())
    if kind == "when":
        return Item(type_, value, _timeframe(value))
    return _prepare_what(type_, value or {}, setting)


def _prepare_what(type_: str, value: Any, setting: Callable[[str], Any]) -> Item:
    if type_ in WITHOUT_VALUE:
        return Item(type_, None)
    if not isinstance(value, dict) and type_ not in DANGEROUS:
        raise ObjectError(f"{type_}: expected a mapping, got {value!r}")
    if type_ in ("spam_score", "dnsbl_score"):
        if "setting" in value:
            return Item(type_, value, float(setting(value["setting"])))
        try:
            return Item(type_, value, float(value["min"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ObjectError(f"{type_}: expected {{min: number}} or {{setting: key}}") from exc
    if type_ == "kam_score":
        try:
            low = float(value["min"])
            if not -1000 <= low <= 1000:  # also refuses nan and inf
                raise ValueError(low)
            return Item(type_, value, low)
        except (KeyError, TypeError, ValueError) as exc:
            raise ObjectError("kam_score: expected {min: number}") from exc
    if type_ == "model_score":
        try:
            low = float(value["min"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ObjectError("model_score: expected {min: number 0..1}") from exc
        if not 0 <= low <= 1:
            raise ObjectError("model_score: expected {min: number 0..1}")
        return Item(type_, value, low)
    if type_ in ("mime", "spf", "dkim"):
        result = str(value.get("result", "")).lower()
        if not result:
            raise ObjectError(f"{type_}: expected {{result: ...}}")
        return Item(type_, value, result)
    if type_ == "dmarc":
        results = value.get("results")
        if not isinstance(results, list) or not results or any(r not in DMARC_RESULTS for r in results):
            raise ObjectError(f"dmarc: expected {{results: [...]}} with any of: {', '.join(DMARC_RESULTS)}")
        return Item(type_, value, frozenset(results))
    if type_ == "header":
        field = str(value.get("field", "")).strip().lower()
        if not field:
            raise ObjectError("header: expected {field: name, regex: pattern}")
        return Item(type_, value, (field, _regex(str(value.get("regex", "")))))
    if type_ in ("content_type", "filename", "archive_filename"):
        return Item(type_, value, _regex(str(value.get("regex", ""))))
    if type_ == "size_over":
        try:
            mb = float(value["mb"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ObjectError("size_over: expected {mb: number}") from exc
        if mb <= 0:
            raise ObjectError("size_over: the size must be above 0 MB")
        return Item(type_, value, int(mb * 1024 * 1024))
    exts = {e.strip().lstrip(".").lower() for e in re.split(r"[\s,]+", setting("rules.dangerous_extensions"))}
    return Item(type_, value, frozenset(e for e in exts if e))


def _timeframe(value: Any) -> tuple[frozenset[int], int, int]:
    if not isinstance(value, dict):
        raise ObjectError("timeframe: expected {days: [1..7], start: HH:MM, end: HH:MM}")
    days = value.get("days") or [1, 2, 3, 4, 5, 6, 7]
    if not all(isinstance(d, int) and 1 <= d <= 7 for d in days):
        raise ObjectError("timeframe: days are numbers 1 (Monday) .. 7 (Sunday)")
    bounds = []
    for key, default in (("start", "00:00"), ("end", "24:00")):
        text = str(value.get(key, default))
        if text == "24:00":
            bounds.append(24 * 60)
            continue
        m = _HHMM.match(text)
        if not m:
            raise ObjectError(f"timeframe: {key} must be HH:MM, got {text!r}")
        bounds.append(int(m.group(1)) * 60 + int(m.group(2)))
    return frozenset(days), bounds[0], bounds[1]


# --- matching ----------------------------------------------------------------------------------------------
def is_ours(address: str, domains: frozenset[str]) -> bool:
    """For DKIM signing: a domain or any subdomain of it."""
    domain = address.lower().rpartition("@")[2]
    return bool(domain) and any(domain == d or domain.endswith("." + d) for d in domains)


def match_address(item: Item, address: str, client_ip: str | None, directory: Directory | None) -> bool:
    a = address.lower()
    if item.type in ("external", "internal"):
        return bool(a) and (a.rpartition("@")[2] in item.compiled) == (item.type == "internal")
    if item.type == "email":
        return a == item.compiled
    if item.type == "domain":
        domain = a.rpartition("@")[2]
        d = item.compiled
        return domain == d.removeprefix("*.") or (d.startswith("*.") and domain.endswith(d[1:]))
    if item.type == "regex":
        return item.compiled.fullmatch(a) is not None
    if item.type == "network":
        try:
            return client_ip is not None and ipaddress.ip_address(client_ip) in item.compiled
        except ValueError:
            return False
    if directory is None or not a:
        return False
    if item.type == "ad_known":
        return directory.listed(a)
    if item.type == "ad_unknown":  # of our domains only: the list has no others
        return a.rpartition("@")[2] in item.compiled and not directory.listed(a)
    owner = directory.owner(a)
    if owner is None:
        return False
    if item.type == "ad_user":
        return directory.user_owner(item.compiled) == owner
    return directory.in_group(owner, item.compiled)


def attachment_matches(item: Item, att: Attachment) -> bool:
    if item.type == "content_type":
        return item.compiled.search(att.content_type) is not None
    if item.type == "filename":
        return bool(att.filename) and item.compiled.search(att.filename) is not None
    if item.type == "dangerous_attachment":
        return _ext(att.filename) in item.compiled
    if att.archive is None:
        return False
    if item.type == "archive_filename":
        return any(item.compiled.search(n) for n in att.archive.files)
    if item.type == "archive_dangerous":
        return any(_ext(n.rstrip(". ")) in item.compiled for n in att.archive.files)
    if item.type == "archive_encrypted":
        return att.archive.encrypted
    if item.type == "archive_partial":
        return att.archive.partial
    if item.type == "macros":
        return att.archive.macros
    if item.type == "macros_unseen":
        return att.archive.macros_unseen
    return False


def _ext(name: str) -> str:
    return name.rpartition(".")[2].lower() if "." in name else ""


def match_what(item: Item, facts: Facts) -> bool:
    t = item.type
    if t == "spam_score":
        score = facts.spam_score
        return score is not None and score >= item.compiled
    if t == "kam_score":
        return facts.kam_score is not None and facts.kam_score >= item.compiled
    if t == "dnsbl_score":
        score = facts.dnsbl_score
        return item.compiled > 0 and score is not None and score >= item.compiled
    if t == "virus":
        return facts.result("antivirus") == "virus"
    if t == "av_partial":
        return facts.result("antivirus") == "partial"
    if t in ("mime", "spf", "dkim"):
        return facts.result(t) == item.compiled
    if t == "dmarc":
        return facts.result(t) in item.compiled
    if t == "header":
        field, rx = item.compiled
        return any(rx.search(v) for v in facts.header_values(field))
    if t == "size_over":
        return facts.size > item.compiled
    if t == "model_score":  # no model verdict among the facts (influence off, no model, error): no match
        v = facts.verdicts.get("model")
        return v is not None and v.score is not None and v.score >= item.compiled
    return any(attachment_matches(item, a) for a in facts.attachments)


def match_when(item: Item, at: datetime, tz: ZoneInfo) -> bool:
    days, start, end = item.compiled
    local = at.astimezone(tz)
    minute = local.hour * 60 + local.minute
    if start <= end:
        return local.isoweekday() in days and start <= minute < end
    # over midnight: the part after midnight belongs to the previous day's frame
    if minute >= start:
        return local.isoweekday() in days
    prev = 7 if local.isoweekday() == 1 else local.isoweekday() - 1
    return minute < end and prev in days
