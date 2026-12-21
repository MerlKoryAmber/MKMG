"""DMARC of inbound mail (ADR-0021), as RFC 9989 describes it for a receiver.

The verdict ``dmarc`` says whether the domain in ``From`` is confirmed by SPF or DKIM and what its owner
asks to do otherwise. The filter never acts on it: rules do (What object ``dmarc``), the model sees it as a
feature.

* ``pass``; ``none`` (no policy published);
* ``fail_none`` / ``fail_quarantine`` / ``fail_reject``: not confirmed, with the policy that applies;
* ``bad_from``: no ``From``, several of them, or addresses of several domains: nothing to check;
* ``temperror``: DNS did not answer in time. Never a pass, never a fail; the message goes on.

SPF is the result of the policy service. DKIM is verified here (dkimpy), because SpamAssassin does not tell
which domain signed. DNS goes through the gateway's own resolver, within one time limit for the whole message.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass

import dkim

from gw.mail.from_domain import ascii_domain, author_domain
from gw.mail.scanners import Result
from gw.mail.spf import RESOLVER

POLICIES = ("none", "quarantine", "reject")
RESULTS = ("pass", "none", "fail_none", "fail_quarantine", "fail_reject", "bad_from", "temperror")
MAX_VERIFIED = 5  # signatures of the author's organisation that are verified
MAX_SIGNATURES = 20  # signatures looked at
WALK_LABELS = 8  # RFC 9989 §4.10: at most eight queries for one name
_HELO = re.compile(r"; envelope-from=<[^>]*>; helo=([^;\s]+);\s*$")
_URI = re.compile(r"^[a-z][a-z0-9+.\-]*:\S+$", re.IGNORECASE)

Resolve = Callable[[str, float], "list[bytes] | None"]


class DnsTrouble(Exception):
    """No answer: a timeout or a server failure (not "there is no such record")."""


def dns_txt(name: str, timeout: float) -> list[bytes] | None:
    """TXT records with their strings joined; [] when there are none, None when the name does not exist."""
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVER[0]]
    resolver.port = RESOLVER[1]
    try:
        answer = resolver.resolve(name, "TXT", lifetime=timeout, search=False)
        return [b"".join(r.strings) for r in answer]
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoAnswer:
        return []
    except dns.exception.DNSException as exc:
        raise DnsTrouble(f"{name}: {type(exc).__name__}") from exc


class Dns:
    """Lookups of one message: remembered, and all of them within one time limit."""

    def __init__(self, resolve: Resolve, timeout: float, clock: Callable[[], float] = time.monotonic):
        self.resolve = resolve
        self.clock = clock
        self.deadline = clock() + timeout
        self._seen: dict[str, list[bytes] | None] = {}

    def txt(self, name: str) -> list[bytes] | None:
        if name not in self._seen:
            left = self.deadline - self.clock()
            if left <= 0:
                raise DnsTrouble("time limit")
            self._seen[name] = self.resolve(name, left)
        return self._seen[name]


# --- policy records ----------------------------------------------------------------------------------------
def parse_record(txt: bytes) -> dict[str, str] | None:
    """Tags of a DMARC policy record; None when the text is not one."""
    tags: dict[str, str] = {}
    for i, part in enumerate(txt.decode("utf-8", errors="replace").split(";")):
        name, eq, value = part.partition("=")
        name, value = name.strip().lower(), value.strip()
        if i == 0 and (name != "v" or value != "DMARC1"):
            return None
        if not name and not eq:
            continue
        if not eq or name in tags:  # broken syntax, repeated tag: the record is invalid (RFC 6376 §3.2)
            return None
        tags[name] = value
    return tags


def record(dns: Dns, domain: str) -> dict[str, str] | None:
    """The policy record of exactly this name; several records count as none."""
    found = [t for t in (parse_record(r) for r in dns.txt(f"_dmarc.{domain}") or []) if t is not None]
    return found[0] if len(found) == 1 else None


def walk_names(domain: str) -> list[str]:
    labels = domain.split(".")
    names = [domain]
    labels = labels[1:] if len(labels) < WALK_LABELS else labels[-(WALK_LABELS - 1):]
    while labels:
        names.append(".".join(labels))
        labels = labels[1:]
    return names


def tree_walk(dns: Dns, domain: str) -> list[tuple[str, dict[str, str]]]:
    """Records from ``domain`` up to the top, longest name first (RFC 9989 §4.10)."""
    out = []
    for name in walk_names(domain):
        tags = record(dns, name)
        if tags is None:
            continue
        out.append((name, tags))
        if tags.get("psd", "").lower() in ("y", "n"):
            break
    return out


def organizational(domain: str, records: list[tuple[str, dict[str, str]]]) -> str:
    """The Organizational Domain (RFC 9989 §4.10.2)."""
    for name, tags in records:
        psd = tags.get("psd", "").lower()
        if psd == "n":
            return name
        if psd == "y" and name != domain:
            return ".".join(domain.split(".")[-(name.count(".") + 2):])
    return records[-1][0] if records else domain


@dataclass(frozen=True)
class Policy:
    domain: str  # where the record is
    action: str  # none | quarantine | reject: what applies to this author domain
    strict_spf: bool
    strict_dkim: bool


def discover(dns: Dns, author: str, records: list[tuple[str, dict[str, str]]]) -> Policy | None:
    """The policy for ``author`` (RFC 9989 §4.10.1); None: DMARC does not apply."""
    by_name = dict(records)
    org = organizational(author, records)
    psd = next((n for n, t in records if t.get("psd", "").lower() == "y"), None)
    where = next((n for n in (author, org, psd) if n in by_name), None)
    if where is None:
        return None
    tags = by_name[where]
    asked = {k: tags[k].lower() for k in ("p", "sp", "np") if k in tags}
    if "p" not in asked or any(v not in POLICIES for v in asked.values()):
        if not any(_URI.match(u.strip()) for u in tags.get("rua", "").split(",")):
            return None
        action = "none"
    elif where == author:
        action = asked["p"]
    else:
        action = asked.get("sp", asked["p"])
        if "np" in asked and dns.txt(author) is None:
            action = asked["np"]
    if tags.get("t", "").lower() == "y":  # the owner is testing: one level lower
        action = POLICIES[max(POLICIES.index(action) - 1, 0)]
    return Policy(where, action, tags.get("aspf", "").lower() == "s", tags.get("adkim", "").lower() == "s")


# --- identifiers -------------------------------------------------------------------------------------------
class Alignment:
    def __init__(self, dns: Dns, author: str, org: str):
        self.dns, self.author, self.org = dns, author, org

    def __call__(self, domain: str, strict: bool) -> bool:
        if domain == self.author:
            return True
        # the common organisation is a parent of both names: anything else needs no DNS
        if strict or not (domain == self.org or domain.endswith("." + self.org)):
            return False
        return organizational(domain, tree_walk(self.dns, domain)) == self.org


def spf_identity(sender: str, received_spf: str) -> str | None:
    """MAIL FROM domain; the HELO name for the null sender (RFC 7208 §2.4)."""
    if sender:
        return ascii_domain(sender.rpartition("@")[2])
    m = _HELO.search(received_spf)
    return ascii_domain(m.group(1)) if m else None


def _check_dkim(raw: bytes, dns: Dns, aligned: Alignment, strict: bool) -> tuple[bool, bool, list[str]]:
    """(an aligned signature is valid, DNS trouble on the way, what was found)."""
    trouble = False
    notes: list[str] = []

    def key(name: bytes, timeout: float = 0) -> bytes | None:  # noqa: ARG001 — dkimpy passes its own timeout
        nonlocal trouble
        try:
            found = dns.txt(name.decode("ascii").rstrip("."))
        except UnicodeDecodeError:
            return None
        except DnsTrouble as exc:
            trouble = True
            raise dkim.DnsTimeoutError(str(exc)) from exc
        return found[0] if found else None

    try:
        verifier = dkim.DKIM(raw)
        signatures = [v for n, v in verifier.headers if n.lower() == b"dkim-signature"]
    except Exception as exc:  # noqa: BLE001 — headers dkimpy cannot read: nothing is signed
        return False, False, [f"DKIM unreadable ({type(exc).__name__})"]
    verified = 0
    for i, value in enumerate(signatures[:MAX_SIGNATURES]):
        try:
            tags = dkim.parse_tag_value(value)
            domain = ascii_domain(tags[b"d"].decode("utf-8"))
        except Exception:  # noqa: BLE001 — a broken signature is no signature
            domain = None
        if domain is None:
            notes.append("DKIM broken signature")
            continue
        try:
            if not aligned(domain, strict):
                notes.append(f"DKIM {domain} not aligned")
                continue
        except DnsTrouble:
            trouble = True
            notes.append(f"DKIM {domain} no DNS answer")
            continue
        if verified == MAX_VERIFIED:
            notes.append("more DKIM signatures not checked")
            break
        verified += 1
        if tags.get(b"a", b"").lower() == b"rsa-sha1":  # RFC 8301: must not be accepted
            notes.append(f"DKIM {domain} rsa-sha1 not accepted")
            continue
        if b"from" not in [h.strip().lower() for h in tags.get(b"h", b"").split(b":")]:
            notes.append(f"DKIM {domain} does not cover From")
            continue
        before, trouble = trouble, False
        try:
            valid = verifier.verify(idx=i, dnsfunc=key)
        except Exception:  # noqa: BLE001 — dkimpy raises on anything it cannot accept
            valid = False
        failed_dns, trouble = trouble, trouble or before
        if valid:
            return True, trouble, [*notes, f"DKIM {domain} pass"]
        notes.append(f"DKIM {domain} " + ("no DNS answer" if failed_dns else "invalid"))
    return False, trouble, notes or ["no DKIM signature"]


# --- the verdict -------------------------------------------------------------------------------------------
def evaluate(raw: bytes, sender: str, spf: str | None, received_spf: str = "", timeout: float = 10.0,
             resolve: Resolve | None = None, clock: Callable[[], float] = time.monotonic) -> Result:
    """``spf``: result of the SPF check, None when it was not made (then a missing DKIM proves nothing)."""
    author, why = author_domain(raw)
    if author is None:
        return Result("dmarc", "bad_from", detail=why)
    dns = Dns(resolve or dns_txt, timeout, clock)
    try:
        records = tree_walk(dns, author)
        policy = discover(dns, author, records)
    except DnsTrouble as exc:
        return Result("dmarc", "temperror", detail=f"{author}: policy not found out: {exc}")
    if policy is None:
        return Result("dmarc", "none", detail=f"{author}: no DMARC policy")
    aligned = Alignment(dns, author, organizational(author, records))
    head = f"{author}: policy {policy.action} at {policy.domain}"
    trouble = False
    ident = spf_identity(sender, received_spf) if spf is not None else None
    note = "SPF not checked" if spf is None else f"SPF {ident or '-'} {spf}"
    if spf == "pass" and ident:
        try:
            if aligned(ident, policy.strict_spf):
                return Result("dmarc", "pass", detail=f"{head}; {note}")
            note += " not aligned"
        except DnsTrouble:
            trouble = True
            note += " no DNS answer"
    ok, dkim_trouble, notes = _check_dkim(raw, dns, aligned, policy.strict_dkim)
    detail = "; ".join([head, note, *notes])
    if ok:
        return Result("dmarc", "pass", detail=detail)
    if trouble or dkim_trouble:
        return Result("dmarc", "temperror", detail=detail)
    if spf is None:
        return Result("dmarc", "not_checked", detail=detail)
    return Result("dmarc", f"fail_{policy.action}", detail=detail)
