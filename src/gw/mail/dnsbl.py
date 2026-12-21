"""DNSBL in the filter, the lower of two thresholds (ADR-0020).

Postscreen refuses a client whose weight reaches ``dnsbl.threshold``. Below it the message is accepted and the
filter asks the same lists (zones, return codes, weights from ``dnsbl.sites``) through the gateway's own
resolver (Unbound on 127.0.0.1:5353). The sum of the weights becomes the verdict ``dnsbl``: rules decide with
the What object ``dnsbl_score``, the model sees it as a feature.

A DNS failure never holds a message: the zone counts as unanswered and the verdict says ``error`` unless the
lists that did answer already reach the threshold (postscreen does the same). An answer 127.255.255.x is the
list refusing the resolver (public resolvers, over quota), not a listing.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass

from gw.mail.scanners import Result
from gw.mail.spf import RESOLVER
from gw.settings.validators import DNSBL_ENTRY, items

REFUSED = ipaddress.ip_network("127.255.255.0/24")
LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
_OCTET = re.compile(r"\[[^\]]*\]|[^.\[\]]+")


@dataclass(frozen=True)
class Site:
    zone: str
    codes: tuple[frozenset[int], ...] | None  # four octets, each a set of allowed values; None: any code
    weight: int

    @property
    def label(self) -> str:
        return f"{self.zone}*{self.weight}"


def _octet(text: str) -> frozenset[int]:
    if text.isdigit():
        return frozenset((int(text),))
    out: set[int] = set()
    for part in text[1:-1].split(";"):
        low, dots, high = part.partition("..")
        out.update(range(int(low), int(high if dots else low) + 1))
    return frozenset(out)


def parse_sites(value: str) -> list[Site]:
    """The setting ``dnsbl.sites`` (already validated) as sites; an entry that does not parse is skipped."""
    out = []
    for entry in items(value):
        m = DNSBL_ENTRY.match(entry)
        if not m:
            continue
        codes = m.group("codes")
        octets = tuple(_octet(o) for o in _OCTET.findall(codes)) if codes else None
        if octets is not None and len(octets) != 4:
            continue
        out.append(Site(m.group("zone").lower().rstrip("."), octets, int(m.group("weight") or 1)))
    return out


def query_name(ip: str, zone: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 4:
        rev = ".".join(reversed(str(addr).split(".")))
    else:
        rev = ".".join(reversed(addr.exploded.replace(":", "")))
    return f"{rev}.{zone}"


def counts(site: Site, answers: list[str]) -> bool | None:
    """True: listed; False: not listed; None: the list refused to answer (127.255.255.x)."""
    hit = False
    for a in answers:
        try:
            addr = ipaddress.ip_address(a)
        except ValueError:
            continue
        if addr.version != 4 or addr not in LOOPBACK:
            continue
        if addr in REFUSED:
            return None
        octets = [int(o) for o in str(addr).split(".")]
        if site.codes is None or all(o in allowed for o, allowed in zip(octets, site.codes, strict=True)):
            hit = True
    return hit


def dns_resolve(name: str, timeout: float) -> list[str]:
    """A records of ``name``; [] when the name does not exist. Raises on any other DNS trouble."""
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVER[0]]
    resolver.port = RESOLVER[1]
    resolver.lifetime = timeout
    try:
        return [r.to_text() for r in resolver.resolve(name, "A")]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


Resolve = Callable[[str, float], list[str]]


def lookup(ip: str, sites: list[Site], mark: int, timeout: float, resolve: Resolve = dns_resolve) -> Result:
    """Ask every list in parallel within ``timeout`` seconds; the verdict ``dnsbl``."""
    listed: list[Site] = []
    failed: list[str] = []

    def one(site: Site) -> bool | None:
        name = query_name(ip, site.zone)
        if name is None:
            return False
        return counts(site, resolve(name, timeout))

    pool = ThreadPoolExecutor(max_workers=min(len(sites), 16))
    try:
        futures = {pool.submit(one, s): s for s in sites}
        done, _ = wait(futures, timeout=timeout + 1)
        for fut, site in futures.items():
            if fut not in done or fut.exception() is not None:
                failed.append(site.zone)
                continue
            answer = fut.result()
            if answer is None:
                failed.append(site.zone)
            elif answer:
                listed.append(site)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    score = float(sum(s.weight for s in listed))
    detail = " ".join(s.label for s in listed)
    if failed:
        detail = (detail + "; " if detail else "") + "no answer: " + " ".join(failed)
    if score >= mark:
        result = "listed"
    elif failed:
        result = "error"
    else:
        result = "clean"
    return Result("dnsbl", result, score=score, detail=detail or None)


def zones_of(detail: str | None) -> list[str]:
    """Zones that listed the client, from a verdict's detail (``zone*weight ...; no answer: ...``)."""
    head = (detail or "").split(";", 1)[0]
    return [t.partition("*")[0] for t in head.split() if "*" in t]
