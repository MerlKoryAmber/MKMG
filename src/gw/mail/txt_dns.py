"""TXT lookups of one message (DMARC, DKIM keys) through the gateway's own resolver."""

from __future__ import annotations

import time
from collections.abc import Callable

from gw.mail.spf import RESOLVER

Resolve = Callable[[str, float], "list[bytes] | None"]


class DnsTrouble(Exception):
    """No answer: a timeout or a server failure (not "there is no such record")."""


def dns_txt(name: str, timeout: float) -> list[bytes] | None:
    """TXT records with their strings joined; [] when there are none, None when the name does not exist."""
    import dns.exception
    import dns.name
    import dns.resolver

    try:  # the sender chooses some names (a DKIM selector): one that cannot exist is no DNS trouble
        qname = dns.name.from_text(name)
    except (dns.exception.DNSException, UnicodeError):
        return None
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVER[0]]
    resolver.port = RESOLVER[1]
    try:
        answer = resolver.resolve(qname, "TXT", lifetime=timeout, search=False)
        return [b"".join(r.strings) for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.YXDOMAIN):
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

    def expired(self) -> bool:
        return self.clock() >= self.deadline

    def txt(self, name: str) -> list[bytes] | None:
        if name not in self._seen:
            left = self.deadline - self.clock()
            if left <= 0:
                raise DnsTrouble("time limit")
            self._seen[name] = self.resolve(name, left)
        return self._seen[name]
