"""SPF during the SMTP session (pmg.conf ``spf``, default on).

Checked once per SMTP transaction (first RCPT) for inbound clients outside the internal networks:

* ``fail``      → ``550 5.7.23`` when ``spf.fail_action = reject``, otherwise only recorded;
* ``temperror`` → ``450 4.7.24`` (DNS trouble: the sender retries, nothing is lost);
* anything else → accepted; ``Received-SPF`` is prepended and the filter turns it into a verdict.

DNS goes through the gateway's own resolver (Unbound on 127.0.0.1:5353), not the host's.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict

RESOLVER = ("127.0.0.1", 5353)
FAIL = "550 5.7.23 <{sender}>: Rejected by SPF: client {ip} is not allowed to send for this domain"
TEMPERROR = "450 4.7.24 SPF check temporarily failed, try again later"


def dns_check(ip: str, sender: str, helo: str, timeout: float = 20) -> tuple[str, str]:
    """(result, explanation) from pyspf, with DNS through our resolver."""
    import dns.resolver
    import spf

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVER[0]]
    resolver.port = RESOLVER[1]
    resolver.lifetime = timeout
    dns.resolver.default_resolver = resolver
    result, explanation = spf.check2(i=ip, s=sender, h=helo, timeout=timeout)
    return result, explanation


def in_networks(ip: str, networks: tuple[str, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in networks:
        try:
            if addr in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def header(result: str, explanation: str, ip: str, sender: str, helo: str, host: str) -> str:
    return (f"Received-SPF: {result} ({host}: {explanation}) client-ip={ip}; "
            f"envelope-from=<{sender}>; helo={helo};")


class SpfChecker:
    """Remembers the transactions already checked, so each message gets one Received-SPF."""

    def __init__(self, check=dns_check, keep: int = 10000):
        self.check = check
        self.keep = keep
        self._done: OrderedDict[str, None] = OrderedDict()

    def decide(self, attrs: dict[str, str], skip_networks: tuple[str, ...], fail_action: str,
               host: str, timeout: float = 20) -> str | None:
        """Postfix action, or None when SPF has nothing to add (already done, skipped)."""
        instance = attrs.get("instance", "")
        if instance and instance in self._done:
            return None
        ip = attrs.get("client_address", "")
        if not ip or in_networks(ip, skip_networks):
            return None
        sender = attrs.get("sender", "")
        helo = attrs.get("helo_name", "") or "unknown"
        identity = sender or f"postmaster@{helo}"
        try:
            result, explanation = self.check(ip, identity, helo, timeout)
        except Exception as exc:  # noqa: BLE001 — a broken lookup is a temporary error, never a pass
            result, explanation = "temperror", f"{type(exc).__name__}"
        if result == "temperror":
            return TEMPERROR  # not remembered: the retry is checked again
        if instance:
            self._done[instance] = None
            while len(self._done) > self.keep:
                self._done.popitem(last=False)
        if result == "fail" and fail_action == "reject":
            return FAIL.format(sender=sender, ip=ip)
        return "PREPEND " + header(result, explanation.replace("\n", " ")[:200], ip, sender, helo, host)
