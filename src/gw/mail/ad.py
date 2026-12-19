"""Mailbox list from Active Directory, fetched on a schedule (owner's decision 19.12.2026, ADR-0010).

AD is not on the path of a message: ``mkmg-policy`` downloads all addresses (mail, proxyAddresses smtp:,
userPrincipalName) every ``ad.sync_interval_minutes`` into ``ad_addresses``; RCPT checks only the database.

Protection against a bad download replacing a good list: an empty result or a drop larger than
``ad.sync_max_drop_percent`` is refused and recorded as a failed sync; the previous list stays.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from gw.db.models import AdAddress, AdSyncState, AdUnknown

__all__ = ["AdAddress", "AdConfig", "AdError", "AdSyncState", "AdUnknown", "sync"]

ATTRIBUTES = ("mail", "proxyAddresses", "userPrincipalName")


class AdError(Exception):
    """AD could not be read completely; the previous list is kept."""


@dataclass(frozen=True)
class AdConfig:
    servers: tuple[str, ...]
    security: str  # ldaps | starttls | none
    base_dn: str
    bind_user: str
    password: str
    sync_filter: str
    timeout: int

    @property
    def complete(self) -> bool:
        return bool(self.servers and self.base_dn and self.bind_user and self.password)


def addresses_of(entry: dict[str, list[str]], domains: frozenset[str]) -> set[str]:
    """Addresses of one directory object that belong to our domains, lower-cased."""
    found: set[str] = set()
    for attr in ATTRIBUTES:
        for raw in entry.get(attr) or ():
            value = str(raw).strip()
            if attr == "proxyAddresses":
                kind, _, value = value.partition(":")
                if kind.lower() != "smtp":
                    continue  # x500:, sip: and other non-mail addresses
            value = value.lower()
            if "@" in value and value.rpartition("@")[2] in domains:
                found.add(value)
    return found


def ldap3_fetch(cfg: AdConfig) -> list[dict[str, list[str]]]:
    """All objects matching the sync filter, with their address attributes (paged search)."""
    from ldap3 import NONE, SUBTREE, Connection, Server, ServerPool, Tls
    from ldap3.core.exceptions import LDAPException

    tls = Tls(validate=ssl.CERT_REQUIRED) if cfg.security in ("ldaps", "starttls") else None
    servers = []
    for item in cfg.servers:
        host, _, port = item.partition(":")
        servers.append(Server(host, port=int(port or (636 if cfg.security == "ldaps" else 389)),
                              use_ssl=cfg.security == "ldaps", tls=tls, get_info=NONE,
                              connect_timeout=cfg.timeout))
    pool = ServerPool(servers, pool_strategy="FIRST", active=1, exhaust=True)
    try:
        conn = Connection(pool, user=cfg.bind_user, password=cfg.password, receive_timeout=cfg.timeout,
                          auto_bind=False, read_only=True, raise_exceptions=True)
        conn.open()
        if cfg.security == "starttls":
            conn.start_tls()
        conn.bind()
        try:
            out = []
            for item in conn.extend.standard.paged_search(cfg.base_dn, cfg.sync_filter, SUBTREE,
                                                          attributes=list(ATTRIBUTES), paged_size=500,
                                                          generator=True):
                if item.get("type") == "searchResEntry":
                    out.append({k: list(v) if isinstance(v, list) else [v]
                                for k, v in item["attributes"].items() if v})
            return out
        finally:
            conn.unbind()
    except (LDAPException, OSError, ValueError) as exc:
        raise AdError(f"{type(exc).__name__}: {exc}") from exc


def state(session: Session) -> AdSyncState:
    row = session.get(AdSyncState, 1)
    if row is None:
        row = AdSyncState(id=1, address_count=0)
        session.add(row)
        session.flush()
    return row


def sync(session: Session, cfg: AdConfig, domains: frozenset[str], max_drop_percent: int,
         fetch=ldap3_fetch, now: datetime | None = None) -> tuple[bool, str]:
    """Download and replace the list. Returns (ok, message); a refused download keeps the old list."""
    now = now or datetime.now(UTC)
    st = state(session)
    st.last_attempt_at = now
    try:
        if not cfg.complete:
            raise AdError("AD is not configured (servers, search base, service account, password)")
        if not domains:
            raise AdError("no accepted domains (mail.relay_domains)")
        found: set[str] = set()
        for entry in fetch(cfg):
            found |= addresses_of(entry, domains)
        before = st.address_count or 0
        if not found:
            raise AdError("AD returned no addresses for the accepted domains; previous list kept")
        if before and (before - len(found)) * 100 > before * max_drop_percent:
            raise AdError(f"address count fell from {before} to {len(found)} "
                          f"(more than {max_drop_percent}%); previous list kept")
    except AdError as exc:
        st.last_error = str(exc)[:1000]
        session.commit()
        return False, str(exc)
    session.execute(delete(AdAddress))
    session.execute(insert(AdAddress), [{"address": a, "synced_at": now} for a in sorted(found)])
    st.last_ok_at, st.address_count, st.last_error = now, len(found), None
    session.commit()
    return True, f"{len(found)} addresses"


def known(session: Session, address: str) -> bool:
    return session.get(AdAddress, address.lower()) is not None


def first_seen_unknown(session: Session, address: str, now: datetime) -> datetime:
    """When this unknown address was first asked for (recorded now if it is new)."""
    key = address.lower()
    row = session.get(AdUnknown, key)
    if row is None:
        row = AdUnknown(address=key, first_seen_at=now)
        session.add(row)
        session.commit()
    return row.first_seen_at


def purge_unknown(session: Session, older_than: datetime) -> int:
    n = session.execute(delete(AdUnknown).where(AdUnknown.first_seen_at < older_than)).rowcount or 0
    session.commit()
    return n


def count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(AdAddress)) or 0
