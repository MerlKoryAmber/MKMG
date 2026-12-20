"""Mailbox list from Active Directory, fetched on a schedule (owner's decision 19.12.2026, ADR-0010).

AD is not on the path of a message: ``mkmg-policy`` downloads all addresses (mail, proxyAddresses smtp:,
userPrincipalName) every ``ad.sync_interval_minutes`` into ``ad_addresses``; RCPT checks only the database.

Stage 3 (ADR-0012): every address keeps its owner (the directory object), and owners keep their
groups with nesting already expanded, for the "AD user" and "AD group" objects of rules.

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
from gw.db.models_rules import AdGroupMember, AdOwner

__all__ = ["AdAddress", "AdConfig", "AdError", "AdSyncState", "AdUnknown", "sync"]

ATTRIBUTES = ("mail", "proxyAddresses", "userPrincipalName")
OWNER_ATTRIBUTES = ("sAMAccountName", "memberOf")
GROUP_FILTER = "(objectClass=group)"
MAX_NESTING = 32  # group cycles in AD are possible; expansion stops here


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
            searches = ((cfg.sync_filter, [*ATTRIBUTES, *OWNER_ATTRIBUTES], False),
                        (GROUP_FILTER, ["cn", "memberOf"], True))
            for flt, attrs, is_group in searches:
                for item in conn.extend.standard.paged_search(cfg.base_dn, flt, SUBTREE, attributes=attrs,
                                                              paged_size=500, generator=True):
                    if item.get("type") == "searchResEntry":
                        entry = {k: list(v) if isinstance(v, list) else [v]
                                 for k, v in item["attributes"].items() if v}
                        entry["_dn"] = [item.get("dn", "")]
                        if is_group:
                            entry["_group"] = ["1"]
                        out.append(entry)
            return out
        finally:
            conn.unbind()
    except (LDAPException, OSError, ValueError) as exc:
        raise AdError(f"{type(exc).__name__}: {exc}") from exc


def user_bind(servers: tuple[str, ...], security: str, timeout: int, user: str, password: str) -> bool:
    """Check a mailbox owner's own password by a simple bind (quarantine portal sign-in, ADR-0013 п. 6).
    Only at sign-in, never on the path of a message. An empty password is refused before AD sees it
    (an unauthenticated bind would "succeed")."""
    from ldap3 import NONE, Connection, Server, ServerPool, Tls
    from ldap3.core.exceptions import LDAPException

    if not password or not user or not servers:
        return False
    tls = Tls(validate=ssl.CERT_REQUIRED) if security in ("ldaps", "starttls") else None
    default_port = 636 if security == "ldaps" else 389
    pool = ServerPool([Server(h.partition(":")[0], port=int(h.partition(":")[2] or default_port),
                              use_ssl=security == "ldaps", tls=tls, get_info=NONE, connect_timeout=timeout)
                       for h in servers], pool_strategy="FIRST", active=1, exhaust=True)
    try:
        conn = Connection(pool, user=user, password=password, receive_timeout=timeout, auto_bind=False,
                          read_only=True, raise_exceptions=False)
        conn.open()
        if security == "starttls":
            conn.start_tls()
        ok = bool(conn.bind())
        conn.unbind()
        return ok
    except (LDAPException, OSError, ValueError):
        return False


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
        found: dict[str, str | None] = {}
        entries = fetch(cfg)
        for entry in entries:
            if entry.get("_group"):
                continue
            dn = _first(entry, "_dn")
            for address in sorted(addresses_of(entry, domains)):
                found.setdefault(address, dn)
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
    session.execute(insert(AdAddress), [{"address": a, "synced_at": now, "owner_dn": o}
                                        for a, o in sorted(found.items())])
    _store_owners(session, entries, set(found.values()))
    st.last_ok_at, st.address_count, st.last_error = now, len(found), None
    session.commit()
    return True, f"{len(found)} addresses"


def _first(entry: dict[str, list[str]], attr: str) -> str | None:
    values = entry.get(attr) or ()
    return str(values[0]).strip().lower() if values and str(values[0]).strip() else None


def _cn(dn: str) -> str:
    head = dn.split(",", 1)[0]
    return head.partition("=")[2].strip().lower() if "=" in head else dn


def expand_groups(direct: list[str], parents: dict[str, list[str]]) -> set[str]:
    """All groups an object belongs to, through nested groups (memberOf of the groups themselves)."""
    seen: set[str] = set()
    level = [g.lower() for g in direct]
    for _ in range(MAX_NESTING):
        level = [g for g in level if g not in seen]
        if not level:
            break
        seen.update(level)
        level = [p for g in level for p in parents.get(g, ())]
    return seen


def _store_owners(session: Session, entries: list[dict[str, list[str]]], owners: set[str | None]) -> None:
    groups = {_first(e, "_dn"): [str(p).lower() for p in e.get("memberOf") or ()]
              for e in entries if e.get("_group") and _first(e, "_dn")}
    names = {_first(e, "_dn"): (_first(e, "cn") or "") for e in entries if e.get("_group")}
    session.execute(delete(AdGroupMember))
    session.execute(delete(AdOwner))
    owner_rows: dict[str, dict] = {}
    member_rows: dict[tuple[str, str], dict] = {}
    for e in entries:
        dn = _first(e, "_dn")
        # owners are the objects that own an address (the group search only supplies nesting)
        if e.get("_group") or not dn or dn not in owners or dn in owner_rows:
            continue
        owner_rows[dn] = {"dn": dn, "sam": _first(e, "sAMAccountName"), "upn": _first(e, "userPrincipalName")}
        for g in expand_groups(list(e.get("memberOf") or ()), groups):
            member_rows[(g, dn)] = {"group_dn": g, "owner_dn": dn, "group_name": names.get(g) or _cn(g)}
    if owner_rows:
        session.execute(insert(AdOwner), list(owner_rows.values()))
    if member_rows:
        session.execute(insert(AdGroupMember), list(member_rows.values()))


def owner_of(session: Session, address: str) -> str | None:
    row = session.get(AdAddress, address.lower())
    return row.owner_dn if row is not None else None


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
