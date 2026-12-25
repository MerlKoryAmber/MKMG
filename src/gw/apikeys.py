"""Keys of the quarantine API (ADR-0042): making, checking and revoking them, and how often one may be used.

A key is 256 random bits; the database holds only its SHA-256. The counters live in the memory of the console,
which is one process: a restart starts them anew.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import threading
import time
from datetime import UTC, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from gw.db.models import Audit, utcnow
from gw.db.models_console import ApiKey
from gw.i18n import N_

PREFIX = "mkmg_"
SCOPES = ("user", "all")
RIGHTS = ("view", "release", "delete")
TERMS = (30, 90, 365, 0)  # days; 0: until it is revoked
MAX_NETWORKS = 50
TOUCH_EVERY = timedelta(seconds=60)
_NAME = re.compile(r"[\w][\w .-]{0,63}")


class KeyFormError(ValueError):
    """Bad input for a new key; the text is a msgid of the console."""


def digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


def networks(text: str) -> list[str]:
    """Addresses and networks separated by spaces, commas or lines, in their usual form."""
    out = []
    for item in re.split(r"[\s,;]+", text.strip()):
        if not item:
            continue
        try:
            out.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError as exc:
            raise KeyFormError(
                N_("Addresses: IP addresses or networks such as 10.0.0.5 or 10.0.0.0/24")) from exc
    if len(out) > MAX_NETWORKS:
        raise KeyFormError(N_("At most 50 addresses for one key"))
    return list(dict.fromkeys(out))


def create(session: Session, name: str, scope: str, rights: set[str], where: str, days: int,
           actor: str) -> str:
    """Make a key and return it: this is the only time it is seen."""
    name = " ".join(name.split())
    if not _NAME.fullmatch(name):
        raise KeyFormError(
            N_("Name of the key: letters, digits, spaces, dot and dash, at most 64 characters"))
    if scope not in SCOPES:
        raise KeyFormError(N_("Choose whose messages the key sees"))
    if not rights or not rights <= set(RIGHTS):
        raise KeyFormError(N_("Choose what the key may do"))
    if days not in TERMS:
        raise KeyFormError(N_("Choose how long the key works"))
    if session.scalars(select(ApiKey.id).where(ApiKey.name == name)).first() is not None:
        raise KeyFormError(N_("There is a key with this name already"))
    nets = networks(where)
    key = PREFIX + secrets.token_urlsafe(32)
    now = utcnow()
    session.add(ApiKey(name=name, key_hash=digest(key), scope=scope, can_view="view" in rights,
                       can_release="release" in rights, can_delete="delete" in rights,
                       networks=" ".join(nets), expires_at=now + timedelta(days=days) if days else None,
                       created_by=actor, created_at=now))
    session.add(Audit(actor=actor, action="api.key.add", object=name, old_value=None,
                      new_value=f"{scope}: {', '.join(r for r in RIGHTS if r in rights)}"
                                + (f"; {' '.join(nets)}" if nets else "") + (f"; {days} d" if days else "")))
    session.commit()
    return key


def revoke(session: Session, key_id: int, actor: str) -> None:
    row = session.get(ApiKey, key_id)
    if row is None:
        return
    session.add(Audit(actor=actor, action="api.key.delete", object=row.name, old_value=row.scope,
                      new_value=None))
    session.delete(row)
    session.commit()


def expired(row: ApiKey) -> bool:
    at = row.expires_at
    if at is None:
        return False
    return (at if at.tzinfo else at.replace(tzinfo=UTC)) <= utcnow()  # SQLite returns naive UTC


def find(session: Session, key: str) -> ApiKey | None:
    """The key as it is in the database: neither revoked nor expired."""
    row = session.scalars(select(ApiKey).where(ApiKey.key_hash == digest(key))).first()
    return None if row is None or expired(row) else row


def works_from(row: ApiKey, ip: str) -> bool:
    if not row.networks:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return any(addr in ipaddress.ip_network(n) for n in row.networks.split())


def touch(session: Session, row: ApiKey, ip: str) -> bool:
    """When and from where it was used last; written at most once a minute. False: revoked at this moment."""
    now, last = utcnow(), row.last_used_at
    if last is not None and now - (last if last.tzinfo else last.replace(tzinfo=UTC)) < TOUCH_EVERY \
            and row.last_ip == ip:
        return True
    row.last_used_at, row.last_ip = now, ip[:64]
    try:
        session.commit()
    except StaleDataError:
        session.rollback()
        return False
    return True


class Limiter:
    """At most so many events a minute for each key; the oldest entries go when there are too many."""

    def __init__(self, clock=time.monotonic, size: int = 10_000) -> None:
        self._seen: dict[object, tuple[float, int]] = {}
        self._lock, self._clock, self._size = threading.Lock(), clock, size

    def hit(self, who: object, limit: int) -> int:
        """0: go on; otherwise the seconds to wait."""
        now = self._clock()
        with self._lock:
            start, n = self._seen.pop(who, (now, 0))
            if now - start >= 60:
                start, n = now, 0
            self._seen[who] = (start, n + 1)  # at the end: used last
            while len(self._seen) > self._size:
                self._seen.pop(next(iter(self._seen)))
        return 0 if n < limit else max(1, int(60 - (now - start)) + 1)
