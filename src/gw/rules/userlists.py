"""Personal welcome / block lists of a mailbox owner (PLAN.md §5.3, ADR-0013 п. 7).

They act for **that recipient only** and only move the spam score: a welcomelisted sender
gets −100, a blocklisted one +100; the rules then decide. Viruses and attachments are not affected.
When a sender is on both lists the welcomelist wins (the owner asked to receive it).
"""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models import AdAddress, Audit, utcnow
from gw.db.models_console import UserList
from gw.i18n import N_

KINDS = ("welcome", "block")
DELTA = {"welcome": -100.0, "block": 100.0}
_DOMAIN = re.compile(r"(\*\.)?[a-z0-9._%+\-]+")
# every character a sender may have in an unquoted address (RFC 5322, SMTPUTF8); "*" is left out: no masks
_ADDRESS = re.compile(r"[\w.!#$%&'+/=?^`{|}~\-]+@[\w.\-]+")


class ListError(ValueError):
    def __init__(self, message: str, ui: str | None = None) -> None:
        super().__init__(message)
        self.ui = ui
        self.params: dict[str, object] = {}


def owner_key(directory, address: str) -> list[str]:
    """Keys under which entries for this recipient are stored: its AD owner, and the address itself."""
    a = address.lower()
    owner = directory.owner(a) if directory is not None else None
    return [k for k in (owner, a) if k]


def normalise(pattern: str) -> str:
    p = pattern.strip().lower()
    if len(p) > 320 or not (_ADDRESS if "@" in p else _DOMAIN).fullmatch(p):
        raise ListError("expected an address (user@example.org), a domain (example.org) or *.example.org",
                        N_("Enter an address (user@example.org), a domain (example.org) or *.example.org"))
    return p


def is_address(sender: str | None) -> bool:
    """This sender can be put on a list by one click: an address, never a bare word that means a domain."""
    return bool(sender) and len(sender) <= 320 and _ADDRESS.fullmatch(sender.strip().lower()) is not None


def matches(pattern: str, sender: str) -> bool:
    s = sender.lower()
    if "@" in pattern:
        return s == pattern
    domain = s.rpartition("@")[2]
    if pattern.startswith("*."):
        return domain == pattern[2:] or domain.endswith(pattern[1:])
    return domain == pattern


def adjust(session: Session, directory, recipient: str, sender: str) -> tuple[float, str | None]:
    """Spam score change for this recipient and the list that caused it (None: no change)."""
    if not sender:
        return 0.0, None
    keys = owner_key(directory, recipient)
    rows = session.scalars(select(UserList).where(UserList.owner.in_(keys))).all() if keys else []
    hit = {r.kind for r in rows if matches(r.pattern, sender)}
    for kind in KINDS:  # welcome first
        if kind in hit:
            return DELTA[kind], kind
    return 0.0, None


def entries(session: Session, kind: str, owners: list[str] | None = None) -> list[UserList]:
    q = select(UserList).where(UserList.kind == kind)
    if owners is not None:
        q = q.where(UserList.owner.in_(owners))
    return list(session.scalars(q.order_by(UserList.owner, UserList.pattern)))


def owner_names(session: Session, rows: list[UserList]) -> dict[str, str]:
    """Owner as kept (its path in AD) → its addresses, for people."""
    names: dict[str, list[str]] = {}
    owners = {r.owner for r in rows if "=" in r.owner}
    for owner, address in session.execute(
            select(AdAddress.owner_dn, AdAddress.address).where(AdAddress.owner_dn.in_(owners))
            .order_by(AdAddress.address)) if owners else ():
        names.setdefault(owner, []).append(address)
    return {k: ", ".join(v) for k, v in names.items()}


def add(session: Session, owner: str, kind: str, pattern: str, actor: str) -> UserList:
    if kind not in KINDS:
        raise ListError("kind must be welcome or block")
    owner = owner.strip().lower()
    if not owner:
        raise ListError("owner is required")
    p = normalise(pattern)
    exists = session.scalars(
        select(UserList).where(UserList.owner == owner, UserList.kind == kind, UserList.pattern == p)
    ).first()
    if exists is not None:
        return exists
    row = UserList(owner=owner, kind=kind, pattern=p, created_by=actor, created_at=utcnow())
    session.add(row)
    session.add(Audit(actor=actor, action=f"userlist.{kind}.add", object=owner, old_value=None, new_value=p))
    session.commit()
    return row


def remove(session: Session, entry_id: int, actor: str, owners: list[str] | None = None) -> None:
    row = session.get(UserList, entry_id)
    if row is None or (owners is not None and row.owner not in owners):
        raise ListError("no such entry")
    session.add(
        Audit(
            actor=actor,
            action=f"userlist.{row.kind}.delete",
            object=row.owner,
            old_value=row.pattern,
            new_value=None,
        )
    )
    session.delete(row)
    session.commit()
