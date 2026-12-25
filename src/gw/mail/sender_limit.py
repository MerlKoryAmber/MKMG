"""The limit for one sender of outgoing mail (ADR-0046): the count in memory, who is over it in the database.

The policy service counts and writes a row; it starts no programs. The message to the administrator is sent by
``mkmg report senders`` (a timer), the console shows the rows and unblocks.
"""

from __future__ import annotations

import threading
from collections import deque
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from gw.db.models import Audit
from gw.db.models_senders import SenderBlock

DELAY, BLOCK = "delay", "block"
AGAIN = timedelta(days=1)  # a delayed sender: the next message to the administrator not before that
KEEP_DELAYED = timedelta(days=2)


def aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=UTC)


class Counter:
    """Times of the recipients of each sender within the window; at most ``limit`` of them are kept."""

    def __init__(self) -> None:
        self._times: dict[str, deque[float]] = {}
        self._lock = threading.Lock()  # requests are answered in several threads

    def take(self, sender: str, limit: int, window: float, now: float) -> bool:
        with self._lock:
            self._forget(now, window)
            times = self._times.setdefault(sender, deque())
            if len(times) >= limit:
                return False
            times.append(now)
            return True

    def reset(self, sender: str) -> None:
        with self._lock:
            self._times.pop(sender, None)

    def _forget(self, now: float, window: float) -> None:
        for sender in list(self._times):
            times = self._times[sender]
            while times and now - times[0] >= window:
                times.popleft()
            if not times:
                del self._times[sender]


def blocked(session: Session) -> frozenset[str]:
    return frozenset(session.scalars(select(SenderBlock.sender).where(SenderBlock.action == BLOCK)))


def note(session: Session, sender: str, action: str, limit: int, minutes: int, now: datetime) -> None:
    """The sender is over the limit. A new case asks for a message to the administrator."""
    row = session.scalars(select(SenderBlock).where(SenderBlock.sender == sender)).first()
    if row is None:
        row = SenderBlock(sender=sender)
        session.add(row)
        fresh = True
    elif row.action == BLOCK:  # stays one until somebody unblocks, whatever the setting says now
        return
    else:
        fresh = action == BLOCK or now - aware(row.since) >= AGAIN
    row.action, row.last_at, row.recipients, row.minutes = action, now, limit, minutes
    if fresh:
        row.since, row.notified_at = now, None
        session.add(Audit(actor="policy", action=f"sender.{action}", object=sender[:256], old_value=None,
                          new_value=f"{limit}/{minutes}"))
    session.commit()


def rows(session: Session) -> list[SenderBlock]:
    return list(session.scalars(select(SenderBlock).order_by(SenderBlock.action, SenderBlock.last_at.desc())))


def unblock(session: Session, sender: str, actor: str) -> bool:
    row = session.scalars(select(SenderBlock).where(SenderBlock.sender == sender)).first()
    if row is None:
        return False
    session.add(Audit(actor=actor, action="sender.unblock", object=sender[:256], old_value=row.action,
                      new_value=None))
    session.delete(row)
    session.commit()
    return True


def purge(session: Session, now: datetime) -> None:
    session.execute(delete(SenderBlock).where(SenderBlock.action == DELAY,
                                              SenderBlock.last_at < now - KEEP_DELAYED))
