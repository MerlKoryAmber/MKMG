"""How long records of messages and of actions on them are kept (ADR-0026). Deletes records, never mail."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, delete, func, or_, select
from sqlalchemy.orm import Session

from gw.db.models import Message, utcnow
from gw.db.models_rules import ActionLog, QuarantineItem
from gw.settings import SettingsService

MESSAGES, ACTIONS = "tracking.message_days", "tracking.action_days"
MARGIN = timedelta(days=2)
BATCH = 1000


def _old_messages(session: Session, days: int, now: datetime) -> ColumnElement[bool]:
    """Past its time, and the mail itself is neither in the quarantine nor possibly still in the queue: a
    message may wait for the filter one queue lifetime and for the next hop another one."""
    lifetime = timedelta(days=SettingsService(session).get("queue.lifetime_days"))
    lately = and_(QuarantineItem.state == "released", QuarantineItem.changed_at >= now - lifetime - MARGIN)
    in_use = select(QuarantineItem.id).where(
        QuarantineItem.gw_id == Message.gw_id, or_(QuarantineItem.state == "held", lately)).exists()
    return (Message.received_at < now - max(timedelta(days=days), 2 * lifetime + MARGIN)) & ~in_use


def _where(session: Session, key: str, days: int, now: datetime) -> ColumnElement[bool]:
    return _old_messages(session, days, now) if key == MESSAGES else ActionLog.at < now - timedelta(days=days)


def count(session: Session, key: str, days: int, now: datetime | None = None) -> int:
    """How many records a term of ``days`` would delete."""
    table = Message if key == MESSAGES else ActionLog
    where = _where(session, key, days, now or utcnow())
    return session.scalar(select(func.count()).select_from(table).where(where)) or 0


def purge(session: Session, now: datetime | None = None) -> dict[str, int]:
    """Delete what is past its time, in small transactions. Recipients, verdicts, rule hits and quarantine
    rows go with their message (foreign keys). First the labels are taken from what people did with the messages:
    if that fails, nothing is deleted."""
    from gw.model import labels

    now = now or utcnow()
    labels.collect(session)
    svc = SettingsService(session)
    done = {}
    for key, column, order in ((MESSAGES, Message.gw_id, Message.received_at),
                               (ACTIONS, ActionLog.id, ActionLog.at)):
        where = _where(session, key, svc.get(key), now)
        done[key] = 0
        while ids := list(session.scalars(select(column).where(where).order_by(order).limit(BATCH))):
            # the condition again: whatever changed since the choice, a record in use stays
            n = session.execute(delete(column.class_).where(column.in_(ids), where)
                                .execution_options(synchronize_session=False)).rowcount
            session.commit()
            done[key] += n
            if not n:
                break
    return done
