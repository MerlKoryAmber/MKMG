"""How long records of messages and of actions on them are kept (ADR-0026). Deletes records, never mail."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, delete, func, or_, select
from sqlalchemy.orm import Session, aliased

from gw.db.models import Audit, Message, Recipient, utcnow
from gw.db.models_rules import ActionLog, QuarantineItem
from gw.settings import SettingsService

MESSAGES, ACTIONS = "tracking.message_days", "tracking.action_days"
MARGIN = 2  # days
BATCH = 1000


def effective_days(session: Session, key: str = MESSAGES, days: int | None = None,
                   lifetime: int | None = None) -> int:
    """The term in force. A message may wait for the filter one queue lifetime and for the next hop another
    one; until then a retry needs its record, and the actions (``mail.side``: which notices were sent)."""
    s = SettingsService(session)
    days = s.get(key) if days is None else days
    lifetime = s.get("queue.lifetime_days") if lifetime is None else lifetime
    return max(days, 2 * lifetime + MARGIN)


def _where(session: Session, key: str, now: datetime, days: int | None = None,
           lifetime: int | None = None) -> ColumnElement[bool]:
    before = now - timedelta(days=effective_days(session, key, days, lifetime))
    if key == ACTIONS:  # a removed mark is remembered as long as the message, or the label would return
        from gw.model.labels import LABEL_OF, MARKS

        later = aliased(ActionLog)
        known = select(Message.gw_id).where(Message.gw_id == ActionLog.gw_id).exists()
        replaced = select(later.id).where(  # what was done after it is the last word, not the removal
            later.gw_id == ActionLog.gw_id, later.id > ActionLog.id, later.actor != "system",
            or_(later.action.in_(tuple(MARKS)),
                and_(later.action.in_(tuple(LABEL_OF)), later.detail.like("spam;%")))).exists()
        return and_(ActionLog.at < before, ~and_(ActionLog.action == "label.clear", known, ~replaced))
    # past its time, and the mail itself is neither in the quarantine nor on hold nor released just now
    lifetime = lifetime or SettingsService(session).get("queue.lifetime_days")
    back = now - timedelta(days=lifetime + MARGIN)
    lately = and_(QuarantineItem.state == "released", QuarantineItem.changed_at >= back)
    in_quarantine = select(QuarantineItem.id).where(
        QuarantineItem.gw_id == Message.gw_id, or_(QuarantineItem.state == "held", lately)).exists()
    on_hold = select(Recipient.id).where(
        Recipient.gw_id == Message.gw_id, Recipient.status == "held").exists()
    return and_(Message.received_at < before, ~in_quarantine, ~on_hold)


def count(session: Session, key: str, days: int | None = None, lifetime: int | None = None,
          now: datetime | None = None) -> int:
    """How many records would be deleted (with another term or another queue lifetime)."""
    table = Message if key == MESSAGES else ActionLog
    where = _where(session, key, now or utcnow(), days, lifetime)
    return session.scalar(select(func.count()).select_from(table).where(where)) or 0


def purge(session: Session, now: datetime | None = None) -> dict[str, int]:
    """Delete what is past its time, in small transactions. Recipients, verdicts, rule hits and quarantine
    rows go with their message (foreign keys). First the labels are taken from what people did with the
    messages: if that fails, nothing is deleted."""
    from gw.model import labels

    now = now or utcnow()
    labels.collect(session)
    done = {}
    for key, column, order in ((MESSAGES, Message.gw_id, Message.received_at),
                               (ACTIONS, ActionLog.id, ActionLog.at)):
        where = _where(session, key, now)
        done[key] = 0
        while ids := list(session.scalars(select(column).where(where).order_by(order).limit(BATCH))):
            # the condition again: whatever changed since the choice, a record in use stays
            n = session.execute(delete(column.class_).where(column.in_(ids), where)
                                .execution_options(synchronize_session=False)).rowcount
            session.commit()
            done[key] += n
            if not n:
                break
    # sign-ins live as long as actions; other lines of the audit log stay
    session.execute(delete(Audit).where(Audit.action.like("login.%"),
                                        Audit.at < now - timedelta(days=effective_days(session, ACTIONS)))
                    .execution_options(synchronize_session=False))
    session.commit()
    return done
