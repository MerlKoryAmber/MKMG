"""Refusals on receipt in the Tracking Center (ADR-0020): rows of ``rejects`` next to accepted mail."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from gw.db.models_rejects import Reject

STATUSES = ("rejected", "tempfailed")
DIRECTION = {"postscreen": "in", "in": "in", "out": "out", "learn": "learn"}


@dataclass(frozen=True)
class Row:
    """One line of the Tracking Center list: an accepted message's recipient, or a refusal."""

    at: datetime
    direction: str
    sender: str
    recipient: str
    status: str
    size: int | None = None
    gw_id: str | None = None
    reject_id: int | None = None


def status_of(code: str) -> str:
    return "tempfailed" if code.startswith("4") else "rejected"


def aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # SQLite gives naive datetimes


def query(session: Session, t0: datetime, t1: datetime, sender: str, rcpt: str, status: str,
          limit: int) -> list[Row]:
    q = select(Reject).where(Reject.at >= t0, Reject.at <= t1)
    if sender:
        q = q.where(func.lower(Reject.sender).contains(sender.lower()))
    if rcpt:
        q = q.where(func.lower(Reject.recipient).contains(rcpt.lower()))
    if status == "rejected":
        q = q.where(~Reject.code.startswith("4"))
    elif status == "tempfailed":
        q = q.where(Reject.code.startswith("4"))
    return [Row(at=aware(r.at), direction=DIRECTION.get(r.service, r.service), sender=r.sender,
                recipient=r.recipient, status=status_of(r.code), reject_id=r.id)
            for r in session.scalars(q.order_by(Reject.at.desc()).limit(limit))]


def merge(messages: list[Row], rejects: list[Row], limit: int) -> list[Row]:
    return sorted(messages + rejects, key=lambda r: r.at, reverse=True)[:limit]
