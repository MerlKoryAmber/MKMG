"""Refusals on receipt in the Tracking Center (ADR-0020): rows of ``rejects`` next to accepted mail."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from gw.db.models_rejects import Reject
from gw.db.models_rules import QuarantineItem
from gw.mail.subject import one_line
from gw.web import reject_stats

ANY = "any"  # refusals only, whatever the reason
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
    stripped: bool = False  # a rule removed attachments before the delivery
    subject: str | None = None  # ADR-0025; None: not kept, erased, or refused before it came
    kind: str = ""  # why it was refused, reject_stats.KINDS


def after_quarantine(session, ids) -> dict[tuple[str, str], str]:
    """(message, recipient) → released, deleted or expired: what was done with it in the quarantine."""
    if not ids:
        return {}
    q = select(QuarantineItem.gw_id, QuarantineItem.recipient, QuarantineItem.state)
    return {(g, a.lower()): s for g, a, s in session.execute(
        q.where(QuarantineItem.gw_id.in_(ids), QuarantineItem.state != "held"))}


def status_of(code: str) -> str:
    return "tempfailed" if code.startswith("4") else "rejected"


def aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # SQLite gives naive datetimes


def by_ip(column, ip: str):
    """One address, or its beginning when it ends with a dot or a colon (10.0.0.)."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        whole = False
    else:
        whole = True  # 2001:db8:: too
    if not whole and ip.endswith((".", ":")):
        return func.lower(column).startswith(ip.lower(), autoescape=True)
    return func.lower(column) == ip.lower()


def by_address(column, value: str):
    """Part of an address, or in angle brackets the whole of it (<> is the empty sender)."""
    if value.startswith("<") and value.endswith(">"):
        return func.lower(func.coalesce(column, "")) == value[1:-1].lower()
    return func.lower(column).contains(value.lower(), autoescape=True)


def by_subject(column, value: str):
    """Part of the subject; spaces as they are kept (one between words)."""
    return func.lower(column).contains(one_line(value).lower(), autoescape=True)


def query(session: Session, t0: datetime, t1: datetime, sender: str, rcpt: str, status: str,
          limit: int, ip: str = "", reason: str = "", direction: str = "") -> list[Row]:
    q = select(Reject, reject_stats.kind).where(Reject.at >= t0, Reject.at <= t1)
    if ip:
        q = q.where(by_ip(Reject.client_ip, ip))
    if reason and reason != ANY:
        q = q.where(reject_stats.kind == reason)
    if direction:
        q = q.where(Reject.service.in_(reject_stats.SERVICES[direction]))
    if sender:
        q = q.where(by_address(Reject.sender, sender))
    if rcpt:
        q = q.where(by_address(Reject.recipient, rcpt))
    if status == "rejected":
        q = q.where(~Reject.code.startswith("4"))
    elif status == "tempfailed":
        q = q.where(Reject.code.startswith("4"))
    return [Row(at=aware(r.at), direction=DIRECTION.get(r.service, "in"), sender=r.sender,
                recipient=r.recipient, status=status_of(r.code), reject_id=r.id, kind=k)
            for r, k in session.execute(q.order_by(Reject.at.desc()).limit(limit))]


def merge(messages: list[Row], rejects: list[Row], limit: int) -> list[Row]:
    return sorted(messages + rejects, key=lambda r: r.at, reverse=True)[:limit]
