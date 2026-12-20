"""Mail statistics for the dashboard and Statistics pages (counted in Python: the same on PostgreSQL and
SQLite; the window is bounded by the page)."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models import Message, Recipient, Verdict
from gw.settings import SettingsService

SCORE_BUCKETS = (0, 1, 2, 3, 4, 5, 6, 8, 10, 15, 20)
MAX_ROWS = 200_000


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _messages(session: Session, t0: datetime, t1: datetime):
    q = (
        select(Message.gw_id, Message.received_at, Message.direction, Message.env_from, Message.size)
        .where(Message.received_at >= t0, Message.received_at <= t1)
        .limit(MAX_ROWS)
    )
    return session.execute(q).all()


def totals(session: Session, t0: datetime, t1: datetime) -> dict[str, int]:
    msgs = _messages(session, t0, t1)
    out = Counter(m.direction for m in msgs)
    statuses = Counter(
        r
        for (r,) in session.execute(
            select(Recipient.status)
            .join(Message, Message.gw_id == Recipient.gw_id)
            .where(Message.received_at >= t0, Message.received_at <= t1)
            .limit(MAX_ROWS)
        ).all()
    )
    verdicts = session.execute(
        select(Verdict.source, Verdict.result, Verdict.score)
        .join(Message, Message.gw_id == Verdict.gw_id)
        .where(Message.received_at >= t0, Message.received_at <= t1)
        .limit(MAX_ROWS)
    ).all()
    low = SettingsService(session).get("spam.threshold_low")
    return {
        "messages": len(msgs),
        "in": out.get("in", 0),
        "out": out.get("out", 0),
        "bytes": sum(m.size or 0 for m in msgs),
        "delivered": statuses.get("delivered", 0),
        "blocked": statuses.get("blocked", 0),
        "quarantined": statuses.get("quarantined", 0),
        "held": statuses.get("held", 0),
        "pending": statuses.get("pending", 0),
        "spam": sum(1 for v in verdicts if v.source == "spam" and v.score is not None and v.score >= low),
        "virus": sum(1 for v in verdicts if v.source == "antivirus" and v.result == "virus"),
    }


def hourly(session: Session, t0: datetime, t1: datetime) -> list[dict]:
    """Messages per hour of the local day (rules time zone), inbound and outbound."""
    tz = ZoneInfo(SettingsService(session).get("rules.timezone"))
    buckets = [{"hour": f"{h:02d}", "in": 0, "out": 0, "total": 0} for h in range(24)]
    for m in _messages(session, t0, t1):
        h = _aware(m.received_at).astimezone(tz).hour
        buckets[h][m.direction] = buckets[h].get(m.direction, 0) + 1
        buckets[h]["total"] += 1
    return buckets


def daily(session: Session, t0: datetime, t1: datetime) -> list[dict]:
    tz = ZoneInfo(SettingsService(session).get("rules.timezone"))
    days: dict[str, dict] = {}
    start = _aware(t0).astimezone(tz).date()
    end = _aware(t1).astimezone(tz).date()
    d = start
    while d <= end and len(days) < 400:
        days[d.isoformat()] = {"day": d, "in": 0, "out": 0, "total": 0}
        d += timedelta(days=1)
    for m in _messages(session, t0, t1):
        key = _aware(m.received_at).astimezone(tz).date().isoformat()
        if key in days:
            days[key][m.direction] += 1
            days[key]["total"] += 1
    return list(days.values())


def top(
    session: Session, kind: str, t0: datetime, t1: datetime, n: int = 20, direction: str | None = None
) -> list[tuple[str, int]]:
    """Most frequent senders, receivers or domains (sender's domain for inbound, recipient's for outbound)."""
    if kind == "sender":
        rows = [
            (m.env_from or "<>")
            for m in _messages(session, t0, t1)
            if direction is None or m.direction == direction
        ]
    else:
        q = (
            select(Recipient.address, Message.direction, Message.env_from)
            .join(Message, Message.gw_id == Recipient.gw_id)
            .where(Message.received_at >= t0, Message.received_at <= t1)
        )
        data = session.execute(q.limit(MAX_ROWS)).all()
        if kind == "receiver":
            rows = [r.address for r in data if direction is None or r.direction == direction]
        else:  # domain
            rows = [
                (
                    (r.env_from or "").rpartition("@")[2]
                    if r.direction == "in"
                    else r.address.rpartition("@")[2]
                )
                or "<>"
                for r in data
                if direction is None or r.direction == direction
            ]
    return Counter(x.lower() for x in rows).most_common(n)


def spam_scores(session: Session, t0: datetime, t1: datetime) -> list[tuple[str, int]]:
    scores = [
        v
        for (v,) in session.execute(
            select(Verdict.score)
            .join(Message, Message.gw_id == Verdict.gw_id)
            .where(
                Verdict.source == "spam",
                Verdict.result == "scored",
                Verdict.score.is_not(None),
                Message.received_at >= t0,
                Message.received_at <= t1,
            )
            .limit(MAX_ROWS)
        ).all()
    ]
    out = []
    edges = list(SCORE_BUCKETS) + [None]
    for lo, hi in zip(edges, edges[1:], strict=False):
        label = f"{lo}–{hi}" if hi is not None else f"{lo}+"
        out.append((label, sum(1 for s in scores if s >= lo and (hi is None or s < hi))))
    below = sum(1 for s in scores if s < 0)
    return ([("< 0", below)] if below else []) + out


def viruses(session: Session, t0: datetime, t1: datetime, n: int = 20) -> list[tuple[str, int]]:
    rows = session.execute(
        select(Verdict.detail)
        .join(Message, Message.gw_id == Verdict.gw_id)
        .where(
            Verdict.source == "antivirus",
            Verdict.result == "virus",
            Message.received_at >= t0,
            Message.received_at <= t1,
        )
        .limit(MAX_ROWS)
    ).all()
    return Counter((d or "?") for (d,) in rows).most_common(n)
