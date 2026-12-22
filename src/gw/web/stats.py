"""Mail statistics for the dashboard and Statistics pages, counted by the database: no limit on the rows, so
a busy period is never cut without a word. The same on PostgreSQL and SQLite."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import and_, extract, func, select
from sqlalchemy.orm import Session

from gw.db.models import Message, Recipient, Verdict
from gw.settings import SettingsService

SCORE_BUCKETS = (0, 1, 2, 3, 4, 5, 6, 8, 10, 15, 20)
SLOT = 900  # seconds: every time zone is a whole number of quarters of an hour from UTC


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _period(t0: datetime, t1: datetime):
    return and_(Message.received_at >= t0, Message.received_at <= t1)


def totals(session: Session, t0: datetime, t1: datetime) -> dict[str, int]:
    n, n_in, n_out, size = session.execute(select(
        func.count(), func.count().filter(Message.direction == "in"),
        func.count().filter(Message.direction == "out"), func.sum(Message.size)).where(_period(t0, t1))).one()
    statuses = dict(session.execute(
        select(Recipient.status, func.count()).join(Message, Message.gw_id == Recipient.gw_id)
        .where(_period(t0, t1)).group_by(Recipient.status)).all())
    low = SettingsService(session).get("spam.threshold_low")
    spam, virus = session.execute(
        select(func.count().filter(Verdict.source == "spam", Verdict.score >= low),
               func.count().filter(Verdict.source == "antivirus", Verdict.result == "virus"))
        .join_from(Verdict, Message, Message.gw_id == Verdict.gw_id)
        .where(_period(t0, t1), Verdict.source.in_(("spam", "antivirus")))).one()
    return {
        "messages": n,
        "in": n_in,
        "out": n_out,
        "bytes": int(size or 0),
        **{k: statuses.get(k, 0) for k in ("delivered", "blocked", "quarantined", "held", "pending")},
        "spam": spam,
        "virus": virus,
    }


def _slots(session: Session, t0: datetime, t1: datetime, tz: ZoneInfo) -> list[tuple[datetime, str, int]]:
    """(local time, direction, messages) per quarter of an hour."""
    epoch = extract("epoch", Message.received_at)
    slot = (epoch - epoch % SLOT).label("slot")
    # by name: PostgreSQL does not see two copies of an expression with parameters as one
    q = (select(slot, Message.direction, func.count()).where(_period(t0, t1))
         .group_by("slot", Message.direction))
    return [(datetime.fromtimestamp(int(s), tz), d, n) for s, d, n in session.execute(q)]


def hourly(session: Session, t0: datetime, t1: datetime) -> list[dict]:
    """Messages per hour of the local day (rules time zone), inbound and outbound."""
    tz = ZoneInfo(SettingsService(session).get("rules.timezone"))
    buckets = [{"hour": f"{h:02d}", "in": 0, "out": 0, "total": 0} for h in range(24)]
    for at, direction, n in _slots(session, t0, t1, tz):
        buckets[at.hour][direction] += n
        buckets[at.hour]["total"] += n
    return buckets


def daily(session: Session, t0: datetime, t1: datetime) -> list[dict]:
    tz = ZoneInfo(SettingsService(session).get("rules.timezone"))
    days: dict[str, dict] = {}
    d = _aware(t0).astimezone(tz).date()
    end = _aware(t1).astimezone(tz).date()
    while d <= end and len(days) < 400:
        days[d.isoformat()] = {"day": d, "in": 0, "out": 0, "total": 0}
        d += timedelta(days=1)
    for at, direction, n in _slots(session, t0, t1, tz):
        day = days.get(at.date().isoformat())
        if day is not None:
            day[direction] += n
            day["total"] += n
    return list(days.values())


def top(
    session: Session, kind: str, t0: datetime, t1: datetime, n: int = 20, direction: str | None = None
) -> list[tuple[str, int]]:
    """Most frequent senders, receivers or domains (sender's domain for inbound, recipient's for outbound)."""
    count = func.count().label("n")
    where = [_period(t0, t1)] + ([Message.direction == direction] if direction else [])
    sender = func.lower(func.coalesce(func.nullif(Message.env_from, ""), "<>")).label("k")
    rcpt = func.lower(Recipient.address).label("k")
    if kind == "sender":
        q = select(sender, count).where(*where)
    elif kind == "receiver":
        q = select(rcpt, count).join(Message, Message.gw_id == Recipient.gw_id).where(*where)
    else:  # domain: one per recipient; the part after the last @ is taken here, addresses are few by now
        out: Counter[str] = Counter()
        for d, column in (("in", sender), ("out", rcpt)):
            if direction in (None, d):
                q = (select(column, count).select_from(Recipient)
                     .join(Message, Message.gw_id == Recipient.gw_id)
                     .where(_period(t0, t1), Message.direction == d).group_by(column))
                for address, c in session.execute(q):
                    out[address.rpartition("@")[2] or "<>"] += c
        return sorted(out.items(), key=lambda x: (-x[1], x[0]))[:n]
    q = q.group_by("k").order_by(count.desc(), "k").limit(n)
    return [(k, c) for k, c in session.execute(q)]


def spam_scores(session: Session, t0: datetime, t1: datetime) -> list[tuple[str, int]]:
    edges = [*SCORE_BUCKETS, None]
    pairs = list(zip(edges, edges[1:], strict=False))
    score = Verdict.score
    counts = session.execute(
        select(func.count().filter(score < 0),
               *(func.count().filter(score >= lo, *([] if hi is None else [score < hi])) for lo, hi in pairs))
        .join_from(Verdict, Message, Message.gw_id == Verdict.gw_id)
        .where(Verdict.source == "spam", Verdict.result == "scored", _period(t0, t1))).one()
    names = [f"{lo}–{hi}" if hi is not None else f"{lo}+" for lo, hi in pairs]
    return ([("< 0", counts[0])] if counts[0] else []) + list(zip(names, counts[1:], strict=True))


def viruses(session: Session, t0: datetime, t1: datetime, n: int = 20) -> list[tuple[str, int]]:
    name = func.coalesce(func.nullif(Verdict.detail, ""), "?").label("k")
    count = func.count().label("n")
    q = (select(name, count).join(Message, Message.gw_id == Verdict.gw_id)
         .where(Verdict.source == "antivirus", Verdict.result == "virus", _period(t0, t1))
         .group_by("k").order_by(count.desc(), "k").limit(n))
    return [(k, c) for k, c in session.execute(q)]
