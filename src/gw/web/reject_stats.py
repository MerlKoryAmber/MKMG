"""Why mail was refused on receipt: one classification for the summary (Statistics → Refusals) and for the
filter of the Tracking Center (ADR-0024).

The reason is worked out in SQL from what the journal gave (service, code, text), so rows stored earlier
get it too and both pages always agree. The text may hold addresses the client
chose: codes come first, and a forged text can only move a refusal to another line of the summary.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from gw.db.models_rejects import Reject

SERVICES = {"in": ("postscreen", "in"), "out": ("out",), "learn": ("learn",)}
TOP = 15
_code, _text = Reject.code, Reject.reason
_temporary = _code.like("4%")
# the first line that matches wins
_RULES = (
    ("dnsbl", Reject.dnsbl.is_not(None)),
    ("tls", _code.like("% 4.7.10")),
    ("sender_limit", or_(_text.like("%: Too many recipients from this sender for now, try again later"),
                         _text.like("%: This sender is blocked by the mail gateway for sending too much%"))),
    ("busy", or_(_code.like("% 4.3.1"), _code.like("% 4.3.2"))),  # the gateway itself: disk, processes
    ("limit", or_(and_(Reject.service == "postscreen", _temporary), _code.like("421 4.7.0"),
                  and_(_code.like("450 4.7.1"), or_(_text.like("%: Too many messages from %"),
                                                    _text.like("%limit exceeded: %"))))),
    ("greeting", Reject.service == "postscreen"),
    ("spf", _code.like("% 5.7.23")),
    ("unavailable", or_(*(_code.like(f"% {c}") for c in ("4.3.0", "4.3.5", "4.4.3", "4.7.24")))),
    ("no_mailbox", _code.like("% 5.1.1")),
    ("not_yet", _code.like("% 4.2.0")),
    ("sender_domain", _text.like("%: Sender address rejected: %")),
    ("helo", _text.like("%: Helo command rejected: %")),
    ("client_name", _text.like("%: Client host rejected: cannot find %")),
    ("access", or_(_text.like("%: Client host rejected: Access denied"),
                   _text.like("%: Recipient address rejected: blocked by a rule"))),
    ("relay", _text.like("%Relay access denied")),
    ("bad_address", or_(_code.like("% 5.5.2"), _code.like("% 5.1.3"))),
    ("size", _code.like("% 5.3.4")),
)
KINDS = tuple(k for k, _c in _RULES) + ("other",)
kind = case(*((cond, k) for k, cond in _RULES), else_="other")


def summary(session: Session, t0: datetime, t1: datetime, direction: str) -> dict:
    """Counts of refusals (one per refused recipient and attempt) for a period, counted by the database."""
    where = (Reject.at >= t0, Reject.at <= t1, Reject.service.in_(SERVICES[direction]))
    n = func.count().label("n")

    def top(column, *extra):
        q = select(column, n).where(*where, *extra).group_by(column).order_by(n.desc(), column).limit(TOP)
        return [(k, c) for k, c in session.execute(q)]

    final, temporary = session.execute(
        select(func.count().filter(~_temporary), func.count().filter(_temporary)).where(*where)).one()
    clients = session.scalar(select(func.count(func.distinct(Reject.client_ip))).where(*where))
    rows = session.execute(select(kind.label("k"), n).where(*where).group_by("k").order_by(n.desc(), "k"))
    return {"final": final, "temporary": temporary, "clients": clients, "kinds": [(k, c) for k, c in rows],
            "lists": top(Reject.dnsbl, Reject.dnsbl.is_not(None)), "ips": top(Reject.client_ip),
            "senders": top(func.lower(Reject.sender), Reject.sender != ""),
            "recipients": top(func.lower(Reject.recipient), Reject.recipient != "")}


def daily(session: Session, t0: datetime, t1: datetime, direction: str, tz) -> list[dict]:
    """Refusals per day of the console time zone."""
    first, last = t0.astimezone(tz).date(), t1.astimezone(tz).date()
    days = [first + timedelta(days=i) for i in range((last - first).days + 1)]
    ends = [datetime(d.year, d.month, d.day, tzinfo=tz) + timedelta(days=1) for d in days]
    out = [{"day": d, "final": 0, "temporary": 0, "total": 0} for d in days]
    index = case(*((Reject.at < end.astimezone(t0.tzinfo), i) for i, end in enumerate(ends)),
                 else_=len(days) - 1)
    q = (select(index.label("i"), _temporary.label("t"), func.count())
         .where(Reject.at >= t0, Reject.at <= t1, Reject.service.in_(SERVICES[direction])).group_by("i", "t"))
    for i, temporary, count in session.execute(q):
        out[i]["temporary" if temporary else "final"] += count
        out[i]["total"] += count
    return out
