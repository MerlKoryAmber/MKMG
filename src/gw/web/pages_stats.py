"""Statistics (the other gateway tree): general view, Spam Scores, Virus Charts, Hourly Distribution, Domain, Sender,
Receiver. A period selector (days) above every page; numbers are always shown next to the bars."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Request

from gw.i18n import tr
from gw.web import stats
from gw.web.core import need, render, web

router = APIRouter()
PERIODS = (1, 7, 30, 90)
TITLES = {
    "spamscores": "Spam Scores",
    "virus": "Virus Charts",
    "hourly": "Hourly Distribution",
    "domain": "Domain",
    "sender": "Sender",
    "receiver": "Receiver",
}


def _window(days: int) -> tuple[datetime, datetime, int]:
    days = days if days in PERIODS else 7
    now = datetime.now(UTC)
    return now - timedelta(days=days), now, days


@router.get("/stats")
def stats_general(request: Request, days: int = 7):
    p = need(request, "view_stats")
    t0, t1, days = _window(days)
    with web(request).factory() as session:
        total = stats.totals(session, t0, t1)
        per_day = stats.daily(session, t0, t1)
    peak = max([d["total"] for d in per_day] or [1]) or 1
    return render(
        request,
        "stats.html",
        p,
        tr("Statistics", p.language),
        page="general",
        days=days,
        periods=PERIODS,
        total=total,
        per_day=per_day,
        peak=peak,
    )


@router.get("/stats/{page}")
def stats_page(request: Request, page: str, days: int = 7, direction: str = "in"):
    p = need(request, "view_stats")
    if page not in TITLES:
        return stats_general(request, days)
    t0, t1, days = _window(days)
    direction = direction if direction in ("in", "out") else "in"
    ctx: dict = {}
    with web(request).factory() as session:
        if page == "spamscores":
            ctx["rows"] = stats.spam_scores(session, t0, t1)
        elif page == "virus":
            ctx["rows"] = stats.viruses(session, t0, t1)
        elif page == "hourly":
            ctx["hours"] = stats.hourly(session, t0, t1)
        else:
            ctx["rows"] = stats.top(session, page, t0, t1, 50, direction)
    if "rows" in ctx:
        ctx["peak"] = max([n for _k, n in ctx["rows"]] or [1]) or 1
    if "hours" in ctx:
        ctx["peak"] = max([h["total"] for h in ctx["hours"]] or [1]) or 1
    return render(
        request,
        "stats.html",
        p,
        tr(TITLES[page], p.language),
        page=page,
        days=days,
        periods=PERIODS,
        direction=direction,
        **ctx,
    )
