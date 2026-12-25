"""Statistics (the other gateway tree): general view, Spam Scores, Virus Charts, Hourly Distribution, Domain, Sender,
Receiver, Refusals. A period selector (days) above every page; numbers are always shown next to the bars."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request

from gw.i18n import tr
from gw.mail import retention
from gw.settings import SettingsService
from gw.web import labels, reject_stats, stats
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
        keep_days = retention.effective_days(session)
    peak = max([d["total"] for d in per_day] or [1]) or 1
    return render(
        request,
        "stats.html",
        p,
        tr("Statistics", p.language),
        page="general",
        days=days,
        keep_days=keep_days,
        periods=PERIODS,
        total=total,
        per_day=per_day,
        peak=peak,
    )


@router.get("/stats/rejects")
def stats_rejects(request: Request, days: int = 7, direction: str = "in"):
    p = need(request, "view_stats")
    t0, t1, days = _window(days)
    t0 = t0.replace(second=0, microsecond=0)  # the links open the same period, their times are in minutes
    direction = direction if direction in reject_stats.SERVICES else "in"
    with web(request).factory() as session:
        settings = SettingsService(session)
        tz, keep_days = ZoneInfo(settings.get("rules.timezone")), settings.get("tracking.reject_days")
        total = reject_stats.summary(session, t0, t1, direction)
        per_day = reject_stats.daily(session, max(t0, t1 - timedelta(days=keep_days)), t1, direction, tz)
    start = t0.astimezone(tz).strftime("%Y-%m-%dT%H:%M")

    def rows(name: str, param: str = "") -> list[dict]:
        """Lines with a link to the same refusals in the Tracking Center, for those who may open it."""
        out = []
        for key, n in total[name]:
            value = f"<{key}>" if param in ("sender", "rcpt") else key  # exactly this address
            args = {"start": start, "direction": direction, "reason": "any", "limit": 2000,
                    **({param: value} if param else {})}
            label = labels.reject_kind(key, p.language) if name == "kinds" else key or "—"
            out.append({"label": label, "n": n, "href": f"/tracking?{urlencode(args)}"
                        if param and key and p.can("view_tracking") else ""})
        return out

    data = {"kinds": rows("kinds", "reason"), "lists": rows("lists"), "ips": rows("ips", "ip"),
            "senders": rows("senders", "sender"), "recipients": rows("recipients", "rcpt")}
    peaks = {k: max([r["n"] for r in v] or [1]) for k, v in data.items()}
    peaks["days"] = max([d["total"] for d in per_day] or [1]) or 1
    return render(request, "stats_rejects.html", p, tr("Refusals", p.language), days=days, periods=PERIODS,
                  direction=direction, keep_days=keep_days, total=total, per_day=per_day, peaks=peaks, **data)


@router.get("/stats/{page}")
def stats_page(request: Request, page: str, days: int = 7, direction: str = "in"):
    p = need(request, "view_stats")
    if page not in TITLES:
        return stats_general(request, days)
    t0, t1, days = _window(days)
    direction = direction if direction in ("in", "out") else "in"
    ctx: dict = {}
    with web(request).factory() as session:
        ctx["keep_days"] = retention.effective_days(session)
        if page == "spamscores":
            ctx["rows"] = stats.spam_scores(session, t0, t1)
        elif page == "virus":
            ctx["rows"] = [(tr("name unknown", p.language) if k == "?" else k, n)
                           for k, n in stats.viruses(session, t0, t1)]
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
