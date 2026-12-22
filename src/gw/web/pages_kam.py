"""Spam Detector → KAM and KAM Scores (ADR-0022): state and updates of the rule sets, what KAM would change,
the list of KAM rules with own scores. Everything on these pages is described in docs/guide/kam.md."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from gw import rootreq
from gw.db.models import Message, Verdict
from gw.mail import sa_rules
from gw.settings import SettingsService
from gw.settings.validators import items
from gw.web import labels
from gw.web.core import actor, back, form, need, web

router = APIRouter()
PERIODS = (1, 7, 30)
PER_PAGE = 50
CHANNEL_NAMES = {"stock": "SpamAssassin rules", "kam": "KAM rules"}
SHOW = {
    "all": "All rules",
    "own": "With my score",
    "new": "Added by KAM",
    "changed": "Stock rules with another score",
    "high": "Score 5 and above",
}


def _date(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def compare(session: Session, days: int, limit: int = 20) -> dict[str, Any]:
    """Inbound mail of the period: what the KAM score changes at the quarantine threshold."""
    since = datetime.now(UTC) - timedelta(days=days)
    line = float(SettingsService(session).get("spam.threshold_mid"))
    kam, sa = aliased(Verdict), aliased(Verdict)
    both = and_(kam.score.is_not(None), sa.score.is_not(None))
    before, after = sa.score >= line, sa.score + kam.score >= line
    added, removed = and_(both, ~before, after), and_(both, before, ~after)

    def pairs(*what):
        return (select(*what).select_from(kam).join(Message, Message.gw_id == kam.gw_id)
                .outerjoin(sa, and_(sa.gw_id == kam.gw_id, sa.source == "spam"))
                .where(kam.source == "kam", kam.at >= since, Message.direction == "in"))

    names = ("total", "errors", "over", "added", "removed")
    counts = session.execute(pairs(*(func.count().filter(c) for c in (
        both, kam.result == "error", and_(both, before), added, removed)))).one()
    out: dict[str, Any] = {"days": days, "line": line, **dict(zip(names, counts, strict=True))}
    out["recent"] = [
        {"gw_id": g, "at": at, "kind": "added" if k + s >= line else "removed", "sa": s, "kam": k}
        for g, at, s, k in session.execute(pairs(kam.gw_id, kam.at, sa.score, kam.score)
                                           .where(or_(added, removed)).order_by(kam.id.desc()).limit(limit))]
    return out


def view(session: Session, days: int, data_dir: str) -> dict[str, Any]:
    state = sa_rules.read_state()
    mode = SettingsService(session).get("kam.mode")
    channels = []
    for key, name in CHANNEL_NAMES.items():
        st = state.get(key, {})
        channels.append({"key": key, "name": name, "version": st.get("version"),
                         "previous": st.get("previous"), "held": st.get("held"),
                         "installed": _date(st.get("installed_at")),
                         "checked": _date(st.get("checked_at")), "error": st.get("error")})
    waiting = any(r.get("state") == "pending" for r in rootreq.recent(data_dir, 1))
    return {"mode": mode, "channels": channels, "waiting": waiting, "periods": PERIODS,
            "keep_days": SettingsService(session).get("tracking.message_days"),
            "compare": compare(session, days if days in PERIODS else 7)}


def own_scores(svc: SettingsService) -> dict[str, float]:
    return sa_rules.scores_of(svc.get("kam.scores"))


def scores(svc: SettingsService, query: Mapping[str, str]) -> dict[str, Any]:
    """One page of the rule list: name, description, stock score, KAM score, own score, score in use."""
    own, index = own_scores(svc), sa_rules.read_index()
    both = sa_rules.scores_of(svc.get("spam.custom_scores"))
    known = {r["name"] for r in index}
    rows = [{**r, "own": own.get(r["name"]), "gone": False} for r in index]
    # an own score of a rule that left the set does nothing now, but it is still stored: show it
    rows += [{"name": n, "score": None, "stock": None, "text": "", "own": v, "gone": True}
             for n, v in own.items() if n not in known]
    for r in rows:
        r["dmarc"] = sa_rules.is_dmarc(r["name"])
        r["both"] = both.get(r["name"])  # Custom Scores tab: for both checks
        r["used"] = None if r["gone"] else sa_rules.score_in_use(r, own, both)
    words = str(query.get("q", "")).strip()[:100]
    show = query.get("show") if query.get("show") in SHOW else "all"
    keep = {
        "all": lambda r: True,
        "own": lambda r: r["own"] is not None,
        "new": lambda r: r["stock"] is None and not r["gone"],
        "changed": lambda r: r["stock"] is not None,
        "high": lambda r: r["used"] is not None and r["used"] >= 5,
    }[show]
    low = words.lower()
    rows = [r for r in rows if keep(r) and (low in r["name"].lower() or low in r["text"].lower())]
    rows.sort(key=lambda r: r["name"])
    pages = max(1, -(-len(rows) // PER_PAGE))
    try:
        page = min(max(1, int(query.get("p", "1"))), pages)
    except ValueError:
        page = 1
    return {"rows": rows[(page - 1) * PER_PAGE:page * PER_PAGE], "found": len(rows), "total": len(index),
            "own": len(own), "page": page, "pages": pages, "q": words, "show": show, "shows": SHOW,
            "mode": svc.get("kam.mode")}


@router.post("/config/kam/update")
async def update(request: Request):
    p = need(request, "edit_config")
    await form(request, p)
    rootreq.submit(web(request).data_dir, "spamrules-update", {}, actor(p))
    return back("/config/spam?tab=kam&ok=requested")


@router.post("/config/kam/rollback/{channel}")
async def rollback(request: Request, channel: str):
    p = need(request, "edit_config")
    await form(request, p)
    if channel in CHANNEL_NAMES:
        rootreq.submit(web(request).data_dir, "spamrules-rollback", {"channel": channel}, actor(p))
    return back("/config/spam?tab=kam&ok=requested")


@router.post("/config/kam/score")
async def set_score(request: Request):
    """Own score of one rule; an empty field brings back the score of the set."""
    from urllib.parse import urlencode

    from gw.web.pages_config import _page

    p = need(request, "edit_config")
    data = await form(request, p)
    w = web(request)
    name, value = str(data.get("rule", "")).strip(), str(data.get("score", "")).strip().replace(",", ".")
    with w.factory() as session:
        svc = SettingsService(session)
        own = {n: v for n, _eq, v in (e.partition("=") for e in items(svc.get("kam.scores")))}
        if name not in own and name not in {r["name"] for r in sa_rules.read_index()}:
            return back("/config/spam?tab=kamscores")
        own.pop(name, None)
        if value and data.get("op") != "reset":
            own[name] = value
        errors = svc.set_many({"kam.scores": " ".join(f"{n}={v}" for n, v in sorted(own.items()))}, actor(p))
        off = svc.get("kam.mode") == "off"
    if errors:
        return _page(request, p, "spam", "kamscores", status=400,
                     grid_error=labels.setting_error(next(iter(errors.values())), p.language))
    if not off:
        rootreq.submit(w.data_dir, "apply", {}, actor(p))
    where = {k: str(data.get(k, "")) for k in ("q", "show", "p") if data.get(k)}
    where = {"tab": "kamscores", **where, "ok": "saved" if off else "requested"}
    return back(f"/config/spam?{urlencode(where)}")
