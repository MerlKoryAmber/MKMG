"""Spam Detector → Model (ADR-0018): state, Train / Apply / Go back, the shadow comparison, forgetting labels.

Training and applying are root tasks (``rootreq`` model-*), run as the filter's user; the page only asks.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from gw import rootreq
from gw.db.models import Verdict
from gw.mail import retention
from gw.model import manage
from gw.rules.store import _audit
from gw.settings import SettingsService
from gw.web.core import actor, back, form, need, web

router = APIRouter()
PERIODS = (1, 7, 30)
TASKS = {"train": "model-train", "apply": "model-apply", "revert": "model-revert"}
SOURCES = ("console", "portal", "link", "cli", "api", "port", "hamport", "senders")
ALWAYS = ("port", "hamport", "senders")  # shown also without labels
SOURCE_NAMES = manage.SOURCE_NAMES


def compare(session: Session, days: int, limit: int = 20) -> dict[str, Any]:
    """Model vs SpamAssassin over the period: agree / only the model says spam / only SpamAssassin does."""
    since = datetime.now(UTC) - timedelta(days=days)
    low = float(SettingsService(session).get("spam.threshold_low"))
    model, sa = aliased(Verdict), aliased(Verdict)
    ok, says = model.result != "error", model.result == "spam"
    sa_says = func.coalesce(sa.score, low - 1) >= low

    def pairs(*what):
        return (select(*what).select_from(model)
                .outerjoin(sa, and_(sa.gw_id == model.gw_id, sa.source == "spam"))
                .where(model.source == "model", model.at >= since))

    kinds = {"both": and_(ok, says, sa_says), "neither": and_(ok, ~says, ~sa_says),
             "model_only": and_(ok, says, ~sa_says), "sa_only": and_(ok, ~says, sa_says), "errors": ~ok}
    counts = session.execute(pairs(*(func.count().filter(c) for c in kinds.values()))).one()
    out: dict[str, Any] = {**dict(zip(kinds, counts, strict=True)), "days": days}
    out["recent"] = [
        {"gw_id": g, "at": at, "kind": "model_only" if result == "spam" else "sa_only", "model": m, "sa": s}
        for g, at, result, m, s in session.execute(
            pairs(model.gw_id, model.at, model.result, model.score, sa.score)
            .where(or_(kinds["model_only"], kinds["sa_only"])).order_by(model.id.desc()).limit(limit))]
    out["total"] = out["both"] + out["neither"] + out["model_only"] + out["sa_only"]
    return out


def view(session: Session, days: int) -> dict[str, Any]:
    st = manage.status(session)
    st["compare"] = compare(session, days if days in PERIODS else 7)
    st["periods"] = PERIODS
    st["keep_days"] = retention.effective_days(session)
    st["source_names"] = SOURCE_NAMES
    st["sources"] = [(s, st["counts"].get(s, {"spam": 0, "ham": 0})) for s in SOURCES
                     if s in st["counts"] or s in ALWAYS]
    return st


@router.post("/config/model/{task}")
async def model_task(request: Request, task: str):
    p = need(request, "edit_config")
    await form(request, p)
    if task not in TASKS:
        return back("/config/spam?tab=model")
    rootreq.submit(web(request).data_dir, TASKS[task], {}, actor(p))
    return back("/config/spam?tab=model&ok=requested")


@router.post("/config/model/forget/{source}")
async def forget(request: Request, source: str):
    """Delete every label of one source (e.g. samples from the learning port that turned out wrong)."""
    p = need(request, "edit_config")
    await form(request, p)
    if source not in SOURCES:
        return back("/config/spam?tab=model")
    with web(request).factory() as session:
        n = manage.delete_labels(session, source)
        _audit(session, actor(p), "model.forget", source, None, {"deleted": n})
        session.commit()
    return back("/config/spam?tab=model&ok=saved")
