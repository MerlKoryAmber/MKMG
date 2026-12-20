"""Spam Detector → Model (ADR-0018): state, Train / Apply / Go back, the shadow comparison, forgetting labels.

Training and applying are root tasks (``rootreq`` model-*), run as the filter's user; the page only asks.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from gw import rootreq
from gw.db.models import Verdict
from gw.i18n import N_
from gw.model import manage
from gw.rules.store import _audit
from gw.settings import SettingsService
from gw.web.core import actor, back, form, need, web

router = APIRouter()
PERIODS = (1, 7, 30)
TASKS = {"train": "model-train", "apply": "model-apply", "revert": "model-revert"}
SOURCES = ("console", "portal", "link", "cli", "port")
SOURCE_NAMES = {"console": N_("Console (quarantine)"), "portal": N_("Quarantine portal"),
                "link": N_("Link in the report"), "cli": N_("Command line"), "port": N_("Learning port")}


def compare(session: Session, days: int, limit: int = 20) -> dict[str, Any]:
    """Model vs SpamAssassin over the period: agree / only the model says spam / only SpamAssassin does."""
    since = datetime.now(UTC) - timedelta(days=days)
    low = float(SettingsService(session).get("spam.threshold_low"))
    by: dict[str, dict[str, Any]] = {}
    rows = session.execute(select(Verdict.gw_id, Verdict.source, Verdict.result, Verdict.score, Verdict.at)
                           .where(Verdict.source.in_(("model", "spam")), Verdict.at >= since)
                           .order_by(Verdict.id.desc()).limit(200000))
    for gw_id, source, result, score, at in rows:
        d = by.setdefault(gw_id, {"at": at})
        d[source] = (result, score)
    out = {"both": 0, "neither": 0, "model_only": 0, "sa_only": 0, "errors": 0, "days": days, "recent": []}
    for gw_id, d in by.items():  # newest first
        m, s = d.get("model"), d.get("spam")
        if m is None:
            continue
        if m[0] == "error":
            out["errors"] += 1
            continue
        model_spam = m[0] == "spam"
        sa_spam = s is not None and s[1] is not None and s[1] >= low
        key = ("both" if sa_spam else "model_only") if model_spam else ("sa_only" if sa_spam else "neither")
        out[key] += 1
        if key in ("model_only", "sa_only") and len(out["recent"]) < limit:
            out["recent"].append({"gw_id": gw_id, "at": d["at"], "kind": key, "model": m[1],
                                  "sa": None if s is None else s[1]})
    out["total"] = out["both"] + out["neither"] + out["model_only"] + out["sa_only"]
    return out


def view(session: Session, days: int) -> dict[str, Any]:
    st = manage.status(session)
    st["compare"] = compare(session, days if days in PERIODS else 7)
    st["periods"] = PERIODS
    st["source_names"] = SOURCE_NAMES
    st["sources"] = [(s, st["counts"].get(s, {"spam": 0, "ham": 0})) for s in SOURCES
                     if s in st["counts"] or s == "port"]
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
