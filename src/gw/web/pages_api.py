"""Configuration, tab "API keys": keys of other systems for the quarantine (ADR-0042). Administrators only."""

from __future__ import annotations

import re

from fastapi import APIRouter, Request
from sqlalchemy import select

from gw import apikeys
from gw.db.models_console import ApiKey
from gw.i18n import N_, tr
from gw.settings import SettingsService
from gw.web import labels, pages_network, setting_forms
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PATH = "/config/api"
LIMITS = ["api.requests_per_minute"]
SCOPE_LABELS = {"user": N_("On behalf of a mailbox owner"), "all": N_("All messages")}
RIGHT_LABELS = {"view": N_("View"), "release": N_("Deliver"), "delete": N_("Delete")}
TERM_LABELS = {30: N_("30 days"), 90: N_("90 days"), 365: N_("1 year"), 0: N_("Until it is revoked")}


def _page(request: Request, p, error: str = "", status: int = 200, typed=None, made=None, posted=None,
          errors=None):
    from gw.web.pages_config import field_view

    lang = p.language
    with web(request).factory() as session:
        svc = SettingsService(session)
        fields = [field_view(svc, k, lang, (posted or {}).get(k),
                             labels.setting_error((errors or {}).get(k), lang)) for k in LIMITS]
        rows = [{"id": k.id, "name": k.name, "scope": tr(SCOPE_LABELS[k.scope], lang),
                 "rights": ", ".join(tr(label, lang) for r, label in RIGHT_LABELS.items()
                                     if getattr(k, f"can_{r}")),
                 "networks": k.networks.split(), "expires_at": k.expires_at, "expired": apikeys.expired(k),
                 "last_used_at": k.last_used_at, "last_ip": k.last_ip}
                for k in session.scalars(select(ApiKey).order_by(ApiKey.name))]
    return render(request, "api_keys.html", p, tr("Configuration", lang), status=status, error=error,
                  tabs=pages_network.tabs(p), tab="api", rows=rows, typed=typed or {}, made=made,
                  limits=fields,
                  scopes=[(k, tr(v, lang)) for k, v in SCOPE_LABELS.items()],
                  rights=[(k, tr(v, lang)) for k, v in RIGHT_LABELS.items()],
                  terms=[(k, tr(v, lang)) for k, v in TERM_LABELS.items()],
                  url=str(request.url.replace(path="/api/v1/quarantine", query="")))


@router.get(PATH)
def page(request: Request):
    return _page(request, need(request, "users"))


@router.post(PATH)
async def save(request: Request):
    p = need(request, "users")
    data = await form(request, p)
    action = data.get("action")
    with web(request).factory() as session:
        if action == "revoke":
            if re.fullmatch(r"[0-9]{1,9}", str(data.get("id", ""))):
                apikeys.revoke(session, int(data["id"]), actor(p))
            return back(PATH, "key_revoked")
        if action != "add":
            svc = SettingsService(session)
            posted = setting_forms.collect(data, LIMITS, svc.get)
            errors = svc.set_many(posted, actor(p)) if posted else {}
            if errors:
                return _page(request, p, tr("Nothing was saved: correct the marked fields.", p.language), 400,
                             posted=posted, errors=errors)
            return back(PATH, "saved")
        days = str(data.get("days", ""))
        typed = {"name": str(data.get("name", "")), "scope": str(data.get("scope", "")),
                 "rights": {str(x) for x in data.get("rights[]", [])},
                 "networks": str(data.get("networks", "")), "days": days}
        try:
            key = apikeys.create(session, typed["name"], typed["scope"], typed["rights"], typed["networks"],
                                 int(days) if days in {str(x) for x in apikeys.TERMS} else -1, actor(p))
        except apikeys.KeyFormError as exc:
            return _page(request, p, tr(str(exc), p.language), 400, typed)
    # shown here and never again: no redirect, the key is in no address and no log
    return _page(request, p, made={"name": " ".join(typed["name"].split()), "key": key})
