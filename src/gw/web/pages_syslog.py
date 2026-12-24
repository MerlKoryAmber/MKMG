"""Configuration, tab "Syslog/SIEM": events for a syslog server or SIEM (ADR-0039)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool

from gw import syslog_out
from gw.db.models import Audit, utcnow
from gw.i18n import N_, tr
from gw.settings import SettingsService
from gw.settings.registry import SettingError
from gw.web import labels, pages_network, setting_forms
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PATH = "/config/syslog"
SERVER = ["syslog.enabled", "syslog.host", "syslog.port", "syslog.protocol", "syslog.tls_ca",
          "syslog.tls_name", "syslog.format", "syslog.framing", "syslog.facility", "syslog.max_pending"]
KINDS = ["syslog.send_messages", "syslog.send_rejects", "syslog.send_quarantine", "syslog.send_logins",
         "syslog.send_admin", "syslog.send_postfix", "syslog.subject"]
NO_SERVER = N_("Enter the server first.")
SILENT = timedelta(minutes=5)  # an event waits that long and no failure is known: nobody looks at the queue


def _certificate(pem: str) -> list[str]:
    """What the grid shows for a pasted certificate: whose it is and until when."""
    from cryptography import x509

    try:
        found = x509.load_pem_x509_certificates(pem.encode("ascii"))
    except ValueError:
        return []
    return [f"{c.subject.rfc4514_string() or '—'}, {c.not_valid_after_utc:%d.%m.%Y}" for c in found]


def _moment(text: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text)) if text else None
    except ValueError:
        return None


def _page(request: Request, p, error: str = "", status: int = 200, posted=None, errors=None):
    from gw.web.pages_config import field_view

    w = web(request)
    with w.factory() as session:
        svc = SettingsService(session)
        fields = {k: field_view(svc, k, p.language, (posted or {}).get(k),
                                labels.setting_error((errors or {}).get(k), p.language))
                  for k in SERVER + KINDS}
        on, host = svc.get("syslog.enabled") == "on", svc.get("syslog.host")
        waiting = syslog_out.waiting(session) if on else 0
        oldest = syslog_out.oldest(session) if on else None
        ca = svc.get("syslog.tls_ca")
    if ca:
        fields["syslog.tls_ca"]["display"] = _certificate(ca)
    st = syslog_out.read_state(w.data_dir) if on else {}
    return render(request, "syslog.html", p, tr("Configuration", p.language), status=status, error=error,
                  tabs=pages_network.tabs(p), tab="syslog", server=[fields[k] for k in SERVER],
                  kinds=[fields[k] for k in KINDS], editable=p.can("edit_config"), on=on, host=host,
                  waiting=waiting, ok_at=_moment(st.get("ok_at")), lost=st.get("lost") or 0,
                  failing=_moment(st.get("failing_since")),
                  reason=syslog_out.shown(st.get("error") or "", p.language),
                  postfix_error=st.get("postfix_error") or "",
                  silent=oldest is not None and utcnow() - oldest > SILENT)


@router.get(PATH)
def page(request: Request):
    return _page(request, need(request, "view_config"))


@router.post(PATH)
async def save(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    with web(request).factory() as session:
        svc = SettingsService(session)
        posted = setting_forms.collect(data, SERVER + KINDS, svc.get)
        now = {k: str(posted.get(k, svc.get(k))).strip() for k in ("syslog.enabled", "syslog.host")}
        if now["syslog.enabled"] == "on" and not now["syslog.host"]:
            at = "syslog.host" if "syslog.host" in posted else "syslog.enabled"
            errors = {at: SettingError(NO_SERVER, NO_SERVER)}
        else:
            errors = svc.set_many(posted, actor(p)) if posted else {}
    if errors:
        return _page(request, p, tr("Nothing was saved: correct the marked fields.", p.language), 400,
                     posted, errors)
    return back(PATH, "saved")


@router.post(PATH + "/test")
async def test(request: Request):
    p = need(request, "edit_config")
    await form(request, p)
    with web(request).factory() as session:
        cfg = syslog_out.Config.load(session)
        if not cfg.host:
            return _page(request, p, tr(NO_SERVER, p.language), 400)
        session.add(Audit(actor=actor(p), action="syslog.test", object=f"{cfg.host}:{cfg.port}",
                          old_value=None, new_value=None))
        session.commit()
    try:
        await run_in_threadpool(syslog_out.send, [syslog_out.probe(cfg)], cfg)
    except OSError as exc:
        text = tr("The test event did not get through: %(error)s", p.language)
        return _page(request, p, text % {"error": syslog_out.shown(syslog_out.reason(exc), p.language)}, 400)
    return back(PATH, "event_sent_udp" if cfg.protocol == "udp" else "event_sent")
