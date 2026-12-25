"""Dashboard; Administration: Server Administration (Status, Services, Syslog, Tasks), Tracking Center,
Queues,
Audit Log."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from sqlalchemy import func, or_, select

from gw import rootreq
from gw.db.models import Audit, Message, Recipient, Verdict
from gw.db.models_model import Label
from gw.db.models_rejects import Reject
from gw.db.models_rules import ActionLog, QuarantineItem, RuleHit
from gw.i18n import tr
from gw.mail import ad
from gw.model import labels as model_labels
from gw.model import manage
from gw.settings import SettingsService
from gw.web import labels, reject_stats, stats, system
from gw.web import tracking_rejects as tracked
from gw.web.core import actor, back, form, need, render, web

# the checked message goes on under a queue id of its own; its cleanup line names our message ID
_FRACTION = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d+")
_NEXT_QUEUE_ID = re.compile(r"/cleanup\[\d+\]: ([0-9A-Za-z]{6,20}): info: header X-MKMG-ID: (\S+) from ")
router = APIRouter()


@router.get("/dashboard")
def dashboard(request: Request):
    p = need(request, "dashboard")
    w = web(request)
    now = datetime.now(UTC)
    with w.factory() as session:
        day = stats.totals(session, now - timedelta(hours=24), now)
        held = dict(
            session.execute(
                select(QuarantineItem.kind, func.count())
                .where(QuarantineItem.state == "held")
                .group_by(QuarantineItem.kind)
            ).all()
        )
        top_s = stats.top(session, "sender", now - timedelta(hours=24), now, 5) if p.can("view_stats") else []
        top_r = (
            stats.top(session, "receiver", now - timedelta(hours=24), now, 5) if p.can("view_stats") else []
        )
        ad_state = ad.state(session)
        ad_count = ad.count(session)
        hours = stats.hourly(session, now - timedelta(hours=24), now)
        refusals = session.scalar(select(func.count()).select_from(Reject).where(
            Reject.at >= now - timedelta(hours=24), Reject.service.in_(reject_stats.SERVICES["in"])))
        alert_at = SettingsService(session).get("queue.alert_deferred")
    queued, qerr = system.queue(w.run) if p.can("view_queue") else ([], "")
    services = system.service_states(w.run) if p.can("view_server") else []
    return render(
        request,
        "dashboard.html",
        p,
        tr("Dashboard", p.language),
        day=day,
        refusals=refusals,
        held=held,
        top_s=top_s,
        top_r=top_r,
        ad_state=ad_state,
        ad_count=ad_count,
        queued=len(queued),
        deferred=(deferred := sum(1 for m in queued if m.queue == "deferred")),
        queue_alert=bool(alert_at) and deferred > alert_at,
        qerr=qerr,
        services=services,
        hours=hours,
        peak=max([h["total"] for h in hours] or [1]) or 1,
    )


# --- server administration ---------------------------------------------------------------------------------
def _admin_tabs(lang: str):
    labels = {
        "status": tr("Status", lang),
        "services": tr("Services", lang),
        "syslog": tr("Syslog", lang),
        "tasks": tr("Tasks", lang),
    }
    return [(t, label, f"/admin?tab={t}") for t, label in labels.items()]


def _task_time(task_id: str) -> datetime | None:
    try:
        return datetime.strptime(task_id[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None


@router.get("/admin")
def admin_page(request: Request, tab: str = "status", unit: str = "postfix", lines: int = 300):
    p = need(request, "view_server")
    w = web(request)
    ctx: dict = {}
    if tab == "services":
        ctx["services"] = system.service_states(w.run)
        ctx["restartable"] = rootreq.OUR_SERVICES
    elif tab == "syslog":
        ctx["log"] = system.journal(w.run, unit, lines)
        ctx["units"], ctx["unit"], ctx["lines"] = system.LOG_UNITS, unit, lines
    elif tab == "tasks":
        from gw.web.pages_backup import refusal

        ctx["tasks"] = [{**t, "at": _task_time(str(t.get("id", "")))} for t in rootreq.recent(w.data_dir)]
        for t in ctx["tasks"]:
            if t.get("rc") == 3 and str(t.get("kind", "")).startswith("backup-"):
                t["output"] = refusal(str(t.get("output", "")), p.language)
    else:
        tab = "status"
        import platform

        import gw

        ctx["info"] = {
            "version": gw.__version__,
            "host": platform.node(),
            "python": platform.python_version(),
        }
        ctx["services"] = system.service_states(w.run)
        with w.factory() as session:
            ctx["terminal_on"] = SettingsService(session).get("terminal.enabled") == "on"
    return render(
        request,
        "admin.html",
        p,
        tr("Administration", p.language),
        tabs=_admin_tabs(p.language),
        tab=tab,
        can_act=p.can("act_server"),
        **ctx,
    )


@router.post("/admin")
async def admin_action(request: Request):
    p = need(request, "act_server")
    data = await form(request, p)
    try:
        if data.get("action") == "restart":
            rootreq.submit(web(request).data_dir, "restart", {"service": data.get("service")}, actor(p))
        elif data.get("action") == "apply":
            rootreq.submit(web(request).data_dir, "apply", {}, actor(p))
    except rootreq.RequestError:
        return back("/admin?tab=services")
    return back("/admin?tab=tasks&ok=requested")


# --- tracking center ---------------------------------------------------------------------------------------
def _parse_dt(value: str, default: datetime, tz) -> datetime:
    """A datetime-local field: the console time zone."""
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return default
    return dt if dt.tzinfo else dt.replace(tzinfo=tz)


@router.get("/tracking")
def tracking(
    request: Request,
    start: str = "",
    end: str = "",
    sender: str = "",
    rcpt: str = "",
    subject: str = "",
    gw_id: str = "",
    status: str = "",
    tag: str = "",
    ip: str = "",
    reason: str = "",
    direction: str = "",
    limit: int = 200,
):
    p = need(request, "view_tracking")
    now = datetime.now(UTC)
    limit = min(max(limit, 10), 2000)
    ip = ip.strip()
    reason = reason if reason in (tracked.ANY, *reject_stats.KINDS) else ""
    direction = direction if direction in reject_stats.SERVICES else ""
    # PostgreSQL has no NUL in text
    sender, rcpt, subject, gw_id, status, tag = (
        v.replace("\0", "").strip() for v in (sender, rcpt, subject, gw_id, status, tag))
    with web(request).factory() as session:
        settings = SettingsService(session)
        tz = ZoneInfo(settings.get("rules.timezone"))
        keeps = settings.get("tracking.subject") == "on"
        subject_days = settings.get("tracking.subject_days") if keeps else 0
        t0, t1 = _parse_dt(start, now - timedelta(hours=24), tz), _parse_dt(end, now, tz)
        q = select(Message, Recipient).join(Recipient, Recipient.gw_id == Message.gw_id)
        if gw_id.strip():
            q = q.where(Message.gw_id == gw_id.strip())
        else:
            q = q.where(Message.received_at >= t0, Message.received_at <= t1)
        if sender.strip():
            q = q.where(tracked.by_address(Message.env_from, sender.strip()))
        if rcpt.strip():
            q = q.where(tracked.by_address(Recipient.address, rcpt.strip()))
        if subject:
            q = q.where(tracked.by_subject(Message.subject, subject))
        if ip:
            q = q.where(tracked.by_ip(Message.client_ip, ip))
        if direction:
            q = q.where(Message.direction == direction)
        if status and status not in tracked.STATUSES:
            q = q.where(Recipient.status == status)
        if tag.strip():  # rule action "tag", kept with the rule hit
            q = q.where(Message.gw_id.in_(select(RuleHit.gw_id).where(
                func.lower(RuleHit.action) == f"tag:{tag.strip().lower()}")))
        found = [] if reason or status in tracked.STATUSES else session.execute(
            q.order_by(Message.received_at.desc()).limit(limit)).all()
        ids = {m.gw_id for m, _r in found}
        cut = {(g, a) for g, a in session.execute(select(RuleHit.gw_id, RuleHit.recipient).where(
            RuleHit.action == "remove_attachments", RuleHit.gw_id.in_(ids)))} if ids else set()
        later = tracked.after_quarantine(session, ids)

        def state(m, r) -> str:
            done = later.get((m.gw_id, r.address.lower()))
            return done if done and r.status == "quarantined" else r.status

        rows = [
            tracked.Row(at=tracked.aware(m.received_at), direction=m.direction, sender=m.env_from or "",
                        recipient=r.address, status=state(m, r), size=m.size, gw_id=m.gw_id,
                        subject=m.subject, stripped=(m.gw_id, r.address) in cut)
            for m, r in found]
        # ADR-0020: refused before acceptance; a message ID, a subject, a tag or an
        # accepted-mail outcome excludes them
        accepted_only = gw_id.strip() or subject or tag.strip()
        if not accepted_only and (not status or status in tracked.STATUSES):
            rows = tracked.merge(rows, tracked.query(session, t0, t1, sender.strip(), rcpt.strip(), status,
                                                     limit, ip, reason, direction), limit)
    # filters without a field on the page (owner 22.12.2026): links open the list with them, e.g. from the
    # refusal summary; each is shown above the table and can be taken off
    query = {k: v for k, v in request.query_params.items() if v}
    hidden = {"gw_id": gw_id.strip(), "status": status, "reason": reason, "tag": tag.strip()}
    extra = [(k, v, "/tracking?" + urlencode({a: b for a, b in query.items() if a != k}))
             for k, v in hidden.items() if v]
    return render(
        request,
        "tracking.html",
        p,
        tr("Tracking Center", p.language),
        rows=rows,
        q={
            "start": t0.astimezone(tz).strftime("%Y-%m-%dT%H:%M"),
            "end": t1.astimezone(tz).strftime("%Y-%m-%dT%H:%M"),
            "sender": sender,
            "rcpt": rcpt,
            "subject": subject,
            "ip": ip,
            "direction": direction,
            "limit": limit,
        },
        more=len(rows) >= limit,
        subject_days=subject_days,
        reasons=[(k, labels.reject_kind(k, p.language)) for k in reject_stats.KINDS],
        extra=extra,
    )


@router.get("/tracking/{key}/log")
def tracking_log(request: Request, key: str):
    """The log of one row, shown under it. ``key``: a message ID or ``r<number>`` of a refusal."""
    p = need(request, "view_tracking")
    w = web(request)
    refused = msg = None
    marks = None
    with w.factory() as session:
        if key[:1] == "r" and key[1:].isdecimal() and len(key) <= 10:  # 10 digits: no int overflow
            refused = session.get(Reject, int(key[1:]))
        else:
            msg = session.get(Message, key.replace("\0", ""))  # PostgreSQL has no NUL in text
            marks = _marks(session, p, msg) if msg else None
    return render(request, "tracking_log.html", p, "", status=200 if msg or refused else 404, refused=refused,
                  msg=msg, marks=marks, can_log=p.can("view_server"),
                  log=_message_log(w, p, msg.gw_id, msg.queue_id) if msg else [])


def _marks(session, p, msg: Message) -> dict | None:
    """The buttons "Not spam" / "Spam" (ADR-0033) for those who work with the quarantine."""
    if not p.can("act_quarantine"):
        return None
    verdicts = list(session.scalars(select(Verdict).where(Verdict.gw_id == msg.gw_id)))
    label = session.scalars(select(Label).where(Label.gw_id == msg.gw_id)).first()
    return {"label": label.label if label else None, "can": model_labels.can_mark(verdicts),
            "source": manage.SOURCE_NAMES.get(label.source) if label else None}


@router.post("/tracking/{gw_id}/mark")
async def tracking_mark(request: Request, gw_id: str):
    need(request, "view_tracking")
    p = need(request, "act_quarantine")
    data = await form(request, p)
    gw_id, action = gw_id.replace("\0", ""), f"label.{data.get('mark', '')}"
    with web(request).factory() as session:
        done = action in model_labels.MARKS and model_labels.mark(session, gw_id, action, actor(p))
    if data.get("view") == "row":
        return back(f"/tracking/{quote(gw_id, safe='')}/log")
    ok = "not_marked" if not done else "unmarked" if action == "label.clear" else "marked"
    return back(f"/tracking/{quote(gw_id, safe='')}", ok)


def _message_log(w, p, gw_id: str, queue_id: str | None) -> list[str]:
    """Postfix journal lines of one message (gw_id, its queue ids before and after the checks),
    for roles that read the server log."""
    if not p.can("view_server"):
        return []
    log = system.journal(w.run, "postfix", 2000, gw_id, precise=True)
    ids = dict.fromkeys(([queue_id] if queue_id else [])
                        + [m[1] for ln in log if (m := _NEXT_QUEUE_ID.search(ln)) and m[2] == gw_id])
    if ids:
        log += [ln for ln in system.journal(w.run, "postfix", 2000, tuple(ids)[:50], precise=True)
                if ln not in log]
    # many lines share a second: ordered by microseconds, which are then not shown
    return [_FRACTION.sub(r"\1", ln, count=1) for ln in sorted(log, key=lambda ln: ln.split(" ", 1)[0])]


@router.get("/tracking/{gw_id}")
def tracking_detail(request: Request, gw_id: str):
    p = need(request, "view_tracking")
    w = web(request)
    with w.factory() as session:
        msg = session.get(Message, gw_id.replace("\0", ""))
        if msg is None:
            return render(request, "message.html", p, tr("Message not found", p.language), status=404,
                          text=tr("There is no record of this message: the ID is wrong, or the record was "
                                  "deleted when its keeping time ended.", p.language),
                          href="/tracking", link_label=tr("Tracking Center", p.language))
        rcpts = list(msg.recipients)
        verdicts = list(session.scalars(select(Verdict).where(Verdict.gw_id == gw_id).order_by(Verdict.id)))
        hits = list(session.scalars(select(RuleHit).where(RuleHit.gw_id == gw_id).order_by(RuleHit.id)))
        items = list(session.scalars(select(QuarantineItem).where(QuarantineItem.gw_id == gw_id)))
        acts = list(session.scalars(select(ActionLog).where(ActionLog.gw_id == gw_id).order_by(ActionLog.id)))
        marks = _marks(session, p, msg)
        later = tracked.after_quarantine(session, [gw_id])
    states = [later.get((gw_id, r.address.lower()), r.status) if r.status == "quarantined" else r.status
              for r in rcpts]
    outcome = states[0] if msg.outcome == "quarantined" and len(set(states)) == 1 else msg.outcome
    log = _message_log(w, p, gw_id, msg.queue_id)
    return render(
        request,
        "tracking_detail.html",
        p,
        gw_id,
        msg=msg,
        rcpts=list(zip(rcpts, states, strict=True)),
        outcome=outcome,
        verdicts=verdicts,
        hits=hits,
        items=items,
        acts=acts,
        marks=marks,
        log=log,
    )


# --- queues ------------------------------------------------------------------------------------------------
@router.get("/queues")
def queues(request: Request):
    p = need(request, "view_queue")
    items, err = system.queue(web(request).run)
    return render(
        request, "queues.html", p, tr("Queues", p.language), items=items, qerr=err, can_act=p.can("act_queue")
    )


@router.post("/queues")
async def queues_action(request: Request):
    p = need(request, "act_queue")
    data = await form(request, p)
    action = data.get("action")
    ids = data.get("ids[]", [])
    ids = [ids] if isinstance(ids, str) else list(ids)
    kinds = {
        "flush": "queue-flush",
        "delete": "queue-delete",
        "hold": "queue-hold",
        "release": "queue-release",
        "requeue": "queue-requeue",
        "delete_all": "queue-delete",
    }
    if action not in kinds:
        return back("/queues")
    args = {} if action == "flush" else {"ids": "ALL" if action == "delete_all" else ids}
    try:
        rootreq.submit(web(request).data_dir, kinds[action], args, actor(p))
    except rootreq.RequestError:
        return back("/queues")
    return back("/admin?tab=tasks&ok=requested")


# --- audit log ---------------------------------------------------------------------------------------------
@router.get("/audit")
def audit(request: Request, who: str = "", what: str = "", limit: int = 300):
    p = need(request, "view_audit")
    limit = min(max(limit, 10), 5000)
    with web(request).factory() as session:
        q = select(Audit)
        signs = Audit.action.like("login.%")
        if who.strip():
            q = q.where(func.lower(Audit.actor).contains(who.strip().lower()))
        if what.strip():
            text = what.strip().lower()
            q = q.where(or_(func.lower(Audit.action).contains(text), func.lower(Audit.object).contains(text)))
        rows = list(session.scalars(q.where(~signs).order_by(Audit.id.desc()).limit(limit)))
        logins = list(session.scalars(q.where(signs).order_by(Audit.id.desc()).limit(limit)))
        acts = list(session.scalars(select(ActionLog).order_by(ActionLog.id.desc()).limit(100)))
        ids = {a.gw_id for a in acts if a.gw_id}
        known = set(session.scalars(select(Message.gw_id).where(Message.gw_id.in_(ids))))
    return render(
        request,
        "audit.html",
        p,
        tr("Audit Log", p.language),
        rows=rows,
        logins=logins,
        acts=acts,
        known=known,
        q={"who": who, "what": what, "limit": limit},
    )
