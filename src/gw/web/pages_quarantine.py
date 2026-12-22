"""Administration → Spam / Virus / Attachment Quarantine and User Welcomelist / Blocklist (console side).

Release and delete are separate actions in ``actions_log``. A virus is released only by a role with
``release_virus`` (Administrator) and only with the explicit confirmation box (ADR-0012).
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime

from fastapi import APIRouter, Request
from sqlalchemy import func, select

from gw.db.models import Verdict
from gw.db.models_rules import ActionLog, QuarantineItem, RuleHit
from gw.i18n import tr
from gw.mail import ad
from gw.quarantine import store as qstore
from gw.quarantine.view import view
from gw.rules import userlists
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

PORTAL_KINDS = ("spam", "attachment")
router = APIRouter()
TITLES = {"spam": "Spam Quarantine", "virus": "Virus Quarantine", "attachment": "Attachment Quarantine"}
LIST_TITLES = {"welcome": "User Welcomelist", "block": "User Blocklist"}


def items_query(kind: str, state: str, rcpt: str, sender: str, recipients: list[str] | None = None):
    q = select(QuarantineItem).where(QuarantineItem.kind == kind)
    if state:
        q = q.where(QuarantineItem.state == state)
    if rcpt.strip():
        q = q.where(func.lower(QuarantineItem.recipient).contains(rcpt.strip().lower()))
    if sender.strip():
        q = q.where(func.lower(QuarantineItem.sender).contains(sender.strip().lower()))
    if recipients is not None:
        q = q.where(QuarantineItem.recipient.in_(recipients))
    return q.order_by(QuarantineItem.created_at.desc()).limit(1000)


@router.get("/quarantines/{kind}")
def quarantine_list(request: Request, kind: str, state: str = "held", rcpt: str = "", sender: str = ""):
    p = need(request, "view_quarantine")
    if kind not in TITLES:
        return back("/dashboard")
    with web(request).factory() as session:
        items = list(session.scalars(items_query(kind, state, rcpt, sender)))
    return render(
        request,
        "quarantine.html",
        p,
        tr(TITLES[kind], p.language),
        kind=kind,
        items=items,
        q={"state": state, "rcpt": rcpt, "sender": sender},
        can_act=p.can("act_quarantine"),
        can_virus=p.can("release_virus"),
        base=f"/quarantines/{kind}",
        now=datetime.now(UTC),
    )


async def _act(
    request: Request, p, ids: list[int], action: str, virus_ok: bool, recipients=None
) -> tuple[int, str]:
    """Release or delete items; returns (done, first error)."""
    w = web(request)
    done, error = 0, ""
    with w.factory() as session:
        for item_id in ids:
            item = session.get(QuarantineItem, item_id)
            if item is None or (recipients is not None and item.recipient not in recipients):
                continue
            if recipients is not None and item.kind not in PORTAL_KINDS:  # the portal never touches a virus
                continue
            try:
                if action == "release":
                    allow = virus_ok and p.can("release_virus")
                    send = w.extra.get("sendmail_run") or subprocess.run
                    qstore.release(session, w.vault(), item_id, actor(p), allow_virus=allow,
                                   sendmail=w.sendmail, run=send)
                elif action == "delete":
                    qstore.delete(session, item_id, actor(p))
                else:
                    continue
                done += 1
            except qstore.QuarantineError as exc:
                session.rollback()
                error = error or labels.error(exc, p.language)
    return done, error


def _ids(data) -> list[int]:
    raw = data.get("ids[]", [])
    raw = [raw] if isinstance(raw, str) else list(raw)
    return [int(x) for x in raw if str(x).isdigit()]


@router.post("/quarantines/{kind}")
async def quarantine_bulk(request: Request, kind: str):
    p = need(request, "act_quarantine")
    data = await form(request, p)
    if kind not in TITLES:
        return back("/dashboard")
    action = data.get("action", "")
    _n, error = await _act(request, p, _ids(data), action, data.get("virus_confirmed") == "1")
    if error:
        with web(request).factory() as session:
            items = list(session.scalars(items_query(kind, "held", "", "")))
        return render(
            request,
            "quarantine.html",
            p,
            tr(TITLES[kind], p.language),
            status=409,
            kind=kind,
            items=items,
            q={"state": "held", "rcpt": "", "sender": ""},
            can_act=True,
            can_virus=p.can("release_virus"),
            base=f"/quarantines/{kind}",
            error=error,
            now=datetime.now(UTC),
        )
    return back(f"/quarantines/{kind}", "released" if action == "release" else "deleted")


@router.get("/quarantines/{kind}/{item_id}")
def quarantine_item(request: Request, kind: str, item_id: int):
    p = need(request, "view_quarantine")
    w = web(request)
    with w.factory() as session:
        item = session.get(QuarantineItem, item_id)
        if item is None or item.kind != kind:
            return back(f"/quarantines/{kind}" if kind in TITLES else "/dashboard")
        mine = (ActionLog.gw_id == item.gw_id, ActionLog.recipient == item.recipient)
        acts = [a for a in session.scalars(select(ActionLog).where(*mine).order_by(ActionLog.id))
                if f"{a.detail};".startswith(f"{item.kind}; item {item.id};")]
        # removed attachments go to the attachment quarantine; the final "quarantine" to the one of the rule
        others = session.scalar(select(func.count()).select_from(QuarantineItem).where(
            QuarantineItem.gw_id == item.gw_id, QuarantineItem.recipient == item.recipient,
            QuarantineItem.kind != item.kind))
        causes = (("quarantine",) if item.kind != "attachment"
                  else ("remove_attachments",) if others else ("quarantine", "remove_attachments"))
        caught = list(dict.fromkeys(session.scalars(select(RuleHit.rule_name).where(
            RuleHit.gw_id == item.gw_id, RuleHit.recipient == item.recipient,
            RuleHit.action.in_(causes)).order_by(RuleHit.id))))
        virus = session.scalars(select(Verdict.detail).where(
            Verdict.gw_id == item.gw_id, Verdict.source == "antivirus", Verdict.result == "virus")).first()
        mv, problem = None, ""
        if item.state == "held":
            try:
                mv = view(qstore.original(session, w.vault(), item_id))
            except (qstore.QuarantineError, OSError, ValueError) as exc:
                problem = labels.error(exc, p.language)
    return render(
        request,
        "quarantine_item.html",
        p,
        # the subject of a message that left the quarantine is erased in time (ADR-0025)
        item.subject
        or (tr("(no subject)", p.language) if item.state == "held" else tr("Message", p.language)),
        item=item,
        mv=mv,
        acts=acts,
        caught=caught,
        virus=virus,
        problem=problem,
        can_act=p.can("act_quarantine"),
        can_virus=p.can("release_virus"),
        base=f"/quarantines/{kind}",
    )


@router.post("/quarantines/{kind}/{item_id}")
async def quarantine_item_act(request: Request, kind: str, item_id: int):
    p = need(request, "act_quarantine")
    data = await form(request, p)
    action = data.get("action", "")
    _n, error = await _act(request, p, [item_id], action, data.get("virus_confirmed") == "1")
    if error:
        return render(
            request,
            "message.html",
            p,
            tr(TITLES.get(kind, "Quarantine"), p.language),
            status=409,
            text=error,
            href=f"/quarantines/{kind}/{item_id}",
            link_label=tr("Back", p.language),
        )
    return back(f"/quarantines/{kind}", "released" if action == "release" else "deleted")


# --- user lists (console) ----------------------------------------------------------------------------------
@router.get("/userlists/{kind}")
def userlists_page(request: Request, kind: str, owner: str = ""):
    p = need(request, "view_userlists")
    if kind not in LIST_TITLES:
        return back("/dashboard")
    with web(request).factory() as session:
        rows = userlists.entries(session, kind)
    if owner.strip():
        rows = [r for r in rows if owner.strip().lower() in r.owner]
    return render(
        request,
        "userlists.html",
        p,
        tr(LIST_TITLES[kind], p.language),
        kind=kind,
        rows=rows,
        owner=owner,
        editable=p.can("edit_userlists"),
        base=f"/userlists/{kind}",
        portal=False,
    )


@router.post("/userlists/{kind}")
async def userlists_action(request: Request, kind: str):
    p = need(request, "edit_userlists")
    data = await form(request, p)
    if kind not in LIST_TITLES:
        return back("/dashboard")
    with web(request).factory() as session:
        try:
            if data.get("action") == "delete":
                userlists.remove(session, int(data.get("id", 0)), actor(p))
                return back(f"/userlists/{kind}", "deleted")
            owner = str(data.get("owner", "")).strip().lower()
            from gw.rules.store import DbDirectory

            known = DbDirectory(session).owner(owner)
            owner = known or owner  # an address of a known mailbox → its owner
            unknown = not known and ad.count(session) > 0
            userlists.add(session, owner, kind, str(data.get("pattern", "")), actor(p))
        except (userlists.ListError, ValueError) as exc:
            rows = userlists.entries(session, kind)
            return render(
                request,
                "userlists.html",
                p,
                tr(LIST_TITLES[kind], p.language),
                status=400,
                kind=kind,
                rows=rows,
                owner="",
                editable=True,
                base=f"/userlists/{kind}",
                portal=False,
                error=labels.error(exc, p.language),
            )
    return back(f"/userlists/{kind}", "added_unknown" if unknown else "added")
