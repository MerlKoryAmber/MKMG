"""Administration → Quarantine, Virus Quarantine and User Welcomelist / Blocklist (console side).

Spam and messages held because of an attachment are one quarantine for people (owner 25.12.2026); the kind
stays in the database: only what was held as spam teaches the model. Viruses are for administrators only.

Release and delete are separate actions in ``actions_log``. A virus is released only by a role with
``release_virus`` (Administrator) and only with the explicit confirmation box (ADR-0012).
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool

from gw.i18n import tr
from gw.mail import ad
from gw.rules import userlists
from gw.web import labels, mailbox
from gw.web.core import Forbidden, actor, back, form, need, render, web

router = APIRouter()
TITLES = {"mail": "Quarantine", "virus": "Virus Quarantine"}
FOLDERS = {"mail": "Messages", "virus": "Viruses"}
KINDS = {"mail": ("spam", "attachment"), "virus": ("virus",)}
LIST_TITLES = {"welcome": "User Welcomelist", "block": "User Blocklist"}


def _box(p, kind: str) -> mailbox.Box | None:
    if kind not in TITLES:
        return None
    if kind == "virus" and not p.can("view_virus"):
        raise Forbidden()
    return mailbox.Box(
        KINDS[kind], f"/quarantines/{kind}", tr(TITLES[kind], p.language),
        tuple((f"/quarantines/{k}", tr(name, p.language), k == kind) for k, name in FOLDERS.items())
        if p.can("view_virus") else (),
        (("/userlists/welcome", tr("Allowed senders", p.language)),
         ("/userlists/block", tr("Blocked senders", p.language)))
        if p.can("view_userlists") else (),
        can_act=p.can("act_quarantine"), can_virus=p.can("release_virus"), can_list=p.can("edit_userlists"))


@router.get("/quarantines/{kind}")
def quarantine_list(request: Request, kind: str):
    p = need(request, "view_quarantine")
    box = _box(p, kind)
    return mailbox.page(request, p, box) if box else back("/dashboard")


@router.get("/quarantines/{kind}/{item_id}")
def quarantine_item(request: Request, kind: str, item_id: int):
    p = need(request, "view_quarantine")
    box = _box(p, kind)
    return mailbox.page(request, p, box, item_id) if box else back("/dashboard")


@router.get("/quarantines/{kind}/{item_id}/body")
def quarantine_body(request: Request, kind: str, item_id: int):
    p = need(request, "view_quarantine")
    box = _box(p, kind)
    return mailbox.frame(request, p, box, item_id) if box else back("/dashboard")


@router.post("/quarantines/{kind}")
async def quarantine_bulk(request: Request, kind: str):
    p = need(request, "act_quarantine")
    data = await form(request, p)
    box = _box(p, kind)
    return await _act(request, p, box, mailbox.chosen(data), data) if box else back("/dashboard")


@router.post("/quarantines/{kind}/{item_id}")
async def quarantine_item_act(request: Request, kind: str, item_id: int):
    p = need(request, "act_quarantine")
    data = await form(request, p)
    box = _box(p, kind)
    return await _act(request, p, box, [item_id], data) if box else back("/dashboard")


async def _act(request: Request, p, box: mailbox.Box, ids: list[int], data):
    return await run_in_threadpool(mailbox.act, request, p, box, ids, data)


# --- user lists (console) ----------------------------------------------------------------------------------
@router.get("/userlists/{kind}")
def userlists_page(request: Request, kind: str, owner: str = ""):
    p = need(request, "view_userlists")
    if kind not in LIST_TITLES:
        return back("/dashboard")
    with web(request).factory() as session:
        rows = userlists.entries(session, kind)
        names = userlists.owner_names(session, rows)
    if text := owner.strip().lower():
        rows = [r for r in rows if text in r.owner or text in names.get(r.owner, "")]
    return render(
        request,
        "userlists.html",
        p,
        tr(LIST_TITLES[kind], p.language),
        kind=kind,
        rows=rows,
        names=names,
        typed={},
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
                names=userlists.owner_names(session, rows),
                typed=data,
                owner="",
                editable=True,
                base=f"/userlists/{kind}",
                portal=False,
                error=labels.error(exc, p.language),
            )
    return back(f"/userlists/{kind}", "added_unknown" if unknown else "added")
