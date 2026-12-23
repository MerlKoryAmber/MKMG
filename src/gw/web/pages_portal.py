"""Quarantine portal for mailbox owners (as the the other gateway user quarantine; ADR-0013 п. 6).

A signed-in owner sees only the items of their own addresses and aliases (AD owner), or of the one address
of the link they came by (ADR-0035), can release spam and
attachment items (never a virus) and delete them, and keeps personal welcome / block lists.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select

from gw.db.models import AdAddress
from gw.db.models_rules import QuarantineItem
from gw.i18n import tr
from gw.rules import userlists
from gw.web import labels, mailbox
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PORTAL_KINDS = ("spam", "attachment")


def _list_title(kind: str, lang: str) -> str:
    return tr("My welcomelist", lang) if kind == "welcome" else tr("My blocklist", lang)


def my_addresses(session, p) -> list[str]:
    if p.by_link:  # as written in the messages: letters of an address may differ in case
        held = session.scalars(select(QuarantineItem.recipient).distinct().where(
            func.lower(QuarantineItem.recipient) == p.name))
        return list({p.name, *held})
    return [a for (a,) in session.execute(select(AdAddress.address).where(AdAddress.owner_dn == p.owner_dn))]


def _list_owners(session, p) -> list[str]:
    """Entries may be kept under an address too (imported from the other gateway): they work, so the owner sees them."""
    return [p.name] if p.by_link else [p.owner_dn, *my_addresses(session, p)]


def _box(request: Request, p, kind: str) -> mailbox.Box:
    lang = p.language
    with web(request).factory() as session:
        mine = my_addresses(session, p)
    return mailbox.Box(
        kind, f"/portal/q/{kind}",
        tr("Spam Quarantine", lang) if kind == "spam" else tr("Attachment Quarantine", lang),
        (("/portal/q/spam", tr("Spam", lang), kind == "spam"),
         ("/portal/q/attachment", tr("Attachments", lang), kind == "attachment")),
        (("/portal/lists/welcome", tr("Allowed senders", lang)),
         ("/portal/lists/block", tr("Blocked senders", lang))),
        recipients=mine)


@router.get("/portal")
def portal_home(request: Request):
    p = need(request, "portal")
    return mailbox.page(request, p, _box(request, p, "spam"))


@router.get("/portal/q/{kind}")
def portal_kind(request: Request, kind: str):
    p = need(request, "portal")
    return mailbox.page(request, p, _box(request, p, kind)) if kind in PORTAL_KINDS else back("/portal")


@router.get("/portal/q/{kind}/{item_id}")
def portal_item(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    return (mailbox.page(request, p, _box(request, p, kind), item_id) if kind in PORTAL_KINDS
            else back("/portal"))


@router.get("/portal/q/{kind}/{item_id}/body")
def portal_body(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    return (mailbox.frame(request, p, _box(request, p, kind), item_id) if kind in PORTAL_KINDS
            else back("/portal"))


@router.get("/portal/q/{kind}/{item_id}/download")
def portal_download(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    return (mailbox.download(request, p, _box(request, p, kind), item_id) if kind in PORTAL_KINDS
            else back("/portal"))


@router.post("/portal/q/{kind}")
async def portal_bulk(request: Request, kind: str):
    p = need(request, "portal")
    data = await form(request, p)
    return await _act(request, p, kind, mailbox.chosen(data), data)


@router.post("/portal/q/{kind}/{item_id}")
async def portal_item_act(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    data = await form(request, p)
    return await _act(request, p, kind, [item_id], data)


async def _act(request: Request, p, kind: str, ids: list[int], data):
    if kind not in PORTAL_KINDS:
        return back("/portal")
    return await run_in_threadpool(lambda: mailbox.act(request, p, _box(request, p, kind), ids, data))


@router.get("/portal/lists/{kind}")
def portal_lists(request: Request, kind: str):
    p = need(request, "portal")
    if kind not in userlists.KINDS:
        return back("/portal")
    with web(request).factory() as session:
        rows = userlists.entries(session, kind, _list_owners(session, p))
    title = _list_title(kind, p.language)
    return render(
        request,
        "userlists.html",
        p,
        title,
        kind=kind,
        rows=rows,
        owner="",
        editable=True,
        base=f"/portal/lists/{kind}",
        portal=True,
    )


@router.post("/portal/lists/{kind}")
async def portal_lists_action(request: Request, kind: str):
    p = need(request, "portal")
    data = await form(request, p)
    if kind not in userlists.KINDS:
        return back("/portal")
    with web(request).factory() as session:
        try:
            if data.get("action") == "delete":
                userlists.remove(session, int(data.get("id", 0)), actor(p),
                                 owners=_list_owners(session, p))
                return back(f"/portal/lists/{kind}", "deleted")
            userlists.add(session, p.owner_dn or p.name, kind, str(data.get("pattern", "")), actor(p))
        except (userlists.ListError, ValueError) as exc:
            rows = userlists.entries(session, kind, _list_owners(session, p))
            return render(
                request,
                "userlists.html",
                p,
                _list_title(kind, p.language),
                status=400,
                kind=kind,
                rows=rows,
                owner="",
                editable=True,
                base=f"/portal/lists/{kind}",
                portal=True,
                error=labels.error(exc, p.language),
            )
    return back(f"/portal/lists/{kind}", "added")
