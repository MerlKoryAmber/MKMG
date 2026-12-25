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
    if p.by_link:  # an entry of the whole mailbox acts on this address too
        mine = session.get(AdAddress, p.name)
        return [p.name, *([mine.owner_dn] if mine is not None and mine.owner_dn else [])]
    return [p.owner_dn, *my_addresses(session, p)]


def _own_entries(session, p) -> list[str]:
    """Whose entries may be taken off. A link opens one address (ADR-0035) and may have been forwarded: the
    entries of the whole mailbox are only shown to it."""
    return [p.name] if p.by_link else _list_owners(session, p)


def _box(request: Request, p) -> mailbox.Box:
    """One list: a mailbox owner need not know why the gateway keeps attachments apart (owner 23.12.2026)."""
    lang = p.language
    with web(request).factory() as session:
        mine = my_addresses(session, p)
    return mailbox.Box(
        PORTAL_KINDS, "/portal/q", tr("Quarantine", lang), (),
        (("/portal/lists/welcome", tr("Allowed senders", lang)),
         ("/portal/lists/block", tr("Blocked senders", lang))),
        recipients=mine)


@router.get("/portal")
def portal_start(request: Request):
    need(request, "portal")
    return back("/portal/q")


@router.get("/portal/q")
def portal_home(request: Request):
    p = need(request, "portal")
    return mailbox.page(request, p, _box(request, p))


@router.get("/portal/q/{item_id:int}")
def portal_item(request: Request, item_id: int):
    p = need(request, "portal")
    return mailbox.page(request, p, _box(request, p), item_id)


@router.get("/portal/q/{item_id:int}/body")
def portal_body(request: Request, item_id: int):
    p = need(request, "portal")
    return mailbox.frame(request, p, _box(request, p), item_id)


@router.get("/portal/q/{_old}")
def portal_old_address(request: Request, _old: str):
    """/portal/q/spam and /portal/q/attachment, before both became one list."""
    need(request, "portal")
    return back("/portal/q")


@router.post("/portal/q")
async def portal_bulk(request: Request):
    p = need(request, "portal")
    data = await form(request, p)
    return await _act(request, p, mailbox.chosen(data), data)


@router.post("/portal/q/{item_id:int}")
async def portal_item_act(request: Request, item_id: int):
    p = need(request, "portal")
    data = await form(request, p)
    return await _act(request, p, [item_id], data)


async def _act(request: Request, p, ids: list[int], data):
    return await run_in_threadpool(lambda: mailbox.act(request, p, _box(request, p), ids, data))


@router.get("/portal/lists/{kind}")
def portal_lists(request: Request, kind: str):
    p = need(request, "portal")
    if kind not in userlists.KINDS:
        return back("/portal")
    with web(request).factory() as session:
        rows, mine = userlists.entries(session, kind, _list_owners(session, p)), _own_entries(session, p)
    title = _list_title(kind, p.language)
    return render(
        request,
        "userlists.html",
        p,
        title,
        kind=kind,
        rows=rows,
        mine=mine,
        typed={},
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
                                 owners=_own_entries(session, p))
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
                mine=_own_entries(session, p),
                typed=data,
                owner="",
                editable=True,
                base=f"/portal/lists/{kind}",
                portal=True,
                error=labels.error(exc, p.language),
            )
    return back(f"/portal/lists/{kind}", "added")
