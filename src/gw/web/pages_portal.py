"""Quarantine portal for mailbox owners (as the the other gateway user quarantine; ADR-0013 п. 6).

A signed-in owner sees only the items of their own addresses and aliases (AD owner), or of the one address
of the link they came by (ADR-0035), can release spam and
attachment items (never a virus) and delete them, and keeps personal welcome / block lists.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from sqlalchemy import func, select

from gw.db.models import AdAddress
from gw.db.models_rules import QuarantineItem
from gw.i18n import tr
from gw.quarantine import store as qstore
from gw.quarantine.view import view
from gw.rules import userlists
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web
from gw.web.pages_quarantine import _act, _ids, items_query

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


@router.get("/portal")
def portal_home(request: Request, kind: str = "spam", state: str = "held", sender: str = ""):
    p = need(request, "portal")
    kind = kind if kind in PORTAL_KINDS else "spam"
    with web(request).factory() as session:
        mine = my_addresses(session, p)
        items = list(session.scalars(items_query(kind, state, "", sender, mine)))
    title = (tr("Spam Quarantine", p.language) if kind == "spam" else tr("Attachment Quarantine", p.language))
    return render(
        request,
        "quarantine.html",
        p,
        title,
        kind=kind,
        items=items,
        q={"state": state, "rcpt": "", "sender": sender},
        can_act=True,
        can_virus=False,
        base=f"/portal/q/{kind}",
        portal=True,
        addresses=mine,
        now=datetime.now(UTC),
    )


@router.get("/portal/q/{kind}")
def portal_kind(request: Request, kind: str, state: str = "held", sender: str = ""):
    return portal_home(request, kind, state, sender)


@router.post("/portal/q/{kind}")
async def portal_bulk(request: Request, kind: str):
    p = need(request, "portal")
    data = await form(request, p)
    with web(request).factory() as session:
        mine = my_addresses(session, p)
    action = data.get("action", "")
    _n, error = await _act(request, p, _ids(data), action, False, recipients=mine)
    if error:
        return render(
            request,
            "message.html",
            p,
            tr("Quarantine", p.language),
            status=409,
            text=tr("Some messages could not be handled now; they stay in the quarantine.", p.language),
            href=f"/portal/q/{kind}",
            link_label=tr("Back", p.language),
        )
    return back(f"/portal/q/{kind}", "released" if action == "release" else "deleted")


@router.get("/portal/q/{kind}/{item_id}")
def portal_item(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    w = web(request)
    with w.factory() as session:
        mine = my_addresses(session, p)
        item = session.get(QuarantineItem, item_id)
        if item is None or item.recipient not in mine or item.kind not in PORTAL_KINDS:
            return back("/portal")
        mv, problem = None, ""
        if item.state == "held":
            try:
                mv = view(qstore.original(session, w.vault(), item_id))
            except (qstore.QuarantineError, OSError, ValueError):
                problem = tr("The message cannot be shown now.", p.language)
    return render(
        request,
        "quarantine_item.html",
        p,
        # the subject of a message that left the quarantine is erased in time (ADR-0025)
        item.subject
        or (tr("(no subject)", p.language) if item.state == "held" else tr("Message", p.language)),
        item=item,
        mv=mv,
        problem=problem,
        can_act=True,
        can_virus=False,
        base=f"/portal/q/{kind}",
        portal=True,
    )


@router.post("/portal/q/{kind}/{item_id}")
async def portal_item_act(request: Request, kind: str, item_id: int):
    p = need(request, "portal")
    data = await form(request, p)
    with web(request).factory() as session:
        mine = my_addresses(session, p)
    action = data.get("action", "")
    _n, error = await _act(request, p, [item_id], action, False, recipients=mine)
    if error:
        return render(
            request,
            "message.html",
            p,
            tr("Quarantine", p.language),
            status=409,
            text=tr(
                "The message could not be handled now. It stays in the quarantine; try again later.",
                p.language,
            ),
            href=f"/portal/q/{kind}/{item_id}",
            link_label=tr("Back", p.language),
        )
    return back(f"/portal/q/{kind}", "released" if action == "release" else "deleted")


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
