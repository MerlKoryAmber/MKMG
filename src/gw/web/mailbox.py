"""The quarantine as a mailbox (ADR-0036): messages on the left, the chosen one on the right, the buttons of
the other gateway over it. One code for the console and for the portal of a mailbox owner; ``Box`` says what is allowed.

The message itself is an answer of its own for a sandboxed frame. The page works without the script too: a
row is a link to the same page with that message open.
"""

from __future__ import annotations

import html
import subprocess
import threading
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, or_, select

from gw.db.models import Verdict, utcnow
from gw.db.models_rules import ActionLog, QuarantineItem, RuleHit
from gw.i18n import tr
from gw.mail.safe_mime import parse
from gw.mail.subject import clean
from gw.quarantine import preview, show
from gw.quarantine import store as qstore
from gw.quarantine.view import attachment, view
from gw.rules import userlists
from gw.settings import SettingsService
from gw.web import labels
from gw.web.core import actor, back, render, web

LIMIT = 1000
_large = threading.Lock()


def one_at_a_time(item: QuarantineItem):
    """Taking a message apart needs up to ten times its size: large ones wait for each other."""
    try:
        large = Path(item.path).stat().st_size > 2 * 1024 * 1024
    except OSError:
        large = False  # reading it says what is wrong
    return _large if large else nullcontext()


STATES = ("held", "released", "deleted", "expired")
# button → (what happens to the message, the personal list its sender goes to)
ACTIONS = {"release": ("release", None), "delete": ("delete", None),
           "release_welcome": ("release", "welcome"), "delete_block": ("delete", "block")}
DONE = {"release": "released", "delete": "deleted", "release_welcome": "released_welcome",
        "delete_block": "deleted_blocked"}
FRAME = ("sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:{more}; form-action 'none'; "
         "base-uri 'none'; frame-ancestors 'self'")
FRAME_STYLE = """body{margin:14px 16px;font:14px/1.45 "Segoe UI",Roboto,Arial,sans-serif;color:#222;
background:#fff;overflow-wrap:anywhere}a{color:#0b57a4;text-decoration:underline;cursor:help}img{max-width:100%}
pre.plain{white-space:pre-wrap;font:inherit;margin:0}@media(max-width:620px){table{max-width:100%!important;width:auto!important}
img{max-width:100%!important;height:auto!important}}pre.source{white-space:pre-wrap;
font:12px/1.5 Consolas,monospace;margin:0}.note{color:#666;font-weight:normal}
p.para{white-space:pre-wrap;margin:0 0 8px}
h3{font-size:14px;margin:16px 0 6px}img.page{display:block;border:1px solid #ddd}
.wide{overflow-x:auto;margin:0 0 12px}
table.sheet{border-collapse:collapse;font-size:13px}table.sheet td{border:1px solid #d5d5d5;padding:3px 8px;
vertical-align:top;white-space:pre-wrap;max-width:420px}table.sheet td:empty{min-width:20px}"""


@dataclass(frozen=True)
class Box:
    kinds: tuple[str, ...]  # spam and attachments together, or viruses
    base: str  # address of the list
    title: str
    folders: tuple[tuple[str, str, bool], ...]  # (address, name, chosen)
    lists: tuple[tuple[str, str], ...]  # the personal lists: (address, name)
    recipients: list[str] | None = None  # the portal: only these mailboxes
    can_act: bool = True
    can_virus: bool = False
    can_list: bool = True  # put a sender on the personal list of the recipient

    @property
    def kind(self) -> str:
        return self.kinds[0] if len(self.kinds) == 1 else ""

    @property
    def portal(self) -> bool:
        return self.recipients is not None


# --- which messages ----------------------------------------------------------------------------------------
def filters(request: Request) -> dict[str, str]:
    got = request.query_params
    state = got.get("state", "held")
    return {"state": state if state in STATES else "", "rcpt": got.get("rcpt", "").strip(),
            "q": got.get("q", "").strip()}


def query_string(f: dict[str, str]) -> str:
    kept = {k: v for k, v in f.items() if (v != "held" if k == "state" else v)}
    return "?" + urlencode(kept) if kept else ""


def matching(box: Box, f: dict[str, str]):
    """The messages of this box that fit the filter, in no order."""
    q = select(QuarantineItem).where(QuarantineItem.kind.in_(box.kinds))
    if f["state"]:
        q = q.where(QuarantineItem.state == f["state"])
    if box.recipients is not None:
        q = q.where(QuarantineItem.recipient.in_(box.recipients))
    elif f["rcpt"]:
        q = q.where(func.lower(QuarantineItem.recipient).contains(f["rcpt"].lower(), autoescape=True))
    if f["q"]:
        text = clean(f["q"]).lower()
        q = q.where(or_(func.lower(QuarantineItem.sender).contains(text, autoescape=True),
                        func.lower(QuarantineItem.subject).contains(text, autoescape=True)))
    return q


def _query(box: Box, f: dict[str, str]):
    return matching(box, f).order_by(QuarantineItem.created_at.desc(), QuarantineItem.id.desc()).limit(LIMIT)


def one(session, box: Box, item_id: int) -> QuarantineItem | None:
    item = session.get(QuarantineItem, item_id) if item_id < 2**31 else None
    if item is None or item.kind not in box.kinds:
        return None
    return item if box.recipients is None or item.recipient in box.recipients else None


def _by_day(items: list[QuarantineItem], tz: ZoneInfo, lang: str) -> list[tuple[str, list]]:
    today = datetime.now(tz).date()
    names = {today: tr("Today", lang), today - timedelta(days=1): tr("Yesterday", lang)}
    out: dict[date, list] = {}
    for i in items:
        at = i.created_at if i.created_at.tzinfo else i.created_at.replace(tzinfo=UTC)
        local = at.astimezone(tz)
        out.setdefault(local.date(), []).append((i, f"{local:%H:%M}"))
    fmt = "%d.%m.%Y" if lang == "ru" else "%Y-%m-%d"
    return [(names.get(day) or day.strftime(fmt), rows) for day, rows in out.items()]


# --- the page ----------------------------------------------------------------------------------------------
def page(request: Request, p, box: Box, item_id: int | None = None, error: str = "", status: int = 200):
    f, part = filters(request), request.query_params.get("part") == "1"
    ctx: dict[str, Any] = {"item": None}
    with web(request).factory() as session:
        s = SettingsService(session)
        if item_id is not None:
            item = one(session, box, item_id)
            if item is None:
                return back(box.base + query_string(f))
            ctx = _opened(request, session, s, p, box, item)
        tz = ZoneInfo(s.get("rules.timezone"))
        groups = [] if part else _by_day(list(session.scalars(_query(box, f))), tz, p.language)
    return render(request, "quarantine_pane.html" if part else "quarantine.html", p, box.title,
                  status=status, box=box, f=f, qs=query_string(f), groups=groups, error=error,
                  total=sum(len(rows) for _d, rows in groups), limit=LIMIT, states=STATES, part=part, **ctx)


def _opened(request: Request, session, s: SettingsService, p, box: Box,
            item: QuarantineItem) -> dict[str, Any]:
    mv, problem, remote = None, "", False
    if item.state == "held":
        try:
            with one_at_a_time(item):
                msg = parse(qstore.original(session, web(request).vault(), item.id))
                mv = view(msg)
                remote = (item.kind != "virus" and s.get("quarantine.view_images") == "on"
                          and show.wants_remote(msg))
                del msg
        except Exception as exc:  # noqa: BLE001 — a broken message must not take the buttons away
            problem = (labels.error(exc, p.language)
                       if isinstance(exc, qstore.QuarantineError) and not box.portal
                       else tr("The message cannot be shown now.", p.language))
        read = box.portal and mv is not None and item.owner_seen_at is None  # shown to its owner, not failed
        if (item.seen_at is None or read) and box.can_act:
            item.seen_at = item.seen_at or utcnow()
            if read:
                item.owner_seen_at = utcnow()
            session.commit()
    how, n = request.query_params.get("view"), request.query_params.get("file", "")
    kinds = mv.kinds if mv and _may_preview(session, s, box, item) else ()
    n = _number(n)
    file = n if 0 <= n < len(kinds) and kinds[n] else None
    return {"kinds": kinds, "file": file,
            "item": item, "mv": mv, "problem": problem, "remote": remote,
            "how": how if how in ("source", "images") and file is None else "",
            "listable": box.can_list and userlists.is_address(item.sender),
            "headers": {k.lower(): v for k, v in reversed(mv.headers)} if mv else {},
            **({} if box.portal else _history(session, item))}


def _may_preview(session, s: SettingsService, box: Box, item: QuarantineItem) -> bool:
    """Attachments are shown to a user when the setting says so, and never when a virus was found."""
    if item.kind == "virus" or box.portal and s.get("quarantine.preview_users") != "on":
        return False
    found = session.scalars(select(Verdict.id).where(
        Verdict.gw_id == item.gw_id, Verdict.source == "antivirus", Verdict.result == "virus")).first()
    return found is None


def caught_by(session, item: QuarantineItem) -> list[str]:
    """Names of the rules that put this message here."""
    # an original without its attachments is there by another action than a message held as a whole
    others = session.scalar(select(func.count()).select_from(QuarantineItem).where(
        QuarantineItem.gw_id == item.gw_id, QuarantineItem.recipient == item.recipient,
        QuarantineItem.kind != item.kind))
    causes = (("quarantine",) if item.kind == "spam"
              else ("remove_attachments",) if others else ("quarantine", "remove_attachments"))
    return list(dict.fromkeys(session.scalars(select(RuleHit.rule_name).where(
        RuleHit.gw_id == item.gw_id, RuleHit.recipient == item.recipient,
        RuleHit.action.in_(causes)).order_by(RuleHit.id))))


def _history(session, item: QuarantineItem) -> dict[str, Any]:
    """Why the message is here and who did what to it: for the console only."""
    mine = (ActionLog.gw_id == item.gw_id, ActionLog.recipient == item.recipient)
    acts = [a for a in session.scalars(select(ActionLog).where(*mine).order_by(ActionLog.id))
            if f"{a.detail};".startswith(f"{item.kind}; item {item.id};")]
    virus = session.scalars(select(Verdict.detail).where(
        Verdict.gw_id == item.gw_id, Verdict.source == "antivirus", Verdict.result == "virus")).first()
    return {"acts": acts, "caught": caught_by(session, item), "virus": virus}


# --- the message itself ------------------------------------------------------------------------------------
def frame(request: Request, p, box: Box, item_id: int) -> HTMLResponse:
    """The text of a message, its source or an attachment, for the sandboxed frame of the page."""
    how, more, n = request.query_params.get("view", ""), "", request.query_params.get("file", "")
    if n:
        return _file_frame(request, p, box, item_id, _number(n))
    note, status = "", 200
    with web(request).factory() as session:
        item = one(session, box, item_id)
        images = how == "images" and SettingsService(session).get("quarantine.view_images") == "on"
        try:
            if item is None:
                raise ValueError(item_id)
            virus = item.kind == "virus"
            with one_at_a_time(item):
                raw = qstore.original(session, web(request).vault(), item_id)
                if how == "source":
                    text, cut = show.source(raw, headers_only=virus)
                    inner = f'<pre class="source">{html.escape(text)}</pre>'
                else:
                    inner, cut = show.body(raw, remote=images, formatted=not virus)
                    more = " http: https:" if images and not virus else ""
                del raw
            note = tr("The text is cut off here.", p.language) if cut else ""
        except Exception:  # noqa: BLE001 — anything can come out of a broken message
            inner, note, status = "", tr("The message cannot be shown now.", p.language), 404
    tail = f'<p class="note">{html.escape(note)}</p>' if note else ""
    return _framed(inner + tail, status, more)


def _number(n: str) -> int:
    return int(n) if n.isdecimal() and len(n) < 6 else -1


def _file_frame(request: Request, p, box: Box, item_id: int, n: int) -> HTMLResponse:
    try:
        with preview.turn():
            return _file(request, p, box, item_id, n)
    except preview.Busy:
        return _framed(preview.busy(p.language), 503)


def _file(request: Request, p, box: Box, item_id: int, n: int) -> HTMLResponse:
    with web(request).factory() as session:
        s, found = SettingsService(session), None
        item = one(session, box, item_id)
        try:
            if item is not None and _may_preview(session, s, box, item):
                with one_at_a_time(item):
                    found = attachment(parse(qstore.original(session, web(request).vault(), item_id)), n)
        except Exception:  # noqa: BLE001 — anything can come out of a broken message
            found = None
        limit = s.get("quarantine.preview_max_mb")
    if found is None:
        return _framed(f'<p class="note">{html.escape(tr("This file is not shown.", p.language))}</p>', 404)
    # the database is free again: opening a file may take a while
    return _framed(preview.page(*found, p.language, limit, web(request).extra.get("preview_ask")))


def _framed(inner: str, status: int = 200, more: str = "") -> HTMLResponse:
    return HTMLResponse(
        f'<!DOCTYPE html><html><head><meta charset="utf-8"><style>{FRAME_STYLE}</style></head>'
        f"<body>{inner}</body></html>", status,
        {"Content-Security-Policy": FRAME.format(more=more), "X-Frame-Options": "SAMEORIGIN",
         "Referrer-Policy": "no-referrer"})


# --- the buttons ------------------------------------------------------------------------------------------
def chosen(data) -> list[int]:
    raw = data.get("ids[]", [])
    raw = [raw] if isinstance(raw, str) else list(raw)
    return [int(x) for x in raw if str(x).isdigit() and len(str(x)) < 10]


def act(request: Request, p, box: Box, ids: list[int], data: dict[str, Any]):
    """Do what the pressed button says and answer with the page to show next."""
    f, action = filters(request), str(data.get("action", ""))
    qs, single = query_string(f), len(ids) == 1 and "ids[]" not in data
    after = None
    if single and data.get("go") == "next" and action in ACTIONS:
        after = _next(request, box, f, ids[0])
    error, done, listed = _do(request, p, box, ids, action, data.get("virus_confirmed") == "1")
    if error:
        return page(request, p, box, ids[0] if single else None, error, 409)
    if ACTIONS.get(action, ("", None))[1] and not listed:
        action = ACTIONS[action][0]  # say only what was done: the message has no sender to put on a list
    return back(box.base + (f"/{after}" if after else "") + qs, DONE.get(action) if done else None)


def _next(request: Request, box: Box, f: dict[str, str], item_id: int) -> int | None:
    """The message to open after this one is handled: the one below it, else the one above."""
    with web(request).factory() as session:
        ids = [i.id for i in session.scalars(_query(box, f))]
    if item_id not in ids:
        return None
    at = ids.index(item_id)
    return next(iter(ids[at + 1:at + 2] or ids[max(0, at - 1):at]), None)


def _do(request: Request, p, box: Box, ids: list[int], action: str, virus_ok: bool) -> tuple[str, int, int]:
    """(what went wrong, messages handled, senders put on a list)."""
    w, error, done, listed = web(request), "", 0, 0
    if action not in ACTIONS:
        return "", 0, 0
    with w.factory() as session:
        for item_id in ids:
            item = one(session, box, item_id)
            if item is None:
                continue
            what, to_list = ACTIONS[action]
            try:
                if what == "release":
                    qstore.release(session, w.vault(), item_id, actor(p), sendmail=w.sendmail,
                                   allow_virus=virus_ok and box.can_virus,
                                   run=w.extra.get("sendmail_run") or subprocess.run)
                else:
                    qstore.delete(session, item_id, actor(p))
                done += 1
                if to_list and box.can_list and userlists.is_address(item.sender):
                    userlists.add(session, _owner(session, p, box, item), to_list, item.sender, actor(p))
                    listed += 1
            except (qstore.QuarantineError, userlists.ListError, OSError, subprocess.SubprocessError) as exc:
                session.rollback()
                session.refresh(item)
                error = error or (tr("This message was already handled.", p.language)
                                  if isinstance(exc, qstore.QuarantineError) and item.state != "held"
                                  else _why(exc, box, p.language))
    return error, done, listed


def _why(exc: Exception, box: Box, lang: str) -> str:
    if box.portal or not isinstance(exc, qstore.QuarantineError | userlists.ListError):
        return tr("Some messages could not be handled now; they stay in the quarantine.", lang)
    return labels.error(exc, lang)


def _owner(session, p, box: Box, item: QuarantineItem) -> str:
    """Whose list: the owner of the mailbox in AD, else the address."""
    if box.portal:
        return p.owner_dn or p.name
    from gw.rules.store import DbDirectory

    return DbDirectory(session).owner(item.recipient.lower()) or item.recipient
