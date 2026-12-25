"""The quarantine for other systems (ADR-0042): JSON at /api/v1/quarantine, on the port of the console.

* the key goes in ``Authorization: Bearer``; keys are made in Configuration → API keys;
* a key of the kind "user" must name the mailbox (``user=address``) in every request and sees only what its
  owner sees in the portal; the other system answers for who that user is;
* viruses do not exist here for any key: they are for administrators, in the console;
* files are never given out: the text is plain, of attachments only names, types and sizes.
"""

from __future__ import annotations

import json
import logging
import subprocess
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from gw import apikeys
from gw.db.models import AdAddress, Audit, utcnow
from gw.db.models_console import ApiKey
from gw.db.models_rules import QuarantineItem
from gw.mail.safe_mime import parse
from gw.quarantine import store as qstore
from gw.quarantine.view import view, well_formed
from gw.rules.store import DbDirectory
from gw.settings import SettingsService
from gw.web import auth, mailbox
from gw.web.core import client_ip, web


class _Route(APIRoute):
    """The database does not answer: the other system gets JSON that says to come back, as for all errors."""

    def get_route_handler(self):
        inner = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                return await inner(request)
            except SQLAlchemyError as exc:
                log.warning("api: %s", type(exc).__name__)
                raise ApiError(503, "try_later", "The gateway cannot answer now.", 5) from exc

        return handler


ROOT = "/api/"
router = APIRouter(prefix="/api/v1/quarantine", route_class=_Route)
log = logging.getLogger("mkmg.api")
_large = threading.Semaphore(1)  # a large message is taken apart in memory: one at a time, the rest come back
LARGE = 2 * 1024 * 1024
KINDS = ("spam", "attachment")
PAGE, MAX_PAGE = 50, 200
BAD_KEYS = 20  # a minute from one address: more are not even written down
SHOWN = {"from": "from", "to": "to", "cc": "cc", "reply-to": "reply_to", "date": "date"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, wait: int = 0) -> None:
        self.status, self.code, self.message, self.wait = status, code, message, wait


def answer(_request: Request, exc: ApiError) -> JSONResponse:
    headers = {"Retry-After": str(exc.wait)} if exc.wait else {}
    if exc.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, exc.status, headers)


def wrong_path(_request: Request, exc: HTTPException) -> JSONResponse:
    """An unknown address or method under /api/, in the same words as the rest."""
    code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
    return JSONResponse({"error": {"code": code, "message": str(exc.detail)}}, exc.status_code,
                        dict(exc.headers or {}))


# --- who asks, and for what --------------------------------------------------------------------------------
def _limiter(request: Request) -> apikeys.Limiter:
    return web(request).extra.setdefault("api_limiter", apikeys.Limiter())


def _too_many_bad(request: Request, ip: str) -> None:
    wait = _limiter(request).hit(("bad", ip), BAD_KEYS)
    if wait:
        raise ApiError(429, "too_many_requests", "Too many refused requests.", wait)


def _key(request: Request, session, right: str) -> ApiKey:
    ip = client_ip(request)
    kind, _sep, secret = request.headers.get("authorization", "").partition(" ")
    key = apikeys.find(session, secret.strip()) if kind.lower() == "bearer" and secret.strip() else None
    if key is None:
        _too_many_bad(request, ip)
        auth.note_login(session, "login.api.failed", None, ip, "key", actor="login:API")  # few lines a minute
        session.commit()
        raise ApiError(401, "unauthorized", "The key is missing, wrong, revoked or expired.")
    if not apikeys.works_from(key, ip):
        _too_many_bad(request, ip)
        if not _limiter(request).hit(("noted", key.id, ip), 1):  # a good key in other hands: named
            session.add(Audit(actor="login:API", action="login.api.failed", object=key.name, old_value=None,
                              new_value=json.dumps({"client_ip": ip, "reason": "address"})))
            session.commit()
        raise ApiError(403, "address_not_allowed", "The key does not work from this address.")
    wait = _limiter(request).hit(key.id, SettingsService(session).get("api.requests_per_minute"))
    if wait:
        raise ApiError(429, "too_many_requests", "Too many requests with this key.", wait)
    if not apikeys.touch(session, key, ip):
        raise ApiError(401, "unauthorized", "The key is missing, wrong, revoked or expired.")
    if not getattr(key, f"can_{right}"):
        raise ApiError(403, "not_allowed", "The key is not allowed to do this.")
    return key


def _params(request: Request, *known: str) -> dict[str, str]:
    """A misspelt ``user`` must not turn into the messages of everybody: unknown names are refused."""
    got = request.query_params
    for name in got:
        if name not in known or len(got.getlist(name)) > 1:
            raise ApiError(400, "bad_parameter", f"Unknown or repeated parameter: {name[:40]}")
    return {k: v.strip().replace("\0", "") for k, v in got.items()}


def _box(session, key: ApiKey, params: dict[str, str]) -> mailbox.Box:
    """What the request may touch, as the same object the console and the portal use."""
    user, mine = params.get("user", "").lower(), None
    if "user" in params or key.scope != "all":
        if not user:
            raise ApiError(400, "user_required", "Name the mailbox: user=address.")
        if user.count("@") != 1 or len(user) > 320 or any(c.isspace() for c in user):
            raise ApiError(400, "bad_user", "user is an e-mail address.")
        owner = DbDirectory(session).owner(user)
        same = {user}
        if owner:
            same |= {a.lower() for a in session.scalars(
                select(AdAddress.address).where(AdAddress.owner_dn == owner))}
        # as written in the messages: letters of an address may differ in case
        mine = list(session.scalars(select(QuarantineItem.recipient).distinct().where(
            func.lower(QuarantineItem.recipient).in_(same))))
    return mailbox.Box(KINDS, "", "", (), (), recipients=mine)


def _number(text: str, name: str, low: int, high: int) -> int:
    if not (text.isascii() and text.isdigit() and len(text) < 12 and low <= int(text) <= high):
        raise ApiError(400, "bad_parameter", f"{name}: a number from {low} to {high}.")
    return int(text)


# --- what is said about a message --------------------------------------------------------------------------
def _time(at: datetime | None) -> str | None:
    if at is None:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="seconds")


def _card(item: QuarantineItem) -> dict[str, Any]:
    return {"id": item.id, "message_id": item.gw_id, "state": item.state,
            "received_at": _time(item.created_at), "expires_at": _time(item.expires_at),
            "sender": item.sender or "", "recipient": item.recipient,
            "subject": item.subject or "", "score": None if item.score is None else round(item.score, 1),
            "read": item.owner_seen_at is not None}


def _found(session, box: mailbox.Box, item_id: str) -> QuarantineItem:
    good = item_id.isascii() and item_id.isdigit() and len(item_id) < 11
    item = mailbox.one(session, box, int(item_id)) if good else None
    if item is None:
        raise ApiError(404, "not_found", "There is no such message.")
    return item


# --- the requests -------------------------------------------------------------------------------------------
@router.get("")
def messages(request: Request) -> JSONResponse:
    with web(request).factory() as session:
        key = _key(request, session, "view")
        p = _params(request, "user", "state", "q", "limit", "before")
        state = p.get("state") or "held"
        if state not in (*mailbox.STATES, "any"):
            raise ApiError(400, "bad_parameter", f"state: one of {', '.join(mailbox.STATES)}, any.")
        limit = _number(p.get("limit") or str(PAGE), "limit", 1, MAX_PAGE)
        q = mailbox.matching(_box(session, key, p), {"state": "" if state == "any" else state, "rcpt": "",
                                                     "q": p.get("q", "")})
        if p.get("before"):
            q = q.where(QuarantineItem.id < _number(p["before"], "before", 1, 2**31 - 1))
        rows = list(session.scalars(q.order_by(QuarantineItem.id.desc()).limit(limit + 1)))
        more = len(rows) > limit
        return JSONResponse({"messages": [_card(i) for i in rows[:limit]],
                             "next": rows[limit - 1].id if more else None})


def _parts(request: Request, path: Path, gw_id: str) -> dict[str, Any]:
    """The text and the names of the files. The database is not held meanwhile."""
    size = path.stat().st_size
    if size > LARGE and not _large.acquire(blocking=False):
        raise ApiError(503, "busy", "Another large message is being read.", 2)
    try:
        mv = view(parse(web(request).vault().read(path, gw_id)))
    finally:
        if size > LARGE:
            _large.release()
    return {"headers": {SHOWN[k.lower()]: v for k, v in reversed(mv.headers) if k.lower() in SHOWN},
            "text": mv.text, "text_cut": mv.truncated,
            "attachments": [{"name": n, "type": well_formed(t), "size": s} for n, t, s in mv.attachments]}


@router.get("/{item_id}")
def message(request: Request, item_id: str) -> JSONResponse:
    body: dict[str, Any] = {"headers": {}, "text": None, "text_cut": False, "attachments": []}
    with web(request).factory() as session:
        key = _key(request, session, "view")
        item = _found(session, _box(session, key, _params(request, "user")), item_id)
        number, held, path, gw_id = item.id, item.state == "held", Path(item.path), item.gw_id
        owner, everything = key.scope == "user", key.scope == "all"
    problem: Exception | None = None
    if held:
        try:
            body = _parts(request, path, gw_id)
        except ApiError:
            raise
        except Exception as exc:  # noqa: BLE001 — anything can come out of a broken message
            problem = exc
    with web(request).factory() as session:
        item = session.get(QuarantineItem, number)
        if item is None:
            raise ApiError(404, "not_found", "There is no such message.")
        if item.state != "held":  # handled while it was read
            body = {"headers": {}, "text": None, "text_cut": False, "attachments": []}
        elif problem is not None:
            raise ApiError(503, "unreadable", "The message cannot be shown now.") from problem
        elif item.seen_at is None or owner and item.owner_seen_at is None:
            item.seen_at = item.seen_at or utcnow()
            if owner:  # shown to the person it is for: no letter names it any more (ADR-0040)
                item.owner_seen_at = item.owner_seen_at or utcnow()
            session.commit()
        if everything:
            body["rules"] = mailbox.caught_by(session, item)
        return JSONResponse(_card(item) | body)


@router.post("/{item_id}/release")
def release(request: Request, item_id: str) -> JSONResponse:
    return _act(request, item_id, "release")


@router.post("/{item_id}/delete")
def delete(request: Request, item_id: str) -> JSONResponse:
    return _act(request, item_id, "delete")


def _act(request: Request, item_id: str, what: str) -> JSONResponse:
    w = web(request)
    with w.factory() as session:
        key = _key(request, session, what)
        item = _found(session, _box(session, key, _params(request, "user")), item_id)
        actor = f"api:{key.name}"
        try:
            if what == "release":
                qstore.release(session, w.vault(), item.id, actor, sendmail=w.sendmail,
                               run=w.extra.get("sendmail_run") or subprocess.run)
            else:
                qstore.delete(session, item.id, actor)
        except (qstore.QuarantineError, OSError, subprocess.SubprocessError) as exc:
            session.rollback()
            session.refresh(item)
            if item.state != "held":
                raise ApiError(409, "already_handled", f"The message is already {item.state}.") from exc
            raise ApiError(503, "not_done", "Not done now; the message stays in the quarantine.") from exc
        return JSONResponse(_card(item))
