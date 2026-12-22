"""Administration → Console (ADR-0030): a terminal of the server in its own window.

The rights of the console give no access to the system: the window shows ``/bin/login``. Off by default. A
WebSocket is accepted only with the session cookie, an Origin of this very site and a one-time ticket.
Typed text is never logged: it may hold passwords.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import time
from collections import deque
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from gw import terminal
from gw.i18n import N_, tr
from gw.rules.store import _audit
from gw.settings import SettingsService
from gw.web import auth
from gw.web.core import COOKIE, actor, form, need, render, web

router = APIRouter()
SOCKET = "/run/mkmg-terminal.sock"
TICKET_SECONDS = 30
MAX_WINDOWS = 2
MAX_OPENINGS = 6  # a minute: each window gives a few password attempts
CHECK_EVERY = 5  # seconds between looks at the session and the setting
DB_PATIENCE = 60  # seconds without the database (say, restarted from this very window) before closing
# page policy: xterm.js sets its styles from the script; scripts stay our own files only
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; "
       "form-action 'self'; frame-ancestors 'none'")
REASONS = {
    "idle": N_("Closed: nothing was typed for too long."),
    "signout": N_("Closed: the console session has ended."),
    "off": N_("Closed: the server console was turned off."),
    "window": N_("The window was closed."),
    "ended": N_("The session has ended."),
    "busy": N_("Two windows are open already."),
    "often": N_("Too many windows in a minute. Wait a little."),
    "service": N_("The terminal service does not answer (mkmg-terminal.socket)."),
    "ticket": N_("The window waited too long. Open it again."),
}


class Terminals:
    """Tickets and open windows of this console process."""

    def __init__(self) -> None:
        self.tickets: dict[str, tuple[float, str]] = {}
        self.open = 0
        self.starts: deque[float] = deque()

    def ticket(self, session_key: str) -> str:
        now = time.monotonic()
        self.tickets = {t: v for t, v in self.tickets.items() if v[0] > now}
        value = secrets.token_urlsafe(32)
        self.tickets[value] = (now + TICKET_SECONDS, session_key)
        return value

    def redeem(self, value: str, session_key: str) -> bool:
        until, key = self.tickets.pop(value, (0.0, ""))
        return until > time.monotonic() and secrets.compare_digest(key, session_key)

    def refuse(self) -> str:
        """Why no window may be opened now ("" when it may, and it is counted)."""
        now = time.monotonic()
        while self.starts and self.starts[0] < now - 60:
            self.starts.popleft()
        if self.open >= MAX_WINDOWS:
            return "busy"
        if len(self.starts) >= MAX_OPENINGS:
            return "often"
        self.starts.append(now)
        self.open += 1
        return ""


def _state(app) -> Terminals:
    if not hasattr(app.state, "terminals"):
        app.state.terminals = Terminals()
    return app.state.terminals


def _on(request: Request) -> bool:
    with web(request).factory() as session:
        return SettingsService(session).get("terminal.enabled") == "on"


@router.get("/admin/terminal")
def terminal_page(request: Request):
    p = need(request, "terminal")
    if not _on(request):
        return render(request, "message.html", p, tr("Console", p.language), status=403,
                      text=tr("The server console is off: Configuration → Options.", p.language))
    resp = render(request, "terminal.html", p, tr("Console", p.language),
                  reasons={k: tr(v, p.language) for k, v in REASONS.items()})
    resp.headers["Content-Security-Policy"] = CSP
    return resp


@router.post("/admin/terminal/ticket")
async def terminal_ticket(request: Request):
    p = need(request, "terminal")
    await form(request, p)
    if not await run_in_threadpool(_on, request):
        return JSONResponse({"error": "off"}, status_code=403)
    return JSONResponse({"ticket": _state(request.app).ticket(auth.session_key(request.cookies.get(COOKIE)))})


def _same_origin(ws: WebSocket) -> bool:
    origin = urlsplit(ws.headers.get("origin", ""))
    return bool(origin.netloc) and origin.netloc.lower() == ws.headers.get("host", "").lower() \
        and origin.scheme == {"wss": "https", "ws": "http"}.get(ws.url.scheme)


async def _connect(w) -> tuple[Any, Any]:
    opener = w.extra.get("terminal_connect")
    if opener is not None:
        return await opener()
    return await asyncio.open_unix_connection(SOCKET)


def _look(w, token: str | None, typed: bool) -> tuple[Any, str, int]:
    """(principal, reason to close or "", idle limit in seconds). Only typing keeps the session alive."""
    with w.factory() as session:
        svc = SettingsService(session)
        p = auth.find_session(session, token, touch=typed)
        if p is None or p.kind != "console" or not p.can("terminal"):
            return None, "signout", 0
        return p, "" if svc.get("terminal.enabled") == "on" else "off", svc.get("terminal.idle_minutes") * 60


def _record(w, who: str, action: str, host: str, new: Any = None) -> None:
    with w.factory() as session:
        _audit(session, who, action, host, None, new)
        session.commit()


async def _closed(w, who: str, host: str, new: dict[str, Any]) -> None:
    """The line about the end is written even when the database is away for a while."""
    for left in range(6, -1, -1):
        try:
            return await run_in_threadpool(_record, w, who, "terminal.close", host, new)
        except SQLAlchemyError:
            if not left:
                raise
            await asyncio.sleep(w.extra.get("terminal_check", CHECK_EVERY))


async def _first(ws: WebSocket) -> dict[str, Any]:
    """The opening message: the ticket and the size of the window."""
    try:
        got = json.loads(await asyncio.wait_for(ws.receive_text(), 10))
        terminal.size(got["rows"], got["cols"])
        return {"ticket": str(got["ticket"]), "rows": got["rows"], "cols": got["cols"]}
    except (TimeoutError, ValueError, KeyError, TypeError):
        return {}


@router.websocket("/admin/terminal/ws")
async def terminal_ws(ws: WebSocket):
    w, token, state = ws.app.state.web, ws.cookies.get(COOKIE), _state(ws.app)
    p, reason, _idle = await run_in_threadpool(_look, w, token, False)
    if not _same_origin(ws) or p is None or reason:
        await ws.close(1008)  # before accept: the browser sees 403
        return
    await ws.accept()
    host = ws.client.host if ws.client else ""
    try:
        first = await _first(ws)
    except WebSocketDisconnect:
        return
    if not first or not state.redeem(first["ticket"], auth.session_key(token)):
        await _finish(ws, "ticket")
        return
    reason = state.refuse()
    if reason:
        await _finish(ws, reason)
        return
    started = time.monotonic()
    writer = None
    try:
        try:
            reader, writer = await asyncio.wait_for(_connect(w), 10)
            head = {"host": host if _is_ip(host) else "127.0.0.1", "rows": first["rows"],
                    "cols": first["cols"]}
            writer.write(json.dumps(head).encode("ascii") + b"\n")
            await writer.drain()
        except (OSError, TimeoutError):
            reason = "service"
            await _finish(ws, reason)
            return
        await run_in_threadpool(_record, w, actor(p), "terminal.open", host)
        try:
            reason = await _run(ws, w, token, reader, writer)
        finally:
            minutes = round((time.monotonic() - started) / 60, 1)
            await asyncio.shield(_closed(w, actor(p), host,
                                         {"reason": reason or "window", "minutes": minutes}))
        await _finish(ws, reason)
    finally:
        state.open -= 1
        if writer is not None:
            writer.close()


def _is_ip(host: str) -> bool:
    try:
        terminal.header(json.dumps({"host": host, "rows": 1, "cols": 1}).encode())
        return True
    except terminal.Bad:
        return False


async def _finish(ws: WebSocket, reason: str) -> None:
    with contextlib.suppress(RuntimeError, WebSocketDisconnect):
        await ws.close(4000, reason)


async def _run(ws: WebSocket, w, token: str | None, reader, writer) -> str:
    """Carry both directions until one side ends; the reason ("window": the user closed it)."""
    last = {"typed": time.monotonic(), "seen": False}

    async def from_browser() -> str:
        while True:
            try:
                got = json.loads(await ws.receive_text())
                if "d" in got:
                    data = str(got["d"]).encode("utf-8", "replace")
                    last["typed"], last["seen"] = time.monotonic(), True
                    for i in range(0, len(data), terminal.MAX_FRAME):
                        writer.write(terminal.frame(b"d", data[i:i + terminal.MAX_FRAME]))
                else:
                    rows, cols = terminal.size(got["r"][0], got["r"][1])
                    writer.write(terminal.frame(b"r", f"{rows},{cols}".encode()))
                await writer.drain()
            except WebSocketDisconnect:
                return "window"
            except OSError:
                return "ended"
            except (ValueError, KeyError, TypeError, IndexError):
                continue  # not a message of our page

    async def to_browser() -> str:
        while True:
            try:
                data = await reader.read(16384)
            except OSError:
                data = b""
            if not data:
                return "ended"
            try:
                await ws.send_bytes(data)
            except (RuntimeError, WebSocketDisconnect):
                return "window"

    async def guard() -> str:
        answered = time.monotonic()
        while True:
            await asyncio.sleep(w.extra.get("terminal_check", CHECK_EVERY))
            typed, last["seen"] = last["seen"], False
            try:
                _p, reason, idle = await run_in_threadpool(_look, w, token, typed)
            except SQLAlchemyError:
                last["seen"] = last["seen"] or typed
                if time.monotonic() - answered > w.extra.get("terminal_patience", DB_PATIENCE):
                    return "signout"
                continue
            answered = time.monotonic()
            if reason:
                return reason
            if time.monotonic() - last["typed"] > idle:
                return "idle"

    tasks = [asyncio.create_task(t()) for t in (from_browser, to_browser, guard)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        return next(t.result() for t in tasks if t in done)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
