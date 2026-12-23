"""Sign-in to the quarantine portal by a link from a letter, and the letter with a link on request (ADR-0035).

GET of a link signs nobody in: its page sends the form by itself, so a scanner that only opens links makes
no session, and the strict cookie works after a click in a mail client on another site. The browser keeps
that cookie back on such a GET, so whether a console sign-in would be lost is decided in the POST.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse
from starlette.background import BackgroundTask

from gw.i18n import LANGUAGES, tr
from gw.mail import ad
from gw.quarantine import links, report
from gw.settings import SettingsService
from gw.web import auth
from gw.web.core import client_ip, principal, render, web
from gw.web.pages_session import _set_cookie, portal_login_view

log = logging.getLogger("mkmg.links")
router = APIRouter()
OPEN = "/quarantine/open"
OWN_PAGE = ("same-origin", "none")  # Sec-Fetch-Site; a browser without the header is let through
AGAIN = 3600  # seconds between two letters to one address
BURST, BURST_SECONDS = 20, 60  # letters of all addresses together


class _Letters:
    """When a letter was last sent to an address (in memory, one console process). Only addresses of known
    mailboxes get here, so the table is as small as their number."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sent: dict[str, float] = {}

    def take(self, address: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._sent = {a: t for a, t in self._sent.items() if now - t < AGAIN}
            if address in self._sent or sum(now - t < BURST_SECONDS for t in self._sent.values()) >= BURST:
                return False
            self._sent[address] = now
            return True

    def forget(self, address: str) -> None:
        with self._lock:
            self._sent.pop(address, None)


LETTERS = _Letters()


def _lang(request: Request, s: SettingsService) -> str:
    chosen = request.cookies.get("mkmg_lang")
    return chosen if chosen in LANGUAGES else s.get("notify.language")


def _address(request: Request, token: str) -> tuple[str | None, str]:
    w = web(request)
    with w.factory() as session:
        s = SettingsService(session)
        key = links.signing_key(w.vault().key, s)
        address = links.check_mailbox_token(key, token) if links.enabled(s) else None
        if address is not None and not links.ours(session, s, address):
            address = None
        return address, _lang(request, s)


def _gone(request: Request, lang: str):
    request.state.principal = None
    return render(request, "link_open.html", None, tr("Quarantine of your mailbox", lang), status=404,
                  lang=lang, address="", auto=False)


@router.get(OPEN + "/{token}")
def open_page(request: Request, token: str):
    address, lang = _address(request, token)
    if address is None:
        return _gone(request, lang)
    console = _in_console(request)
    return _ask(request, token, address, lang, auto=not console, console=console)


def _in_console(request: Request) -> bool:
    cur = principal(request)
    return cur is not None and cur.kind == "console"


def _ask(request: Request, token: str, address: str, lang: str, auto: bool, console: bool):
    request.state.principal = None
    return render(request, "link_open.html", None, tr("Quarantine of your mailbox", lang), lang=lang,
                  address=address, auto=auto, console=console, action=f"{OPEN}/{token}")


@router.post(OPEN + "/{token}")
def open_mailbox(request: Request, token: str, replace: str = Form("")):
    address, lang = _address(request, token)
    if address is None:
        return _gone(request, lang)
    # an administrator would lose the sign-in to the console, and a form on another site could put a visitor
    # into a mailbox of its choice: both only by an own click on our page
    console = _in_console(request)
    if (console and replace != "1") or request.headers.get("sec-fetch-site", "none") not in OWN_PAGE:
        return _ask(request, token, address, lang, auto=False, console=console)
    with web(request).factory() as session:
        auth.note_login(session, "login.link", address.lower(), client_ip(request))
        cookie = auth.new_session(session, "portal", address.lower(), "user", lang)
    resp = RedirectResponse("/portal", status_code=303)
    _set_cookie(resp, request, cookie, lang)
    return resp


@router.post("/portal/link")
async def ask_link(request: Request):
    """The answer is the same for every address and comes before the letter is made: it tells nothing."""
    data = await request.form()
    address = str(data.get("address", "")).strip().lower()[:320]
    w = web(request)
    with w.factory() as session:
        s = SettingsService(session)
        on = can_ask(s)
        lang = _lang(request, s)
    if not on:
        return RedirectResponse("/portal/login", status_code=303)
    resp = portal_login_view(request, lang, asked=True)
    resp.background = BackgroundTask(send_link, w, address)
    return resp


def can_ask(s: SettingsService) -> bool:
    return (s.get("quarantine.link_request") == "on" and links.enabled(s)
            and bool(s.get("quarantine.public_url")))


def send_link(w, address: str) -> None:
    try:
        with w.factory() as session:
            s = SettingsService(session)
            if not (ad.known(session, address) and links.ours(session, s, address)):
                return
            if not LETTERS.take(address):
                return
            body = report.compose_link(address, s, w.vault().key)
            if not report.send(s, address, body, w.sendmail, w.extra.get("sendmail_run") or subprocess.run):
                LETTERS.forget(address)
                log.error("the letter with a link was not handed over to the mail service")
    except Exception as exc:  # noqa: BLE001 - nobody waits for the answer; the reason goes to the journal
        LETTERS.forget(address)
        log.error("the letter with a link was not sent: %s", type(exc).__name__)
