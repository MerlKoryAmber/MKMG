"""Sign-in and sign-out: console accounts and the quarantine portal (AD password, ADR-0013 п. 5–6)."""

from __future__ import annotations

import secrets
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from gw.db.models_console import ConsoleUser
from gw.i18n import LANGUAGES, tr
from gw.mail import ad
from gw.settings import SettingsService
from gw.web import auth, nav, pages_second
from gw.web.core import (
    COOKIE,
    StaleForm,
    actor,
    back,
    client_ip,
    form,
    need,
    own_page,
    principal,
    render,
    web,
)


class _Throttle:
    """Failed portal sign-ins per name (in memory, one console process): the console's limits apply."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fails: dict[str, tuple[int, float]] = {}

    def locked(self, name: str) -> bool:
        with self._lock:
            _n, until = self._fails.get(name.strip().lower(), (0, 0.0))
            return until > time.monotonic()

    def record(self, name: str, ok: bool, max_failures: int, minutes: int) -> None:
        key = name.strip().lower()
        with self._lock:
            if ok:
                self._fails.pop(key, None)
                return
            n, _until = self._fails.get(key, (0, 0.0))
            n += 1
            self._fails[key] = (0, time.monotonic() + minutes * 60) if n >= max_failures else (n, 0.0)
            if len(self._fails) > LIMIT:  # bounded memory under a spray of names: never drop a running lock
                now = time.monotonic()
                for k in [k for k, (_n, until) in self._fails.items() if until <= now]:
                    if len(self._fails) <= LIMIT // 2:
                        break
                    del self._fails[k]


LIMIT = 10000
PORTAL_THROTTLE = _Throttle()
router = APIRouter()


def _safe_next(value: str, default: str) -> str:
    # only paths of this site (no //host, no scheme)
    return value if value.startswith("/") and not value.startswith("//") and "\\" not in value else default


def _set_cookie(resp, request: Request, token: str, lang: str) -> None:
    secure = web(request).secure_cookies
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure, path="/")
    resp.set_cookie("mkmg_lang", lang, samesite="strict", secure=secure, path="/", max_age=365 * 86400)


@router.get("/")
def root(request: Request):
    p = principal(request)
    if p is None:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/portal" if p.kind == "portal" else nav.first_page(p.can), status_code=303)


@router.get("/login")
def login_page(request: Request, next: str = "", out: str = ""):
    from gw.web.core import _lang_of

    lang = _lang_of(request, web(request))
    if web(request).extra.get("dev_passwordless") and not out:
        cur = principal(request)
        if cur is not None and cur.kind == "console":  # already in: no new session, no new audit line
            return RedirectResponse(_safe_next(next, "") or nav.first_page(cur.can), status_code=303)
        # lab mode: no sign-in page at all — straight in as the first enabled administrator
        users = _dev_users(request)
        admin = [u for u in users if u["role"] == "admin"]
        if admin:
            return _dev_sign_in(request, admin[0]["name"], lang, _safe_next(next, "") if next else "")
    return console_page(request, lang, next)


def console_page(request: Request, lang: str, next: str = "", name: str = "", error: str = "",
                 status: int = 200):
    request.state.principal = None
    return render(
        request,
        "login.html",
        None,
        tr("Sign in to the console", lang),
        status=status,
        lang=lang,
        action="/login",
        next=next,
        name=name,
        error=error,
        dev_users=_dev_users(request),
        label_name=tr("User name", lang),
        other_href="/portal/login",
        other_label=tr("Mailbox owner? Open your quarantine", lang),
    )


@router.post("/login")
async def login(request: Request):
    if not own_page(request):  # a page elsewhere must not sign a visitor in to an account of its choice
        raise StaleForm
    data = await request.form()
    name, password = str(data.get("name", "")), str(data.get("password", ""))
    lang = str(data.get("lang", "en"))
    lang = lang if lang in LANGUAGES else "en"
    with web(request).factory() as session:
        user = auth.login_console(session, name, password, client_ip=client_ip(request))
        if isinstance(user, str):
            # one text for a wrong password and a lock: the answer does not confirm that an account exists
            text = tr("Wrong user name or password, or the account is locked for a while after "
                      "failed attempts.", lang)
            return console_page(request, lang, str(data.get("next", "")), name, text, 401)
        lang = user.language or lang
        if not user.second_factor:
            return signed_in(request, session, user, lang, str(data.get("next", "")))
    resp, why = await run_in_threadpool(pages_second.begin, request, user, lang, str(data.get("next", "")))
    return resp or console_page(request, lang, str(data.get("next", "")), name,
                                pages_second.reason_text(why, lang), 401 if why == "refused" else 503)


def signed_in(request: Request, session, user: ConsoleUser, lang: str, target: str):
    """The end of every sign-in to the console: the session and its cookie."""
    token = auth.new_session(session, "console", user.name, user.role, lang)
    can = auth.Principal("console", user.name, user.role, lang, "").can
    resp = RedirectResponse(_safe_next(target, nav.first_page(can)), status_code=303)
    _set_cookie(resp, request, token, lang)
    return resp


def _dev_users(request: Request) -> list:
    if not web(request).extra.get("dev_passwordless"):
        return []
    with web(request).factory() as session:
        rows = session.scalars(select(ConsoleUser).where(ConsoleUser.enabled).order_by(ConsoleUser.name))
        return [{"name": u.name, "role": u.role} for u in rows]


@router.api_route("/login/dev", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
async def login_dev(request: Request):
    """Lab only (install.sh --dev-passwordless on): sign in as an enabled console account, audited."""
    if not web(request).extra.get("dev_passwordless"):
        raise HTTPException(status_code=404)
    if request.method != "POST":
        return RedirectResponse("/login?out=1", status_code=303)
    data = await request.form()
    lang = str(data.get("lang", "en"))
    lang = lang if lang in LANGUAGES else "en"
    return _dev_sign_in(request, str(data.get("name", "")), lang, "")


def _dev_sign_in(request: Request, name: str, lang: str, target: str):
    with web(request).factory() as session:
        user = auth.login_dev(session, name)
        if user is None:
            return RedirectResponse("/login?out=1", status_code=303)
        lang = user.language or lang
        token = auth.new_session(session, "console", user.name, user.role, lang)
        can = auth.Principal("console", user.name, user.role, lang, "").can
    resp = RedirectResponse(target or nav.first_page(can), status_code=303)
    _set_cookie(resp, request, token, lang)
    return resp


@router.post("/logout")
async def logout(request: Request):
    p = principal(request)
    if p is not None:
        await form(request, p)
        with web(request).factory() as session:
            auth.note_login(session, "login.out", p.name, client_ip(request), actor=actor(p))
            auth.end_session(session, request.cookies.get(COOKIE))
    resp = RedirectResponse("/login?out=1" if web(request).extra.get("dev_passwordless") else "/login",
                            status_code=303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


@router.post("/lang")
async def set_lang(request: Request):
    p = principal(request)
    if p is None:
        return RedirectResponse("/login", status_code=303)
    data = await form(request, p)
    lang = data.get("lang") if data.get("lang") in LANGUAGES else "en"
    with web(request).factory() as session:
        auth.set_language(session, request.cookies.get(COOKIE), lang)
    resp = RedirectResponse(
        request.headers.get("referer", "/") if _same_site(request) else "/", status_code=303
    )
    resp.set_cookie(
        "mkmg_lang",
        lang,
        samesite="strict",
        secure=web(request).secure_cookies,
        path="/",
        max_age=365 * 86400,
    )
    return resp


def _same_site(request: Request) -> bool:
    ref = request.headers.get("referer", "")
    return ref.startswith(str(request.base_url))


# --- portal -------------------------------------------------------------------------------------------------
@router.get("/portal/login")
def portal_login_page(request: Request):
    from gw.web.core import _lang_of

    return portal_login_view(request, _lang_of(request, web(request)))


def portal_login_view(request: Request, lang: str, status: int = 200, asked: bool = False, **ctx):
    from gw.web.pages_link import can_ask

    with web(request).factory() as session:
        s = SettingsService(session)
        ask, password = can_ask(s), s.get("web.portal") == "on"
    return render(
        request,
        "login.html",
        None,
        tr("Quarantine of your mailbox", lang),
        status=status,
        lang=lang,
        action="/portal/login",
        next="",
        **{"name": "", **ctx},
        label_name=tr("Windows (domain) account", lang),
        other_href="/login",
        other_label=tr("Console for administrators", lang),
        ask_link=ask,
        asked=asked,
        no_password=not password,
    )


@router.post("/portal/login")
async def portal_login(request: Request):
    if not own_page(request):
        raise StaleForm
    data = await request.form()
    name, password = str(data.get("name", "")).strip(), str(data.get("password", ""))
    lang = str(data.get("lang", "en"))
    lang = lang if lang in LANGUAGES else "en"
    w = web(request)
    with w.factory() as session:
        s = SettingsService(session)
        owner = auth.portal_owner(session, name) if s.get("web.portal") == "on" else None
        ok = False
        # one counter per account: its SAM and UPN lead to the same key (sign-in by AD login, ADR-0013 п. 6)
        key = owner.dn if owner is not None else name
        if not PORTAL_THROTTLE.locked(key):
            bind = w.extra.get("ad_bind") or ad.user_bind
            servers = tuple(x.strip() for x in s.get("ad.servers").replace(";", ",").split(",") if x.strip())
            # an unknown name costs the same AD round trip (a name that cannot exist): no timing hint
            upn = (owner.upn if owner is not None and owner.upn
                   else f"mkmg-no-such-user-{secrets.token_hex(8)}@invalid")
            ok = bind(servers, s.get("ad.security"), s.get("ad.timeout_seconds"), upn, password)
            ok = ok and owner is not None and bool(owner.upn)
            PORTAL_THROTTLE.record(key, ok, s.get("web.login_max_failures"), s.get("web.lockout_minutes"))
        if not ok:
            auth.note_login(session, "login.portal.failed", (owner.upn or owner.sam) if owner else None,
                            client_ip(request))
            session.commit()
            request.state.principal = None
            return portal_login_view(
                request, lang, 401, name=name,
                error=tr("Wrong user name or password, or the account is locked for a while after "
                         "failed attempts.", lang))
        auth.note_login(session, "login.portal", owner.upn, client_ip(request))
        token = auth.new_session(session, "portal", owner.upn, "user", lang, owner_dn=owner.dn)
    resp = RedirectResponse("/portal", status_code=303)
    _set_cookie(resp, request, token, lang)
    return resp


@router.post("/portal/logout")
async def portal_logout(request: Request):
    p = need(request, "portal")
    await form(request, p)
    with web(request).factory() as session:
        auth.note_login(session, "login.portal.out", p.name, client_ip(request), actor=actor(p))
        auth.end_session(session, request.cookies.get(COOKIE))
    resp = back("/portal/login")
    resp.delete_cookie(COOKIE, path="/")
    return resp
