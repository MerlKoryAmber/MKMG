"""Sign-in and sign-out: console accounts and the quarantine portal (AD password, ADR-0013 п. 5–6)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from gw.i18n import LANGUAGES, tr
from gw.mail import ad
from gw.settings import SettingsService
from gw.web import auth, nav
from gw.web.core import COOKIE, back, form, need, principal, render, web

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
def login_page(request: Request, next: str = ""):
    from gw.web.core import _lang_of

    lang = _lang_of(request, web(request))
    return render(
        request,
        "login.html",
        None,
        tr("Sign in to the console", lang),
        action="/login",
        next=next,
        name="",
        label_name=tr("User name", lang),
        other_href="/portal/login",
        other_label=tr("Mailbox owner? Open your quarantine", lang),
    )


@router.post("/login")
async def login(request: Request):
    data = await request.form()
    name, password = str(data.get("name", "")), str(data.get("password", ""))
    lang = str(data.get("lang", "en"))
    lang = lang if lang in LANGUAGES else "en"
    with web(request).factory() as session:
        user = auth.login_console(session, name, password)
        if isinstance(user, str):
            text = (tr("Wrong user name or password.", lang) if user == "bad"
                    else tr("Too many failed attempts. The account is locked for a while.", lang))
            request.state.principal = None
            return render(
                request,
                "login.html",
                None,
                tr("Sign in to the console", lang),
                status=401,
                action="/login",
                next=str(data.get("next", "")),
                name=name,
                error=text,
                label_name=tr("User name", lang),
                other_href="/portal/login",
                other_label=tr("Mailbox owner? Open your quarantine", lang),
            )
        lang = user.language or lang
        token = auth.new_session(session, "console", user.name, user.role, lang)
        can = auth.Principal("console", user.name, user.role, lang, "").can
    resp = RedirectResponse(_safe_next(str(data.get("next", "")), nav.first_page(can)), status_code=303)
    _set_cookie(resp, request, token, lang)
    return resp


@router.post("/logout")
async def logout(request: Request):
    p = principal(request)
    if p is not None:
        await form(request, p)
        with web(request).factory() as session:
            auth.end_session(session, request.cookies.get(COOKIE))
    resp = RedirectResponse("/login", status_code=303)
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

    lang = _lang_of(request, web(request))
    return render(
        request,
        "login.html",
        None,
        tr("Quarantine of your mailbox", lang),
        action="/portal/login",
        next="",
        name="",
        label_name=tr("Windows (domain) account", lang),
        other_href="/login",
        other_label=tr("Console for administrators", lang),
    )


@router.post("/portal/login")
async def portal_login(request: Request):
    data = await request.form()
    name, password = str(data.get("name", "")).strip(), str(data.get("password", ""))
    lang = str(data.get("lang", "en"))
    lang = lang if lang in LANGUAGES else "en"
    w = web(request)
    with w.factory() as session:
        s = SettingsService(session)
        owner = auth.portal_owner(session, name) if s.get("web.portal") == "on" else None
        ok = False
        if owner is not None and owner.upn:
            bind = w.extra.get("ad_bind") or ad.user_bind
            servers = tuple(x.strip() for x in s.get("ad.servers").replace(";", ",").split(",") if x.strip())
            ok = bind(servers, s.get("ad.security"), s.get("ad.timeout_seconds"), owner.upn, password)
        if not ok:
            request.state.principal = None
            return render(
                request,
                "login.html",
                None,
                tr("Quarantine of your mailbox", lang),
                status=401,
                action="/portal/login",
                next="",
                name=name,
                error=tr("Wrong account or password.", lang),
                label_name=tr("Windows (domain) account", lang),
                other_href="/login",
                other_label=tr("Console for administrators", lang),
            )
        token = auth.new_session(session, "portal", owner.upn, "user", lang, owner_dn=owner.dn)
    resp = RedirectResponse("/portal", status_code=303)
    _set_cookie(resp, request, token, lang)
    return resp


@router.post("/portal/logout")
async def portal_logout(request: Request):
    p = need(request, "portal")
    await form(request, p)
    with web(request).factory() as session:
        auth.end_session(session, request.cookies.get(COOKIE))
    resp = back("/portal/login")
    resp.delete_cookie(COOKIE, path="/")
    return resp
