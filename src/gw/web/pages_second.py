"""Sign-in, step two: the confirmation in MK 2FA (ADR-0047). No session before it. The page has no script:
while the answer comes from Express it reloads itself."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from gw import config, mfa
from gw.i18n import tr
from gw.settings import SettingsService
from gw.web import auth
from gw.web.core import client_ip, render, web

router = APIRouter()
COOKIE = "mkmg_second"
PATH = "/login/second"


def attempts(request: Request) -> mfa.Attempts:
    return web(request).extra.setdefault("mfa_attempts", mfa.Attempts())


def settings(request: Request) -> mfa.Config:
    w = web(request)
    with w.factory() as session:
        return mfa.config(SettingsService(session),
                          w.extra.get("mfa_secret_file", config.DEFAULT_MFA_SECRET_FILE))


def steps(request: Request) -> mfa.Second:
    return mfa.Second(settings(request), web(request).extra.get("mfa_call") or mfa.request)


def reason_text(reason: str, lang: str) -> str:
    return {
        "refused": tr("MK 2FA does not confirm sign-ins of this account. Ask your administrator.", lang),
        "busy": tr("Too many requests for a confirmation. Wait a few minutes and sign in again.", lang),
        "down": tr("MK 2FA does not answer, and without it this account cannot sign in. Try again later.",
                   lang),
        "denied": tr("The sign-in was not confirmed.", lang),
        "over": tr("The time for the confirmation is over. Sign in again.", lang),
        "changed": tr("The account was changed or locked meanwhile. Sign in again.", lang),
    }[reason]


def begin(request: Request, user, lang: str, target: str):
    """After the right password: (response, "") or (None, why it is not possible). Runs in a thread."""
    a = mfa.Attempt(user=user.name, stamp=auth.stamp(user), login=user.mfa_login or user.name, lang=lang,
                    next=target, ip=client_ip(request), ends=attempts(request).clock() + mfa.LIFE)
    s = steps(request)
    try:
        s.start(a, tr("Sign-in to the console of the mail gateway", lang))
    except mfa.MfaError as exc:
        with web(request).factory() as session:
            auth.note_login(session, "login.failed", user.name, a.ip, f"mfa_{exc.reason}")
            session.commit()
        return None, exc.reason
    with web(request).factory() as session:  # without a "signed in" after it: the password may be stolen
        auth.note_login(session, "login.password", user.name, a.ip)
        session.commit()
    token, replaced = attempts(request).add(a)
    for old in replaced:
        s.cancel(old)
    resp = RedirectResponse(PATH, status_code=303)
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=web(request).secure_cookies,
                    path=PATH, max_age=int(mfa.LIFE))
    return resp, ""


def _sign_in_page(request: Request, lang: str, reason: str):
    from gw.web.pages_session import console_page

    resp = console_page(request, lang, status=401, error=reason_text(reason, lang))
    resp.delete_cookie(COOKIE, path=PATH)
    return resp


def _advance(request: Request, code: str | None):
    token = request.cookies.get(COOKIE)
    store = attempts(request)
    a = store.get(token)
    if a is None:
        return RedirectResponse("/login?out=1", status_code=303)
    with a.lock:
        if store.get(token) is not a:  # another tab has just finished it
            return RedirectResponse("/", status_code=303)
        s = steps(request)
        result = s.poll(a) if code is None else s.code(a, code)
        if code is not None and result == "waiting" and a.note == "wrong_code":
            with web(request).factory() as session:
                if auth.second_failed(session, a.user, client_ip(request)):  # locked: no more codes
                    s.cancel(a)
                    result = "changed"
        if result == "waiting":
            if code is not None:
                return RedirectResponse(PATH, status_code=303)
            note, a.note = a.note, ""
            return render(request, "second.html", None, tr("Confirm the sign-in", a.lang), lang=a.lang,
                          code=a.status == "pending_code", wait=a.wait, note=note, name=a.user)
        store.pop(token)
        with web(request).factory() as session:
            if result != "ok":
                if result == "denied":
                    auth.second_failed(session, a.user, client_ip(request))
                return _sign_in_page(request, a.lang, result)
            user = auth.second_done(session, a.user, a.stamp, client_ip(request))
            if user is None:
                return _sign_in_page(request, a.lang, "changed")
            from gw.web.pages_session import signed_in

            resp = signed_in(request, session, user, a.lang, a.next)
    resp.delete_cookie(COOKIE, path=PATH)
    return resp


@router.get(PATH)
def second_page(request: Request):
    return _advance(request, None)


@router.post(PATH)
async def second_code(request: Request):
    data = await request.form()
    return await run_in_threadpool(_advance, request, str(data.get("code", ""))[:32])


@router.post(PATH + "/cancel")
def second_cancel(request: Request):
    a = attempts(request).pop(request.cookies.get(COOKIE))
    if a is not None:
        steps(request).cancel(a)
    resp = RedirectResponse("/login?out=1", status_code=303)
    resp.delete_cookie(COOKIE, path=PATH)
    return resp


