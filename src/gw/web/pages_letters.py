"""Configuration → Spam Detector → Letters: the letters to mailbox owners as templates (ADR-0035).

Preview is an answer of its own with a policy that runs nothing, shown in a frame.
"""

from __future__ import annotations

import html
import subprocess
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from gw.i18n import tr
from gw.quarantine import letters, links, report
from gw.rules.store import _audit
from gw.settings import SettingError, SettingsService
from gw.settings.registry import get_def
from gw.settings.validators import email_or_empty
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PATH = "/config/spam/letters"
LANG_NAMES = {"en": "English", "ru": "Русский"}
PREVIEW_HEADERS = {
    "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                               "frame-ancestors 'self'",
    "X-Frame-Options": "SAMEORIGIN",
}


def _which(letter: str, lang: str) -> tuple[str, str]:
    return letter if letter in letters.LETTERS else "report", lang if lang in letters.LANGS else "en"


def _href(letter: str, lang: str) -> str:
    return f"{PATH}?letter={letter}&lang={lang}"


def _draft(data: dict[str, Any]) -> dict[str, str]:
    return {part: str(data.get(part, "")).replace("\r\n", "\n").strip() for part in letters.PARTS}


def _problems(letter: str, draft: dict[str, str], lang: str) -> dict[str, str]:
    out = {}
    for part, text in draft.items():
        try:
            letters.check(letter, part, text)
        except letters.LetterError as exc:
            out[part] = labels.error(exc, lang)
    return out


def _page(request: Request, p, letter: str, lang: str, draft: dict[str, str] | None = None,
          errors: dict[str, str] | None = None, problem: str = "", to: str | None = None,
          done: str = ""):
    from gw.web.pages_config import PAGES, PATHS

    with web(request).factory() as session:
        s = SettingsService(session)
        keys = {part: letters.key(letter, part, lang) for part in letters.PARTS}
        value = draft or {part: s.get(k) for part, k in keys.items()}
        changed = any(not s.is_default(k) for k in keys.values())
        in_use = s.get("notify.language")
        to = s.get("notify.admin_address") if to is None else to
    title, tabs, _apply = PAGES["spam"]
    return render(
        request, "letters.html", p, tr(title, p.language), status=400 if errors or problem else 200,
        tabs=[(t, tr(label, p.language), f"{PATHS['spam']}?tab={t}") for t, label, _k in tabs],
        choices=[(f"{one}-{g}", f"{tr(name, p.language)}, {LANG_NAMES[g]}", _href(one, g))
                 for one, name in letters.LETTERS.items() for g in letters.LANGS],
        current=f"{letter}-{lang}", letter=letter, letter_lang=lang, value=value, errors=errors or {},
        error=problem or (tr("Nothing was saved: correct the marked fields.", p.language) if errors else ""),
        variables=[(name, tr(text, p.language)) for name, text in letters.VARIABLES[letter]],
        changed=changed, used=in_use == lang, in_use=LANG_NAMES[in_use], to=to, editable=p.can("edit_config"),
        action=PATH, **({"flash_ok": done} if done else {}),
    )


@router.get(PATH)
def letters_page(request: Request, letter: str = "report", lang: str = ""):
    p = need(request, "view_config")
    if not lang:
        with web(request).factory() as session:
            lang = SettingsService(session).get("notify.language")
    return _page(request, p, *_which(letter, lang))


@router.post(PATH)
async def letters_save(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    letter, lang = _which(str(data.get("letter", "")), str(data.get("lang", "")))
    draft = _draft(data)
    if data.get("action") == "reset":
        draft = {part: get_def(letters.key(letter, part, lang)).default for part in letters.PARTS}
    errors = await run_in_threadpool(_problems, letter, draft, p.language)
    if errors:
        return _page(request, p, letter, lang, draft, errors)
    with web(request).factory() as session:
        try:
            refused = SettingsService(session).set_many(
                {letters.key(letter, part, lang): text for part, text in draft.items()}, actor(p))
        except SettingError as exc:
            refused = {"": exc}
    if refused:
        return _page(request, p, letter, lang, draft,
                     problem=labels.setting_error(next(iter(refused.values())), p.language))
    return back(_href(letter, lang), "saved")


@router.post(PATH + "/test")
async def letters_test(request: Request):
    """The letter as it is in the form, on sample data, to any address the administrator names."""
    p = need(request, "edit_config")
    data = await form(request, p)
    letter, lang = _which(str(data.get("letter", "")), str(data.get("lang", "")))
    draft, to = _draft(data), str(data.get("to", "")).strip()
    errors = await run_in_threadpool(_problems, letter, draft, p.language)
    if errors:
        return _page(request, p, letter, lang, draft, errors, to=to)
    if not to or email_or_empty(to):
        return _page(request, p, letter, lang, draft, to=to,
                     problem=tr("Enter the address the test letter goes to.", p.language))
    w = web(request)

    def work() -> bool:
        with w.factory() as session:
            s = SettingsService(session)
            subject, text = letters.fill(letter, lang, s, letters.samples(letter, lang)[0], draft)
            body = letters.letter(s, to, subject, text)
            try:
                if not report.send(s, to, body, w.sendmail, w.extra.get("sendmail_run") or subprocess.run):
                    return False
            except (OSError, subprocess.SubprocessError):
                return False
            _audit(session, actor(p), "letter.test", to, None, None)
            session.commit()
            return True

    if not await run_in_threadpool(work):
        return _page(request, p, letter, lang, draft, to=to,
                     problem=tr("The test letter was not handed over to the mail service.", p.language))
    return _page(request, p, letter, lang, draft, to=to,
                 done=tr("The test letter is handed over to the mail service. The text is not saved by this.",
                         p.language))


@router.get(PATH + "/preview")
def preview_saved(request: Request, letter: str = "report", lang: str = "en"):
    p = need(request, "view_config")
    letter, lang = _which(letter, lang)
    with web(request).factory() as session:
        s = SettingsService(session)
        return _preview(p, *letters.fill(letter, lang, s, letters.samples(letter, lang)[0]))


@router.post(PATH + "/preview")
async def preview_draft(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    letter, lang = _which(str(data.get("letter", "")), str(data.get("lang", "")))
    draft = _draft(data)
    errors = await run_in_threadpool(_problems, letter, draft, p.language)
    if errors:
        return HTMLResponse(f"<p>{html.escape(' '.join(errors.values()))}</p>", 400, PREVIEW_HEADERS)
    with web(request).factory() as session:
        s = SettingsService(session)
        return _preview(p, *letters.fill(letter, lang, s, letters.samples(letter, lang)[0], draft))


def _preview(p, subject: str, text: str) -> HTMLResponse:
    head = html.escape(f"{tr('Subject', p.language)}: {subject}")
    return HTMLResponse(f'<div style="font: 13px sans-serif; color: #444; border-bottom: 1px solid #ccc; '
                        f'padding: 0 0 8px; margin: 0 0 8px">{head}</div>{text}', 200, PREVIEW_HEADERS)


@router.post("/config/spam/revoke-links")
async def revoke_links(request: Request):
    p = need(request, "edit_config")
    await form(request, p)
    with web(request).factory() as session:
        links.revoke(session, actor(p))
    return back("/config/spam?tab=quarantine", "revoked")
