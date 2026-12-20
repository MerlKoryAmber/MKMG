"""Quarantine pages opened from the daily report (stage 4b). No login: the signed link is the ticket.

GET shows the message summary and two buttons; only POST acts (mail clients and scanners that open
links do not release anything). Virus items are refused. Each page serves one item only.
"""

from __future__ import annotations

import html
from collections.abc import Callable

from fastapi import APIRouter, Form
from fastapi.responses import HTMLResponse

from gw.db.models_rules import QuarantineItem
from gw.quarantine import report
from gw.quarantine import store as qstore
from gw.settings import SettingsService

T = {
    "en": {
        "title": "Quarantined message",
        "from": "From",
        "subject": "Subject",
        "to": "To",
        "release": "Release to my mailbox",
        "delete": "Delete",
        "released": "The message was released.",
        "deleted": "The message was deleted.",
        "gone": "This link is not valid any more.",
        "virus": "A message with a virus cannot be released here. Contact your administrator.",
        "state": "This message was already handled ({state}).",
        "failed": "The message could not be handled now. It stays in the quarantine; try again later.",
    },
    "ru": {
        "title": "Письмо в карантине",
        "from": "От",
        "subject": "Тема",
        "to": "Кому",
        "release": "Доставить в мой ящик",
        "delete": "Удалить",
        "released": "Письмо доставлено.",
        "deleted": "Письмо удалено.",
        "gone": "Ссылка больше не действует.",
        "virus": "Письмо с вирусом нельзя выпустить здесь. Обратитесь к администратору.",
        "state": "С этим письмом уже работали ({state}).",
        "failed": "Сейчас не получилось. Письмо остаётся в карантине; попробуйте позже.",
    },
}


def _page(lang: str, body: str, status: int = 200) -> HTMLResponse:
    title = html.escape(T[lang]["title"])
    return HTMLResponse(
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        f'<meta name="robots" content="noindex"><title>{title}</title>'
        f'<link rel="stylesheet" href="/static/style.css"></head>'
        f'<body><main class="content narrow"><div class="card">'
        f"<h1>{title}</h1>{body}</div></main></body></html>",
        status_code=status,
    )


def router(session_factory, vault: Callable[[], qstore.Vault]) -> APIRouter:
    r = APIRouter()

    def resolve(session, token: str) -> tuple[str, QuarantineItem | None, str | None]:
        lang = SettingsService(session).get("notify.language")
        lang = lang if lang in T else "en"
        item_id = report.check_token(vault().key, token)
        item = session.get(QuarantineItem, item_id) if item_id is not None else None
        if item is None:
            return lang, None, T[lang]["gone"]
        if item.kind == "virus":
            return lang, None, T[lang]["virus"]
        if item.state != "held":
            return lang, None, T[lang]["state"].format(state=item.state)
        return lang, item, None

    @r.get("/quarantine/{token}")
    def show(token: str) -> HTMLResponse:
        with session_factory() as session:
            lang, item, problem = resolve(session, token)
            if item is None:
                return _page(lang, f"<p>{html.escape(problem)}</p>", 404)
            t, e = T[lang], html.escape
            fields = (
                (t["from"], item.sender or "<>"),
                (t["to"], item.recipient),
                (t["subject"], item.subject or "-"),
            )
            rows = "".join(f"<tr><th align=left>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in fields)
            forms = "".join(
                f'<form method=post action="/quarantine/{e(token)}" '
                f'class="inline">'
                f"<input type=hidden name=action value={a}><button type=submit>{e(t[a])}</button></form>"
                for a in ("release", "delete")
            )
            return _page(lang, f"<table>{rows}</table><p>{forms}</p>")

    @r.post("/quarantine/{token}")
    def act(token: str, action: str = Form(...)) -> HTMLResponse:
        with session_factory() as session:
            lang, item, problem = resolve(session, token)
            if item is None:
                return _page(lang, f"<p>{html.escape(problem)}</p>", 404)
            actor = f"link:{item.recipient}"
            try:
                if action == "release":
                    qstore.release(session, vault(), item.id, actor)
                    return _page(lang, f"<p>{html.escape(T[lang]['released'])}</p>")
                if action == "delete":
                    qstore.delete(session, item.id, actor)
                    return _page(lang, f"<p>{html.escape(T[lang]['deleted'])}</p>")
            except qstore.QuarantineError:
                # the item stays held; details are in the service log, not on a public page
                return _page(lang, f"<p>{html.escape(T[lang]['failed'])}</p>", 503)
            return _page(lang, "<p>?</p>", 400)

    return r
