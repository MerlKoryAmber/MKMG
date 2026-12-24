"""Pages of one quarantined message opened from the quarantine report (stage 4b, ADR-0035). No login: the
signed link is the ticket.

GET shows the message summary and the buttons, the one chosen in the letter first; only POST acts (mail
clients and scanners that open links do not release anything). Virus items are refused.
"""

from __future__ import annotations

import html
import subprocess
from collections.abc import Callable

from fastapi import APIRouter, Form
from fastapi.responses import HTMLResponse

from gw.db.models_rules import QuarantineItem
from gw.quarantine import links
from gw.quarantine import store as qstore
from gw.rules import userlists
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
        "welcome": "Always accept this sender",
        "block": "Block this sender",
        "welcomed": "The sender is on your welcomelist: their next messages are not held as spam.",
        "blocked": "The sender is on your blocklist: their next messages are treated as spam.",
        "attachment": "The message is held because of its attachment. Take it only if you know the sender "
                      "and expect the file.",
        "state": "This message was already handled: {state}.",
        "st_released": "delivered",
        "st_deleted": "deleted",
        "st_expired": "deleted by time",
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
        "welcome": "Всегда принимать этого отправителя",
        "block": "Блокировать этого отправителя",
        "welcomed": "Отправитель в вашем белом списке: его следующие письма не задержатся как спам.",
        "blocked": "Отправитель в вашем чёрном списке: его следующие письма считаются спамом.",
        "attachment": "Письмо задержано из-за вложения. Доставляйте, только если знаете отправителя и ждёте "
                      "этот файл.",
        "state": "С этим письмом уже работали: {state}.",
        "st_released": "доставлено",
        "st_deleted": "удалено",
        "st_expired": "удалено по сроку",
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


DONE = {"release": "released", "delete": "deleted", "welcome": "welcomed", "block": "blocked"}


def router(session_factory, vault: Callable[[], qstore.Vault]) -> APIRouter:
    r = APIRouter()

    def resolve(session, token: str) -> tuple[str, QuarantineItem | None, str]:
        s = SettingsService(session)
        lang = s.get("notify.language")
        lang = lang if lang in T else "en"
        item_id = links.check_token(links.signing_key(vault().key, s), token) if links.enabled(s) else None
        item = session.get(QuarantineItem, item_id) if item_id is not None else None
        if item is None or not links.ours(session, s, item.recipient):
            return lang, None, T[lang]["gone"]
        if item.kind == "virus":
            return lang, None, T[lang]["virus"]
        return lang, item, ""

    def actions(item: QuarantineItem) -> list[str]:
        """What can still be done: the lists also after the message itself was handled."""
        return (["release", "delete"] if item.state == "held" else []) + (
            ["welcome", "block"] if userlists.is_address(item.sender) else [])

    @r.get("/quarantine/{token}")
    def show(token: str, do: str = "") -> HTMLResponse:
        with session_factory() as session:
            lang, item, problem = resolve(session, token)
            if item is None:
                return _page(lang, f"<p>{html.escape(problem)}</p>", 404)
            return _page(lang, _summary(lang, item, actions(item), token, do))

    @r.post("/quarantine/{token}")
    def act(token: str, action: str = Form(...)) -> HTMLResponse:
        with session_factory() as session:
            lang, item, problem = resolve(session, token)
            if item is None:
                return _page(lang, f"<p>{html.escape(problem)}</p>", 404)
            if action not in actions(item):
                return _page(lang, _summary(lang, item, actions(item), token, ""), 409)
            actor = f"link:{item.recipient}"[:320]
            try:
                if action == "release":
                    qstore.release(session, vault(), item.id, actor)
                elif action == "delete":
                    qstore.delete(session, item.id, actor)
                else:
                    userlists.add(session, item.recipient, action, item.sender, actor)
            except (qstore.QuarantineError, userlists.ListError, OSError, subprocess.SubprocessError):
                session.rollback()
                session.refresh(item)
                if action in ("release", "delete") and item.state != "held":  # two clicks at once
                    return _page(lang, _summary(lang, item, actions(item), token, ""), 409)
                # the item stays held; details are in the service log, not on a public page
                return _page(lang, f"<p>{html.escape(T[lang]['failed'])}</p>", 503)
            left = actions(item) if action in ("release", "delete") else []
            return _page(lang, f'<p class="flash ok">{html.escape(T[lang][DONE[action]])}</p>'
                         + _summary(lang, item, left, token, "", state=False))

    return r


def _summary(lang: str, item: QuarantineItem, actions: list[str], token: str, first: str,
             state: bool = True) -> str:
    t, e = T[lang], html.escape
    fields = ((t["from"], item.sender or "<>"), (t["to"], item.recipient),
              (t["subject"], item.subject or "-"))
    rows = "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in fields)
    note = ""
    if state and item.state != "held":
        note = f"<p>{e(t['state'].format(state=t.get(f'st_{item.state}', item.state)))}</p>"
    elif item.kind == "attachment" and "release" in actions:
        note = f"<p>{e(t['attachment'])}</p>"
    first = first if first in actions else (actions or [""])[0]
    buttons = "".join(
        f'<button type="submit" name="action" value="{a}"{"" if a == first else " class=ghost"}>'
        f"{e(t[a])}</button> "
        for a in sorted(actions, key=lambda a: a != first))
    form = (f'<form method="post" action="/quarantine/{e(token)}" class="actions">{buttons}</form>'
            if buttons else "")
    return f'{note}<table class="grid kv">{rows}</table>{form}'
