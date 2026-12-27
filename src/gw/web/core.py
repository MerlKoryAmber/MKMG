"""Console plumbing: templates with gettext (Babel catalog), sign-in check, rights, CSRF, time in МСК."""

from __future__ import annotations

import hmac
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy.orm import Session, sessionmaker

from gw import __version__, netconf
from gw.i18n import LANGUAGES, Translations, tr
from gw.settings import SettingsService
from gw.web import auth, nav

COOKIE = "mkmg_session"
# messages after a redirect: ?ok=<key>; only these keys are shown (no text from the URL reaches the page)
FLASH = {
    "saved": "Saved.",
    "deleted": "Deleted.",
    "released": "Released.",
    "released_welcome": "Delivered. The sender is on the welcomelist.",
    "deleted_blocked": "Deleted. The sender is on the blocklist.",
    "added_unknown": "Added. This mailbox is not in the list from Active Directory: check the address.",
    "requested": "Request sent. The result appears under Administration → Tasks.",
    "imported": "Rules imported.",
    "backup_made": "The backup is made.",
    "backup_uploaded": "The backup is in the list.",
    "added": "Added.",
    "marked": "The mark is saved. Only the learning model uses it.",
    "unmarked": "The mark is removed.",
    "not_marked": "Not marked: the message has a virus or its check results are gone.",
    "password": "Password changed.",
    "revoked": "All links from the letters are revoked.",
    "key_revoked": "The key is revoked.",
    "event_sent": "The server took the test event.",
    "event_sent_udp": "The test event is sent. UDP gives no answer: look for it on the server.",
    "report": "The report is handed over to the mail service.",
}


class LoginRequired(Exception):
    def __init__(self, portal: bool = False) -> None:
        self.portal = portal


class StaleForm(Exception):
    """The form's CSRF token does not match the session (an old page or another sign-in)."""


class Forbidden(Exception):
    pass


# mk-themes (static/mk-themes): id → name shown in the menu (names of the themes, not translated)
THEMES = (("standard", "Standard"), ("forest", "Forest"), ("steampunk", "Steampunk"), ("itheme", "ITheme"),
          ("aurora", "Aurora"), ("lake", "Winter Lake"), ("xmas", "Christmas Tree"))


@dataclass
class Web:
    factory: sessionmaker[Session]
    vault: Callable[[], Any] | None
    data_dir: str
    secure_cookies: bool = False
    run: Callable[..., Any] = subprocess.run  # postqueue, systemctl, journalctl (tests replace it)
    sendmail: str = "/usr/sbin/sendmail"
    extra: dict[str, Any] = field(default_factory=dict)


def web(request: Request) -> Web:
    return request.app.state.web


def page_of(request: Request) -> str:
    """The page to open after a sign-in: a form has no page of its own, so the one it was sent from."""
    if request.method in ("GET", "HEAD"):
        return request.url.path
    try:
        ref = urlsplit(request.headers.get("referer", ""))
        return ref.path if ref.netloc.lower() == request.headers.get("host", "").lower() else ""
    except ValueError:
        return ""


def own_page(request: Request) -> bool:
    """Was the form sent from a page of this site? Before a sign-in there is no session and so no CSRF token.
    Sec-Fetch-Site says it; an old browser sends only Origin; a program that is no browser sends neither."""
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        return site in ("same-origin", "none")
    origin = request.headers.get("origin")
    if origin is None:
        return True
    try:
        return urlsplit(origin).netloc.lower() == request.headers.get("host", "").lower()
    except ValueError:  # not an address at all
        return False


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# every file whose link carries ?v=: the browser keeps those for a year (app.py)
VERSIONED = ("mk-themes/themes.css", "mk-themes/theme.js",
             "favicon.ico", "favicon-16.png", "favicon-32.png", "favicon-48.png", "apple-touch-icon.png",
             "style.css", "app.js", "nav.js", "mailbox.css", "mailbox.js",
             "xterm/terminal.js", "xterm/terminal.css", "xterm/xterm.js",
             "xterm/xterm.css", "xterm/addon-fit.js")


@lru_cache(maxsize=1)
def static_version() -> str:
    """Short hash of the console's own CSS and script: added to their links, so a new release is never shown
    with the browser's cached copy of the old files."""
    import hashlib
    from importlib import resources

    h = hashlib.sha256()
    for name in VERSIONED:
        h.update((resources.files("gw.web") / "static" / name).read_bytes())
    return h.hexdigest()[:10]


@lru_cache(maxsize=4)
def _env(lang: str) -> Environment:
    env = Environment(
        loader=PackageLoader("gw.web", "templates"),
        autoescape=select_autoescape(["html"]),
        extensions=["jinja2.ext.i18n"],
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.install_gettext_translations(Translations(lang), newstyle=True)
    from gw.web import labels

    env.globals.update(
        audit_label=lambda code: labels.audit_action(code, lang),
        task_label=lambda kind: labels.task(kind, lang),
        queue_label=lambda name: labels.queue(name, lang),
        audit_value=lambda raw, action="": labels.audit_value(action, raw, lang),
        audit_pair=lambda action, old, new, obj="": labels.audit_pair(action, old, new, lang, obj),
        action_detail=lambda raw: labels.action_detail(raw, lang),
        audit_object=lambda action, obj: labels.audit_object(action, obj, lang),
        check_label=lambda source: labels.check(source, lang),
        rule_action_label=lambda code: labels.rule_action(code, lang),
        service_label=lambda state: labels.service(state, lang),
        setting_label=lambda key: labels.setting(key, lang),
        who=lambda raw: labels.actor(raw, lang),
        result_label=lambda code: labels.result(code, lang),
        size_text=lambda n: labels.size(n, lang),
        static_v=static_version(),
    )
    return env


def fmt_time(value: datetime | None, tz: ZoneInfo, lang: str, seconds: bool = False) -> str:
    if value is None:
        return "—"
    if isinstance(value, str):  # ISO time from a file (e.g. the model's trained_at)
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    local = value.astimezone(tz)
    pattern = ("%d.%m.%Y %H:%M" if lang == "ru" else "%Y-%m-%d %H:%M") + (":%S" if seconds else "")
    # no line breaks inside a date in narrow table columns: non-breaking space and hyphen
    return local.strftime(pattern).replace(" ", "\u00a0").replace("-", "\u2011")


def render(
    request: Request, template: str, p: auth.Principal | None, title: str = "", status: int = 200, **ctx: Any
) -> HTMLResponse:
    w = web(request)
    lang = p.language if p is not None else ctx.get("lang") or _lang_of(request, w)
    with w.factory() as session:
        svc = SettingsService(session)
        tz = ZoneInfo(svc.get("rules.timezone"))
        theme = svc.get("ui.default_theme")
    path = request.url.path
    top, child = nav.find(path)
    data = {
        "p": p,
        "lang": lang,
        "languages": LANGUAGES,
        "title": title,
        "path": path,
        "version": __version__,
        "theme": theme,
        "themes": THEMES,
        # lab sign-in without a password: the console only, the mailbox owner's portal stays as it was
        "dev_passwordless": bool(w.extra.get("dev_passwordless")) and not path.startswith("/portal")
        and (p is None or p.kind == "console"),
        "tree": nav.visible(p.can) if p is not None and p.kind == "console" else [],
        "nav_top": top,
        "nav_child": child,
        "csrf": p.csrf if p is not None else "",
        # a network change in force that nobody confirmed yet (ADR-0029): asked on every page
        "net_pending": _net_pending(w) if p is not None and p.kind == "console" else None,
        "port_pending": _port_pending(request, w, p),
        # the address may still carry ok= of the previous step: never "Saved." next to an error
        "flash_ok": tr(FLASH[k], lang) if status < 400 and (k := request.query_params.get("ok")) in FLASH
        else "",
        "t": lambda s: tr(s, lang),
        "when": lambda d, s=False: fmt_time(d, tz, lang, s),
        "role_label": lambda r: tr(auth.ROLE_LABELS.get(r, r), lang),
        **ctx,
    }
    return HTMLResponse(_env(lang).get_template(template).render(**data), status_code=status)


def _net_pending(w: Web) -> dict[str, Any] | None:
    from gw.web.pages_network import pending

    return pending(Path(w.extra.get("net_dir") or netconf.NET_DIR))


def _port_pending(request: Request, w: Web, p: auth.Principal | None) -> dict[str, Any] | None:
    """A new port of the console waits for its first signed-in administrator (ADR-0032): this one, when the
    page was asked for on that port."""
    from gw import consoleport, rootreq

    if p is None or p.kind != "console" or not p.can("edit_config"):
        return None
    st = consoleport.read_state(Path(w.extra.get("net_dir") or netconf.NET_DIR))
    if st.get("phase") == "kept" and w.extra.get("port_kept") == st.get("id"):
        w.extra["port_kept"] = None  # said once
        return st
    if st.get("phase") != "pending":
        return None
    reached = (request.url.port or 443) == st.get("new")
    if reached and w.extra.get("port_kept") != st["id"]:
        w.extra["port_kept"] = st["id"]
        rootreq.submit(w.data_dir, "port-keep", {"id": st["id"]}, actor(p))
    return {**st, "reached": reached}


def _lang_of(request: Request, w: Web) -> str:
    lang = request.query_params.get("lang") or request.cookies.get("mkmg_lang")
    if lang in LANGUAGES:
        return lang
    with w.factory() as session:
        return SettingsService(session).get("ui.default_language")


def principal(request: Request) -> auth.Principal | None:
    cached = getattr(request.state, "principal", "unset")
    if cached != "unset":
        return cached
    with web(request).factory() as session:
        p = auth.find_session(session, request.cookies.get(COOKIE))
    request.state.principal = p
    return p


def need(request: Request, perm: str) -> auth.Principal:
    p = principal(request)
    if p is None or (p.kind == "portal") != (perm == "portal"):
        raise LoginRequired(portal=perm == "portal")
    if not p.can(perm):
        raise Forbidden()
    return p


async def form(request: Request, p: auth.Principal) -> dict[str, Any]:
    """The posted form after the CSRF check (every change in the console goes through here)."""
    data = await request.form(max_fields=2000)  # up to 1000 chosen messages of the quarantine
    token = str(data.get("csrf", ""))
    if not token or not hmac.compare_digest(token, p.csrf):
        raise StaleForm()
    out: dict[str, Any] = {}
    for key in data:
        values = data.getlist(key)
        out[key] = values if len(values) > 1 or key.endswith("[]") else values[0]
    return out


def back(path: str, ok: str | None = None) -> RedirectResponse:
    sep = "&" if "?" in path else "?"
    return RedirectResponse(path + (f"{sep}ok={ok}" if ok else ""), status_code=303)


def actor(p: auth.Principal) -> str:
    return f"web:{p.name}" if p.kind == "console" else f"link:{p.name}" if p.by_link else f"portal:{p.name}"
