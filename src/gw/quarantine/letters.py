"""Letters to mailbox owners: templates edited in the console (ADR-0035).

A template is HTML with ``{{ variable }}``, ``{% if %}`` and ``{% for %}``: Jinja in its sandbox, without
functions, calls, assignments and loops in loops. It is tried on sample data before it is saved; when a
saved one still fails, the letter goes with the original text: a report is never lost because of it.
The plain text part is made from the HTML.
"""

from __future__ import annotations

import re
from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from html.parser import HTMLParser
from typing import Any

from jinja2 import StrictUndefined, TemplateError, TemplateSyntaxError, nodes
from jinja2.exceptions import SecurityError, UndefinedError
from jinja2.sandbox import ImmutableSandboxedEnvironment

from gw.db.engine import storable
from gw.i18n import N_
from gw.settings import SettingsService
from gw.settings.registry import get_def

LETTERS = {"report": N_("Quarantine report"), "link": N_("Letter with a link")}
LANGS = ("en", "ru")
PARTS = ("subject", "html")
MAX_HTML, MAX_SUBJECT = 64 * 1024, 500
MAX_FILLED = 4 * 1024 * 1024  # characters of a filled letter
VARIABLES: dict[str, list[tuple[str, str]]] = {
    "report": [
        ("address", N_("Address of the mailbox")),
        ("count", N_("Number of messages in the report")),
        ("days", N_("Days until the messages are deleted")),
        ("portal_url", N_("Link to the whole quarantine; empty when there is none")),
        ("time_zone", N_("Time zone of the dates")),
        ("host", N_("Name of the gateway")),
        ("not_shown", N_("Number of messages that did not fit in the letter")),
        ("messages", N_("The messages: {% for m in messages %} … {% endfor %}")),
        ("m.received", N_("When it was received")),
        ("m.sender", N_("Sender")),
        ("m.subject", N_("Subject")),
        ("m.score", N_("Spam score")),
        ("m.attachment", N_("True when it is held because of its attachment, not as spam")),
        ("m.release_url", N_("Link: deliver; empty when links are off")),
        ("m.delete_url", N_("Link: delete")),
        ("m.welcome_url", N_("Link: always accept this sender; empty without a sender")),
        ("m.block_url", N_("Link: block this sender; empty without a sender")),
    ],
    "link": [
        ("address", N_("Address of the mailbox")),
        ("portal_url", N_("Link to the whole quarantine")),
        ("days", N_("Days the link works")),
        ("host", N_("Name of the gateway")),
    ],
}
FILTERS = ("e", "escape", "upper", "lower", "title", "capitalize", "truncate", "length", "default", "trim",
           "int")
_NODES = (nodes.Template, nodes.Output, nodes.TemplateData, nodes.For, nodes.If, nodes.Name, nodes.Getattr,
          nodes.Const, nodes.Filter, nodes.Not, nodes.And, nodes.Or, nodes.Compare, nodes.Operand,
          nodes.CondExpr, nodes.Keyword, nodes.Add, nodes.Sub, nodes.Concat)


class LetterError(ValueError):
    def __init__(self, ui: str, **params: object) -> None:
        super().__init__(ui.format(**params))
        self.ui = ui
        self.params = params


class _Env(ImmutableSandboxedEnvironment):
    def is_safe_callable(self, obj: Any) -> bool:
        return False


def _env(autoescape: bool) -> _Env:
    env = _Env(autoescape=autoescape, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    env.globals.clear()
    env.filters = {k: env.filters[k] for k in FILTERS}
    env.tests = {k: env.tests[k] for k in ("defined", "none", "eq", "ne", "lt", "gt", "le", "ge")}
    return env


_ENVS = {"subject": _env(False), "html": _env(True)}


def key(letter: str, part: str, lang: str) -> str:
    return f"letters.{letter}_{part}_{lang}"


# --- check and render --------------------------------------------------------------------------------------
def _render(part: str, source: str, ctx: dict[str, Any]) -> str:
    out, size = [], 0
    for piece in _ENVS[part].from_string(source).generate(**ctx):
        size += len(piece)
        if size > MAX_FILLED:
            raise ValueError("the filled text is too long")
        out.append(piece)
    return "".join(out)


def _walk(node: nodes.Node, in_loop: bool) -> None:
    for child in node.iter_child_nodes():
        loop = isinstance(child, nodes.For)
        if not isinstance(child, _NODES) or (loop and (in_loop or child.recursive)):
            raise LetterError(N_("Line {line}: only variables, conditions and one simple loop are possible "
                                 "here"), line=child.lineno)
        _walk(child, in_loop or loop)


def check(letter: str, part: str, source: str) -> None:
    """Raise LetterError when this text could not be sent."""
    if not source.strip():
        raise LetterError(N_("The text is empty"))
    if len(source) > (MAX_HTML if part == "html" else MAX_SUBJECT):
        raise LetterError(N_("The text is too long"))
    try:
        _walk(_ENVS[part].parse(source), False)
        for ctx in samples(letter):
            _render(part, source, ctx)
    except TemplateSyntaxError as exc:
        raise LetterError(N_("Line {line}: the text cannot be read, check the brackets and the names in it"),
                          line=exc.lineno) from exc
    except UndefinedError as exc:
        name = (re.findall(r"'([^']*)'", exc.message or "") or ["?"])[-1]
        raise LetterError(N_("Unknown variable: {name}"), name=name) from exc
    except (TemplateError, SecurityError, TypeError, ValueError, ArithmeticError, RecursionError,
            MemoryError) as exc:
        if isinstance(exc, LetterError):
            raise
        raise LetterError(N_("The text cannot be filled in with data")) from exc
    if letter == "link" and part == "html" and SAMPLE_URL not in _render(part, source, samples(letter)[0]):
        raise LetterError(N_("There is no link to the quarantine in the text: add {name}"),
                          name="{{ portal_url }}")


SAMPLE_URL = "https://quarantine.example.org/quarantine/open/sample"


def samples(letter: str, lang: str = "en") -> list[dict[str, Any]]:
    """Data to try a template on: the first is the one shown in the preview, the others have less in them."""
    subject = {"en": "Prices for October", "ru": "Цены на октябрь"}.get(lang, "Prices for October")
    link = "https://quarantine.example.org/quarantine/sample?do="
    urls = {f"{a}_url": link + a for a in ("release", "delete", "welcome", "block")}
    base = {"address": "user@example.org", "days": 7, "portal_url": SAMPLE_URL, "host": "gateway.example.org"}
    if letter == "link":
        return [base]
    first = {"received": "20.12.2026 09:15", "sender": "sales@example.com", "subject": subject,
             "score": "6.2", "attachment": False, **urls}
    second = {**first, "received": "20.12.2026 11:40", "sender": "news@example.net",
              "subject": "<b>50 %</b> & more", "score": "8.0", "attachment": True}
    bare = {**first, "sender": "<>", "subject": "-", "score": "-", **dict.fromkeys(urls, "")}
    full = {**base, "count": 2, "time_zone": "Europe/Moscow", "not_shown": 0, "messages": [first, second]}
    return [full, {**full, "count": 501, "not_shown": 500}, {**full, "portal_url": "", "messages": [bare]}]


def fill(letter: str, lang: str, s: SettingsService, ctx: dict[str, Any],
         draft: dict[str, str] | None = None) -> tuple[str, str]:
    """(subject, HTML). A draft must be right; a saved template that fails is replaced by the original."""
    out = []
    for part in PARTS:
        k = key(letter, part, lang)
        if draft is not None:
            text = _render(part, draft[part], ctx)
        else:
            try:
                text = _render(part, s.get(k), ctx)
            except Exception:  # noqa: BLE001 - whatever is wrong with it, the letter must go
                text = _render(part, get_def(k).default, ctx)
        out.append(storable(text))
    subject = " ".join(out[0].split())[:200]
    html = out[1] if "<html" in out[1].lower() else f"<!DOCTYPE html>\n<html><body>\n{out[1]}\n</body></html>"
    return subject, html


# --- the letter --------------------------------------------------------------------------------------------
def sender_of(s: SettingsService) -> str:
    return s.get("quarantine.report_from") or f"postmaster@{s.get('mail.hostname') or 'localhost'}"


def letter(s: SettingsService, rcpt: str, subject: str, html: str) -> bytes:
    msg = EmailMessage(policy=policy.default if rcpt.isascii() else policy.SMTPUTF8)
    sender = sender_of(s)
    msg["From"] = sender
    msg["To"] = f"<{rcpt}>"
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2])
    msg["Auto-Submitted"] = "auto-generated"
    text = plain(html)
    wide = max((len(line.encode("utf-8")) for line in text.split("\n")), default=0) > 900
    msg.set_content(text, cte=None if wide else "8bit")
    msg.add_alternative(html, subtype="html")
    return msg.as_bytes()


_BLOCKS = {"p", "div", "table", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "hr",
           "blockquote", "pre"}
_HIDDEN = {"script", "style", "title"}


class _Plain(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.link: tuple[str, list[str]] | None = None
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _HIDDEN:
            self.hidden += 1
        elif tag in _BLOCKS or tag == "br":
            self.out.append("\n")
        elif tag in ("td", "th"):
            self.out.append(" ")
        elif tag == "a":
            self._close_link()
            self.link = (dict(attrs).get("href") or "", [])

    def handle_endtag(self, tag: str) -> None:
        if tag in _HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        elif tag == "a":
            self._close_link()
        elif tag in _BLOCKS:
            self.out.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            (self.link[1] if self.link else self.out).append(re.sub(r"\s+", " ", data))

    def _close_link(self) -> None:
        if self.link is not None:
            href, words = self.link[0], "".join(self.link[1]).strip()
            self.out.append(f"\n{words}: {href}\n" if href and words != href else f"\n{href or words}\n")
            self.link = None


def plain(html: str) -> str:
    p = _Plain()
    p.feed(html)
    p.close()
    p._close_link()
    lines = [re.sub(r" {2,}", " ", line).strip() for line in "".join(p.out).split("\n")]
    # separators between links are left alone on their lines
    return "\n".join(line for line in lines if line.strip("·|,;-– ")) + "\n"
