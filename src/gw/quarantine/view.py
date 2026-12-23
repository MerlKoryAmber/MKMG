"""Safe view of a quarantined message for the console: headers, plain text, attachment list.

Nothing of the message is rendered as HTML: an HTML part is shown as text with the tags removed, links
are not clickable, images are not loaded (PLAN.md §4a "безопасный просмотр").
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from email.message import EmailMessage

from gw.mail import safe_mime
from gw.rules import facts as F

MAX_TEXT = 64 * 1024
SHOWN_HEADERS = ("from", "to", "cc", "reply-to", "subject", "date", "message-id", "x-mkmg-id")
_TAG = re.compile(r"<(?:(script|style)\b|(?=[a-z/!?]))[^<>]*>", re.I)  # "a < b" is text
_END = {t: re.compile(f"</{t}", re.I) for t in ("script", "style")}


def well_formed(text: str) -> str:
    """Half of a surrogate pair can come out of a charset or a file name: no page can be sent with it."""
    return text.encode("utf-8", "replace").decode()


def html_text(page: str) -> str:
    """The text of an HTML page without tags, scripts and styles. One pass: the page may be hostile."""
    out, at = [], 0
    while m := _TAG.search(page, at):
        out.append(page[at:m.start()] + " ")
        at = m.end()
        if m[1]:
            end = _END[m[1].lower()].search(page, at)
            at = end.start() if end else len(page)
    return html.unescape("".join(out) + page[at:])


@dataclass(frozen=True)
class MessageView:
    headers: list[tuple[str, str]]
    text: str
    attachments: list[tuple[str, str, int]]  # name, content type, size
    truncated: bool


def view(raw: bytes | EmailMessage) -> MessageView:
    msg = raw if isinstance(raw, EmailMessage) else F.parse(raw)
    headers = []
    for name in SHOWN_HEADERS:
        for value in msg.get_all(name, []) or []:
            headers.append((name.title(), well_formed(str(value))))
    text, attachments = "", []
    plain = page = None
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        name = safe_mime.filename(part)
        disposition = part.get_content_disposition()
        if name or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append((well_formed(name or ""), ctype, len(payload)))
            continue
        try:
            content = part.get_content()
        except Exception:  # noqa: BLE001 — anything can come out of a broken part
            continue
        if ctype == "text/plain" and plain is None and isinstance(content, str):
            plain = content
        elif ctype == "text/html" and page is None and isinstance(content, str):
            page = content
    text = plain if plain is not None else html_text(page or "")
    text = well_formed("\n".join(line.rstrip(" \t") for line in text.split("\n")))
    return MessageView(headers, text[:MAX_TEXT], attachments, len(text) > MAX_TEXT)
