"""Safe view of a quarantined message for the console: headers, plain text, attachment list.

Nothing of the message is rendered as HTML: an HTML part is shown as text with the tags removed, links
are not clickable, images are not loaded (PLAN.md §4a "безопасный просмотр").
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from gw.mail import safe_mime
from gw.rules import facts as F

MAX_TEXT = 64 * 1024
SHOWN_HEADERS = ("from", "to", "cc", "reply-to", "subject", "date", "message-id", "x-mkmg-id")
_TAG = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.S | re.I)


@dataclass(frozen=True)
class MessageView:
    headers: list[tuple[str, str]]
    text: str
    attachments: list[tuple[str, str, int]]  # name, content type, size
    truncated: bool


def view(raw: bytes) -> MessageView:
    msg = F.parse(raw)
    headers = []
    for name in SHOWN_HEADERS:
        for value in msg.get_all(name, []) or []:
            headers.append((name.title(), str(value)))
    text, attachments = "", []
    plain = html_text = None
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        name = safe_mime.filename(part)
        disposition = part.get_content_disposition()
        if name or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append((name or "", ctype, len(payload)))
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError, AssertionError):
            continue
        if ctype == "text/plain" and plain is None and isinstance(content, str):
            plain = content
        elif ctype == "text/html" and html_text is None and isinstance(content, str):
            html_text = html.unescape(_TAG.sub(" ", content))
    text = plain if plain is not None else (html_text or "")
    text = re.sub(r"[ \t]+\n", "\n", text)
    return MessageView(headers, text[:MAX_TEXT], attachments, len(text) > MAX_TEXT)
