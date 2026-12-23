"""A quarantined message as its reader would see it, made harmless (ADR-0036).

The answer goes into a sandboxed frame with a policy that runs nothing (``web/mailbox``): that is the
protection. Here the HTML is rebuilt from known tags and attributes: links lead nowhere and show their address
on hover, pictures inside the message are put into the page, pictures of other servers only when asked for.
"""

from __future__ import annotations

import base64
import html
import re
from email.message import EmailMessage
from html.parser import HTMLParser

from gw.mail import safe_mime
from gw.rules import facts as F

MAX_BODY = 2 * 1024 * 1024  # characters of the text shown
MAX_PICTURES = 8 * 1024 * 1024  # bytes of all pictures inside the message
MAX_RAW = 256 * 1024
PICTURES = ("image/png", "image/gif", "image/jpeg", "image/webp", "image/bmp")
_TAGS = frozenset((
    "a", "abbr", "address", "article", "b", "bdi", "bdo", "big", "blockquote", "br", "caption", "center",
    "cite", "code", "col", "colgroup", "dd", "del", "dfn", "div", "dl", "dt", "em", "figcaption", "figure",
    "font", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "i", "img", "ins", "kbd", "li",
    "main", "mark", "ol", "p", "pre", "q", "s", "samp", "section", "small", "span", "strike", "strong",
    "style", "sub", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul", "var",
    "wbr",
))
_DROPPED = frozenset((
    "script", "title", "textarea", "select", "iframe", "object", "noscript", "noembed", "noframes", "xmp",
    "svg", "math", "template",
))
_ATTRS = frozenset((
    "align", "alt", "bgcolor", "border", "cellpadding", "cellspacing", "class", "color", "colspan", "dir",
    "face", "height", "id", "lang", "nowrap", "rowspan", "size", "start", "style", "title", "type",
    "valign", "width",
))
_VOID = frozenset(("br", "hr", "img", "col", "wbr"))
_REMOTE = re.compile(r"\s*(https?:)?//", re.I)
_CSS_REMOTE = re.compile(r"url\(\s*['\"]?\s*(https?:)?//|@import", re.I)


class _Clean(HTMLParser):
    def __init__(self, inside: dict[str, str], remote: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.inside, self.load = inside, remote
        self.has_remote = False
        self.skip: list[str] = []
        self.css = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.append(tag)
            return
        if tag in _DROPPED:
            self.skip.append(tag)
            return
        given = {k: v or "" for k, v in reversed(attrs)}  # of two equal names the first counts
        if tag == "body":
            tag = "div"
        if tag not in _TAGS:
            return
        kept = {k: v for k, v in given.items() if k in _ATTRS}
        if _CSS_REMOTE.search(kept.get("style", "")) or _REMOTE.match(given.get("background", "")):
            self.has_remote = True
        if tag == "a" and given.get("href"):
            kept["title"] = given["href"].strip()[:500]
        if tag == "img":
            src = given.get("src", "").strip()
            if src.lower().startswith("cid:"):
                src = self.inside.get(src[4:].strip("<>"), "")
            elif _REMOTE.match(src):
                self.has_remote = True
                src = src if self.load else ""
            elif not src.lower().startswith("data:image/"):
                src = ""
            if src:
                kept["src"] = src
        self.css = tag == "style"
        self.out.append("<" + tag + "".join(f' {k}="{html.escape(v)}"' for k, v in kept.items()) + ">")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in _DROPPED:
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.pop()
            return
        tag = "div" if tag == "body" else tag
        if tag in _TAGS and tag not in _VOID:
            self.css = False
            self.out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self.skip:
            return
        if self.css:
            if _CSS_REMOTE.search(data):
                self.has_remote = True
            self.out.append(data.replace("<", " "))  # CSS has no "<": nothing can end the element early
        else:
            self.out.append(html.escape(data, quote=False))


def _pictures(msg: EmailMessage) -> dict[str, str]:
    found, left = {}, MAX_PICTURES
    for part in msg.walk():
        cid = str(part.get("content-id", "")).strip().strip("<>")
        if not cid or part.is_multipart() or part.get_content_type() not in PICTURES:
            continue
        data = part.get_payload(decode=True) or b""
        if len(data) <= left:
            left -= len(data)
            found[cid] = f"data:{part.get_content_type()};base64,{base64.b64encode(data).decode()}"
    return found


def _decode(data: bytes, charset: str | None = None) -> str:
    """8-bit text without a known charset is common in Russian spam: UTF-8 if it is that, else cp1251."""
    if charset and charset.lower() not in ("us-ascii", "ascii"):
        try:
            return data.decode(charset, "replace")
        except (LookupError, ValueError):
            pass
    for guess in ("utf-8", "cp1251"):
        try:
            return data.decode(guess)
        except ValueError:
            continue
    return data.decode("utf-8", "replace")


def _texts(msg: EmailMessage) -> tuple[str | None, str | None]:
    plain = page = None
    for part in msg.walk():
        kind = part.get_content_type()
        if (part.is_multipart() or kind not in ("text/plain", "text/html") or safe_mime.filename(part)
                or part.get_content_disposition() == "attachment"):
            continue
        try:
            content = _decode(part.get_payload(decode=True) or b"", part.get_content_charset())
        except (LookupError, ValueError, AssertionError):
            continue
        if kind == "text/plain" and plain is None:
            plain = content
        elif kind == "text/html" and page is None:
            page = content
    return plain, page


def body(raw: bytes, remote: bool = False, formatted: bool = True) -> tuple[str, bool]:
    """(HTML of the text, whether it wants pictures of other servers). Not formatted: plain text only."""
    msg = F.parse(raw)
    plain, page = _texts(msg)
    if page is not None and formatted:
        clean = _Clean(_pictures(msg), remote)
        clean.feed(page[:MAX_BODY])
        clean.close()
        return "".join(clean.out), clean.has_remote
    if plain is None:
        from gw.quarantine.view import view

        plain = view(raw).text
    return f'<pre class="plain">{html.escape(plain[:MAX_BODY])}</pre>', False


def source(raw: bytes, headers_only: bool = False) -> tuple[str, bool]:
    """(the message as it came, as text; whether it was cut)."""
    if headers_only:
        raw = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0]
    return _decode(raw[:MAX_RAW]), len(raw) > MAX_RAW
