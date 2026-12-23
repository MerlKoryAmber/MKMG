"""Attachments shown in the quarantine (ADR-0037): what can be shown, the call of the service, the page of it.

The file is opened by ``preview_worker`` in a service of its own, never here. Its answer is not trusted
either: text is escaped, a picture must be a picture, and the page goes into the sandboxed frame of
``web/mailbox``.
"""

from __future__ import annotations

import base64
import contextlib
import html
import json
import re
import socket
import threading
import time
from collections.abc import Callable

from gw.i18n import N_, tr

SOCKET = "/run/mkmg-preview.sock"
SECONDS = 25  # the service itself stops a file after 20
WAIT_SECONDS = 10
MAX_ANSWER = 24 * 1024 * 1024
MAX_HEAD = 4 * 1024 * 1024  # the part with the text: JSON takes far more memory than its length
MAX_CELLS, MAX_BLOCKS, MAX_CHARS = 40_000, 6_000, 1_000_000  # of an answer: more than the service gives
_turn = threading.BoundedSemaphore(2)  # files opened at once: the gateway has mail to do
_queue = threading.BoundedSemaphore(8)  # with those who wait: the threads of the console are for everybody

PICTURES = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")
OFFICE = re.compile(r"\.(do[ct][xm]?|xl[st][xm]?)$", re.I)
TABLE = re.compile(r"\.(csv|tsv)$", re.I)
# programs that are text: not shown, as any other program
PROGRAM = re.compile(
    r"\.(exe|com|scr|pif|cpl|dll|ms[ip]|jar|p[lm]|php|bat|cmd|vb[se]?|jse?|ws[fhc]|hta|ps[12]|psm1|reg|sct|inf|lnk|url"
    r"|scf|sh|py)$", re.I)
NOT_TEXT = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")

WHY = {
    "broken": N_("This file cannot be shown: it is damaged or of an unknown kind."),
    "password": N_("The file is protected with a password."),
    "big": N_("The file is too large to be shown."),
    "busy": N_("Other files are being opened now. Try again in a minute."),
    "service": N_("The preview service does not answer. Try again later."),
    "off": N_("This file is not shown."),
}


def kind_of(name: str, data: bytes) -> str:
    """How to show a file, by what is in it; "" — not at all."""
    if PROGRAM.search(name.strip()) or not data:
        return ""
    if data.startswith(PICTURES) or data[:2] == b"BM" and data[6:10] == b"\0" * 4 or (
            data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        return "image"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        return "office" if OFFICE.search(name.strip()) else ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or not NOT_TEXT.search(data[:8192]):
        return "table" if TABLE.search(name.strip()) else "text"
    return ""


class Busy(Exception):
    pass


@contextlib.contextmanager
def turn():
    """Taken before the message is read: a large one is a lot of memory too."""
    if not _queue.acquire(blocking=False):
        raise Busy
    try:
        if not _turn.acquire(timeout=WAIT_SECONDS):
            raise Busy
        try:
            yield
        finally:
            _turn.release()
    finally:
        _queue.release()


def ask_service(request: bytes) -> bytes:
    until = time.monotonic() + SECONDS
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(SECONDS)
        s.connect(SOCKET)
        s.sendall(request)
        got = bytearray()
        while chunk := s.recv(65536):
            got += chunk
            if len(got) > MAX_ANSWER:
                raise ValueError("answer too long")
            if (left := until - time.monotonic()) <= 0:
                raise TimeoutError("answer too slow")
            s.settimeout(left)
    return bytes(got)


def page(name: str, data: bytes, lang: str, max_mb: int, ask: Callable[[bytes], bytes] | None = None) -> str:
    """The HTML of the frame for one attachment; within ``turn``."""
    kind = kind_of(name, data)
    if not kind:
        return _note(tr(WHY["off"], lang))
    if len(data) > max_mb * 1024 * 1024:
        return _note(tr(WHY["big"], lang))
    try:
        job = json.dumps({"kind": kind, "size": len(data), "ru": lang == "ru"}).encode()
        head, _, body = (ask or ask_service)(job + b"\n" + data).partition(b"\n")
        if not head:  # killed: too much memory or time
            return _note(tr(WHY["broken"], lang))
        if len(head) > MAX_HEAD:
            raise ValueError("answer too large")
        return _page(json.loads(head), body, kind, lang).encode("utf-8", "replace").decode()
    except Exception:  # noqa: BLE001 — the answer may be anything
        return _note(tr(WHY["service"], lang))


def busy(lang: str) -> str:
    return _note(tr(WHY["busy"], lang))


def _measured(answer: dict) -> None:
    """Refuse an answer larger than the service ever gives, before a page is made of it."""
    blocks = answer["blocks"] if answer["kind"] == "blocks" else [answer]
    cells = chars = 0
    for b in blocks:
        for row in b.get("rows", ()):
            cells += 1 + len(row)
            chars += sum(len(str(c)) for c in row)
        chars += sum(len(str(b.get(k, ""))) for k in ("p", "sheet", "text"))
    if len(blocks) > MAX_BLOCKS or cells > MAX_CELLS or chars > MAX_CHARS:
        raise ValueError("answer too large")


def _note(text: str) -> str:
    return f'<p class="note">{html.escape(text)}</p>'


def _table(rows: list[list[str]]) -> str:
    return '<div class="wide"><table class="sheet">' + "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>"
        for r in rows) + "</table></div>"


def _page(answer: dict, body: bytes, kind: str, lang: str) -> str:
    got, out = answer["kind"], []
    _measured(answer)
    if got == "none":
        return _note(tr(WHY.get(str(answer.get("why")), WHY["broken"]), lang))
    if got == "image":
        if not body.startswith(PICTURES[:2]) or len(body) != answer["size"]:
            raise ValueError("not a picture")
        if kind == "pdf":
            out.append(_note(tr("Page 1 of %(n)s", lang) % {"n": int(answer.get("pages", 1))}))
        mime = "image/png" if body.startswith(PICTURES[0]) else "image/jpeg"
        out.append(f'<img class="{"page" if kind == "pdf" else "shot"}" alt="" '
                   f'src="data:{mime};base64,{base64.b64encode(body).decode()}">')
    elif got == "text":
        out.append(f'<pre class="plain">{html.escape(str(answer["text"]))}</pre>')
    elif got == "table":
        out.append(_table(answer["rows"]))
    elif got == "blocks":
        out.append(_note(tr("Text only: layout, pictures and macros are not shown.", lang)))
        for b in answer["blocks"]:
            if "p" in b:
                out.append(f'<p class="para">{html.escape(str(b["p"]))}</p>')
            elif "sheet" in b:
                hidden = html.escape(f' ({tr("hidden sheet", lang)})' if b["hidden"] else "")
                out.append(f'<h3>{html.escape(str(b["sheet"]))}<span class="note">{hidden}</span></h3>')
            elif b["rows"]:
                out.append(_table(b["rows"]))
        if len(out) == 1:
            out.append(_note(tr("There is no text in the document.", lang)))
    else:
        raise ValueError(got)
    if answer.get("cut"):
        out.append(_note(tr("Only the beginning is shown.", lang)))
    return "".join(out)
