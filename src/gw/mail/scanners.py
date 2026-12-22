"""Content checks of the filter (stage 2): ClamAV (clamd INSTREAM), SpamAssassin (spamd SYMBOLS), MIME.

Each function returns a ``Result`` or raises ``CheckUnavailable``. The filter turns an unavailable
check into exit 75 (the message waits in the Postfix queue) — never into "clean".
"""

from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass, field
from email import errors
from typing import Any

from gw.mail import safe_mime

CLAMD = ("127.0.0.1", 3310)
SPAMD = ("127.0.0.1", 783)
CHUNK = 64 * 1024
# clamd.conf has AlertExceedsMax yes: content above MaxFileSize/MaxScanSize/archive limits is reported
# under this name instead of a silent OK. Not scanned in full is not "clean": the verdict is "partial".
LIMITS_EXCEEDED = "Heuristics.Limits.Exceeded"

# "broken": the structure cannot be trusted — the parts other checks and rules see may not be the
# parts the mail client shows. Such a message is held until the rules stage.
STRUCTURE_DEFECTS = (
    errors.NoBoundaryInMultipartDefect,
    errors.StartBoundaryNotFoundDefect,
    errors.MultipartInvariantViolationDefect,
    errors.FirstHeaderLineIsContinuationDefect,
    errors.MissingHeaderBodySeparatorDefect,
)
# Two Content-Type or Content-Transfer-Encoding headers in one part are "broken" too: clients disagree
# on which one wins.
# "defects": every other defect Python reports, e.g. sloppy but readable — decoders (ours and mail
# clients') still get the content: base64 without padding or with stray characters, a missing
# closing boundary, an unknown charset. Common in ordinary mail, so recorded in the verdict, never held.


class CheckUnavailable(Exception):
    """The check could not give an answer (service down, timeout, protocol error)."""


@dataclass(frozen=True)
class Result:
    source: str
    result: str
    score: float | None = None
    detail: str | None = None
    data: Any = field(default=None, compare=False, repr=False)  # for the rules, not stored


def _connect(addr: tuple[str, int], timeout: float) -> socket.socket:
    try:
        return socket.create_connection(addr, timeout=timeout)
    except OSError as exc:
        raise CheckUnavailable(f"{addr[0]}:{addr[1]}: {exc}") from exc


def _read_all(sock: socket.socket) -> bytes:
    out = bytearray()
    while True:
        chunk = sock.recv(CHUNK)
        if not chunk:
            return bytes(out)
        out += chunk


def clamav(raw: bytes, timeout: float, addr: tuple[str, int] = CLAMD) -> Result:
    try:
        with _connect(addr, timeout) as s:
            s.sendall(b"zINSTREAM\0")
            for i in range(0, len(raw), CHUNK):
                part = raw[i : i + CHUNK]
                s.sendall(struct.pack("!I", len(part)) + part)
            s.sendall(struct.pack("!I", 0))
            reply = _read_all(s).rstrip(b"\0\n").decode("utf-8", errors="replace")
    except (OSError, TimeoutError) as exc:
        raise CheckUnavailable(f"clamd: {exc}") from exc
    if reply.endswith(" FOUND"):
        name = reply.removeprefix("stream: ").removesuffix(" FOUND")
        if name.startswith(LIMITS_EXCEEDED):  # AlertExceedsMax: part of the message was not scanned
            return Result("antivirus", "partial", detail=name)
        return Result("antivirus", "virus", detail=name)
    if reply.endswith(": OK"):
        return Result("antivirus", "clean")
    raise CheckUnavailable(f"clamd answered: {reply[:200]}")


def spamassassin(raw: bytes, timeout: float, max_size: int, addr: tuple[str, int] = SPAMD) -> Result:
    if len(raw) > max_size:
        return Result("spam", "skipped", detail=f"larger than {max_size // 1024} KB")
    head = f"SYMBOLS SPAMC/1.5\r\nContent-length: {len(raw)}\r\n\r\n".encode()
    try:
        with _connect(addr, timeout) as s:
            s.sendall(head + raw)
            s.shutdown(socket.SHUT_WR)
            reply = _read_all(s).decode("utf-8", errors="replace")
    except (OSError, TimeoutError) as exc:
        raise CheckUnavailable(f"spamd: {exc}") from exc
    status, _, rest = reply.partition("\r\n")
    if " 0 EX_OK" not in status:
        raise CheckUnavailable(f"spamd answered: {status[:200]}")
    headers, _, body = rest.partition("\r\n\r\n")
    score = None
    for line in headers.split("\r\n"):
        if line.lower().startswith("spam:"):
            # Spam: True ; 1000.0 / 5.0
            try:
                score = float(line.split(";", 1)[1].split("/", 1)[0])
            except (IndexError, ValueError) as exc:
                raise CheckUnavailable(f"spamd: bad Spam header {line!r}") from exc
    if score is None:
        raise CheckUnavailable("spamd: no Spam header")
    tests = ",".join(t.strip() for t in body.strip().split(",") if t.strip())
    return Result("spam", "scored", score=score, detail=tests)


def dkim_from_tests(spam: Result) -> Result:
    """DKIM of inbound mail: verified inside SpamAssassin (DKIM plugin test names)."""
    if spam.result != "scored":
        return Result("dkim", "not_checked", detail=f"spam check {spam.result}")
    tests = set((spam.detail or "").split(","))
    if "DKIM_VALID" in tests:
        aligned = "DKIM_VALID_AU" in tests
        return Result("dkim", "pass", detail="author domain aligned" if aligned else "signature valid")
    if "DKIM_INVALID" in tests:
        return Result("dkim", "fail", detail="signature invalid")
    if "DKIM_SIGNED" in tests:
        return Result("dkim", "fail", detail="signed, not verified")
    return Result("dkim", "none")


def _shape(msg) -> tuple[int, int]:
    """(number of parts, deepest nesting) without recursion."""
    parts, deepest, stack = 0, 0, [(msg, 1)]
    while stack:
        part, depth = stack.pop()
        parts += 1
        deepest = max(deepest, depth)
        if part.is_multipart():
            stack.extend((p, depth + 1) for p in part.get_payload())
    return parts, deepest


_BARE_CR = re.compile(rb"\r(?!\n)")


def _outline(msg) -> list[tuple[str, str]]:
    return [(p.get_content_type(), safe_mime.filename(p)) for p in msg.walk()]


def mime(raw: bytes, max_parts: int = 500, max_depth: int = 20) -> Result:
    """``broken`` (held in quarantine) also when a message has more parts or deeper nesting than
    the limits: such a message is a scanner bomb, not mail (stage 8, ADR-0016).

    Also when the parts depend on a lone CR: Python ends a line there, other programs do not, so they would
    see other attachments than the rules (ADR-0023)."""
    try:
        msg = safe_mime.parse(raw)
        parts, depth = _shape(msg)
        if (m := _BARE_CR.search(raw)) and _outline(msg) != _outline(
                safe_mime.parse(_BARE_CR.sub(b" ", raw))):
            return Result("mime", "broken", detail=f"BareCR (at {m.start()})")
        return _mime(msg, parts, depth, max_parts, max_depth)
    except RecursionError:  # nesting deeper than the parser can follow: a bomb, never a retry loop
        return Result("mime", "broken", detail="TooDeep (beyond the parser)")


def _mime(msg, parts: int, depth: int, max_parts: int, max_depth: int) -> Result:
    if parts > max_parts or depth > max_depth:
        what = "TooManyParts" if parts > max_parts else "TooDeep"
        return Result("mime", "broken", detail=f"{what} (parts {parts}, depth {depth})")
    broken: set[str] = set()
    tolerated: set[str] = set()
    for part in msg.walk():
        if not (part.is_multipart() or part.get_content_maintype() == "multipart"):
            try:
                part.get_content()  # decodes base64 / quoted-printable, records decoding defects
            except LookupError:  # unknown charset: clients fall back to a default one
                tolerated.add("UnknownCharset")
            except Exception as exc:  # noqa: BLE001 — never a retry loop: the message is held and visible
                broken.add(type(exc).__name__)
        if safe_mime.unreadable(part):
            broken.add("UnreadableHeader")
        for name in ("content-type", "content-transfer-encoding"):
            if len(part.get_all(name) or ()) > 1:  # clients disagree on which one wins
                broken.add(f"Duplicate-{name}")
        for d in part.defects:
            if isinstance(d, STRUCTURE_DEFECTS):
                broken.add(type(d).__name__)
            else:  # tolerated or not classified yet: recorded, never silently dropped
                tolerated.add(type(d).__name__)
    if broken:
        return Result("mime", "broken", detail=",".join(sorted(broken | tolerated)))
    if tolerated:
        return Result("mime", "defects", detail=",".join(sorted(tolerated)))
    return Result("mime", "ok")


def received_spf(raw: bytes) -> str | None:
    """Value of our own ``Received-SPF``: the policy service puts it above the Received line of this gateway.

    One below that line came with the message and proves nothing."""
    head = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0]
    for line in head.split(b"\n"):
        if line.lower().startswith(b"received:"):
            return None
        if line.lower().startswith(b"received-spf:"):
            return line.split(b":", 1)[1].strip().decode("utf-8", errors="replace")
    return None


def spf_from_header(raw: bytes) -> Result:
    value = received_spf(raw)
    if value is None:
        return Result("spf", "none", detail="no Received-SPF header")
    return Result("spf", value.split(" ", 1)[0].lower(), detail=value[:300])
