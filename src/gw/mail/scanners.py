"""Content checks of the filter (stage 2): ClamAV (clamd INSTREAM), SpamAssassin (spamd SYMBOLS), MIME.

Each function returns a ``Result`` or raises ``CheckUnavailable``. The filter turns an unavailable
check into exit 75 (the message waits in the Postfix queue) — never into "clean".
"""

from __future__ import annotations

import email
import email.policy
import socket
import struct
from dataclasses import dataclass
from email import errors

CLAMD = ("127.0.0.1", 3310)
SPAMD = ("127.0.0.1", 783)
CHUNK = 64 * 1024

# MIME defects that make the structure unreliable: the parts other checks and rules see may not be
# the parts the mail client shows. Header-only cosmetic defects are not counted.
STRUCTURE_DEFECTS = (
    errors.NoBoundaryInMultipartDefect,
    errors.StartBoundaryNotFoundDefect,
    errors.CloseBoundaryNotFoundDefect,
    errors.MultipartInvariantViolationDefect,
    errors.FirstHeaderLineIsContinuationDefect,
    errors.MissingHeaderBodySeparatorDefect,
    errors.InvalidBase64PaddingDefect,
    errors.InvalidBase64CharactersDefect,
    errors.InvalidBase64LengthDefect,
)


class CheckUnavailable(Exception):
    """The check could not give an answer (service down, timeout, protocol error)."""


@dataclass(frozen=True)
class Result:
    source: str
    result: str
    score: float | None = None
    detail: str | None = None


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


def mime(raw: bytes) -> Result:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    found: list[str] = []
    for part in msg.walk():
        for d in part.defects:
            if isinstance(d, STRUCTURE_DEFECTS):
                found.append(type(d).__name__)
        if part.is_multipart() or part.get_content_maintype() == "multipart":
            continue
        try:
            part.get_content()  # decodes base64 / quoted-printable, records decoding defects
        except (LookupError, ValueError, AssertionError) as exc:
            found.append(f"{type(exc).__name__}")
        for d in part.defects:
            if isinstance(d, STRUCTURE_DEFECTS) and type(d).__name__ not in found:
                found.append(type(d).__name__)
    if found:
        return Result("mime", "broken", detail=",".join(sorted(set(found))))
    return Result("mime", "ok")


def spf_from_header(raw: bytes) -> Result:
    """The policy service prepends ``Received-SPF`` (topmost one is ours); turn it into a verdict."""
    sep = raw.find(b"\n\n")
    head = raw if sep < 0 else raw[:sep]
    for line in head.split(b"\n"):
        if line.lower().startswith(b"received-spf:"):
            value = line.split(b":", 1)[1].strip().decode("ascii", errors="replace")
            return Result("spf", value.split(" ", 1)[0].lower(), detail=value[:300])
    return Result("spf", "none", detail="no Received-SPF header")
