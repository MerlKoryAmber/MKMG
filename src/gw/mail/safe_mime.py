"""Reading a message with Python's ``email`` so that no header can stop the filter (ADR-0023).

The library raises on some headers (``filename*=idna''%ff``, an unknown charset, a stray quote…). An exception
in the filter is exit 75, on every attempt: the message would wait until the queue lifetime ends. Here such a
header is read as plain text; the MIME check calls the message broken (``unreadable``).
"""

from __future__ import annotations

import email
import re
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.policy import EmailPolicy
from urllib.parse import unquote

MIME_HEADERS = ("content-type", "content-disposition", "content-transfer-encoding")
_NAME = re.compile(r"\b(?:file)?name(?:\*\d*\*?)?\s*=\s*(\"[^\"]*\"|[^;\r\n]*)", re.IGNORECASE)
# a line of a folded header that does not begin with a space: the library refuses to write that message
_LOOSE = re.compile(r"\r\n[^ \t]|\r[^ \n\t]|\n[^ \t]")


class Unreadable(str):
    """The text of a header the library could not read."""

    __slots__ = ()


class _Policy(EmailPolicy):
    def header_fetch_parse(self, name, value):
        try:
            return super().header_fetch_parse(name, value)
        except Exception:  # noqa: BLE001 — anything can come out of the header parser
            return Unreadable("".join(str(value).splitlines()))

    def fold(self, name, value):
        try:
            text = super().fold(name, value)
            return self._as_it_was(name, value) if _LOOSE.search(text) else text
        except Exception:  # noqa: BLE001
            return self._as_it_was(name, value)

    def fold_binary(self, name, value):
        try:
            data = super().fold_binary(name, value)
            if not _LOOSE.search(data.decode("latin-1")):
                return data
        except Exception:  # noqa: BLE001, S110
            pass
        return self._as_it_was(name, value).encode("utf-8", "surrogateescape")

    def _as_it_was(self, name, value) -> str:
        lines = [x for x in re.split(r"[\r\n]+", str(value)) if x.strip()] or [""]
        return f"{name}: " + (self.linesep + " ").join(x.strip() for x in lines) + self.linesep


POLICY = _Policy()


def parse(raw: bytes) -> EmailMessage:
    return email.message_from_bytes(raw, policy=POLICY)


def parse_headers(raw: bytes) -> EmailMessage:
    """The header section only: the body and its structure are not looked at."""
    return BytesHeaderParser(policy=POLICY).parsebytes(raw)


def filename(part: EmailMessage) -> str:
    """Name of the attachment; when the library cannot decode it, as it stands in the header."""
    try:
        return part.get_filename() or ""
    except Exception:  # noqa: BLE001 — undecodable name parameter
        for header in ("content-disposition", "content-type"):
            for name, value in part.raw_items():
                if name.lower() == header and (m := _NAME.search(str(value))):
                    text = m[1].strip().strip('"')
                    return unquote(text.rpartition("''")[2] or text, errors="replace")
        return ""


def unreadable(part: EmailMessage) -> bool:
    """A header that says what the part is could not be read: mail clients may see something else in it."""
    if any(isinstance(v, Unreadable) for h in MIME_HEADERS for v in part.get_all(h) or ()):
        return True
    try:
        part.get_filename()
        part.get_param("charset")
        part.get_boundary()
    except Exception:  # noqa: BLE001
        return True
    return False
