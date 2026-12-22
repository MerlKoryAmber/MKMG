"""What the rules look at: envelope, verdicts of the checks, headers, attachments, time of receipt.

Built once per message; rules are then evaluated per recipient (PLAN.md §5.3).
"""

from __future__ import annotations

import email
import email.policy
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage


@dataclass(frozen=True)
class Archive:
    """What the archive check found in an attachment (ADR-0023)."""

    files: tuple[str, ...] = ()  # with the path inside; a file of an archive in it: "inner.zip/a.exe"
    encrypted: bool = False
    partial: bool = False  # damaged, unknown format or a limit: not everything was seen


@dataclass(frozen=True)
class Attachment:
    filename: str  # "" when the part has no name
    content_type: str  # lower-case, e.g. application/pdf
    archive: Archive | None = None


@dataclass(frozen=True)
class Verdict:
    result: str
    score: float | None = None
    detail: str | None = None


@dataclass(frozen=True)
class Facts:
    direction: str  # in | out
    sender: str  # envelope MAIL FROM, "" for the null sender
    client_ip: str | None
    verdicts: dict[str, Verdict]
    headers: tuple[tuple[str, str], ...]  # (lower-case name, decoded value), in order
    attachments: tuple[Attachment, ...]
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    # personal welcome/block list of the recipient being evaluated (ADR-0013 п. 7): −100 / +100
    score_adjust: float = 0.0
    size: int = 0  # bytes, as received
    archives: dict[str, Archive] = field(default_factory=dict, compare=False)  # by ``key_of``

    @property
    def spam_score(self) -> float | None:
        v = self.verdicts.get("spam")
        if v is None or v.result != "scored" or v.score is None:
            return None
        return v.score + self.score_adjust + ((self.kam_score or 0.0) if self.direction == "in" else 0.0)

    @property
    def kam_score(self) -> float | None:
        """What the KAM rules add (ADR-0022); None unless "KAM rules" is on and the check answered."""
        v = self.verdicts.get("kam")
        return v.score if v is not None and v.result == "scored" else None

    @property
    def dnsbl_score(self) -> float | None:
        """Sum of the blocklist weights (ADR-0020); None when the filter did not ask the lists."""
        v = self.verdicts.get("dnsbl")
        if v is None or v.result not in ("listed", "clean", "error") or v.score is None:
            return None
        return v.score

    def result(self, source: str) -> str | None:
        v = self.verdicts.get(source)
        return v.result if v is not None else None

    def header_values(self, name: str) -> list[str]:
        name = name.lower()
        return [value for n, value in self.headers if n == name]

    @property
    def subject(self) -> str:
        values = self.header_values("subject")
        return values[0] if values else ""


def parse(raw: bytes) -> EmailMessage:
    return email.message_from_bytes(raw, policy=email.policy.default)


def _headers(msg: EmailMessage) -> tuple[tuple[str, str], ...]:
    out = []
    for name, value in msg.raw_items():
        try:
            text = str(msg.policy.header_factory(name, value))
        except Exception:  # noqa: BLE001 — a broken header is matched as raw text, never skipped
            text = str(value)
        out.append((name.lower(), " ".join(text.split())))
    return tuple(out)


def payload(part: EmailMessage) -> bytes:
    data = part.get_payload(decode=True)
    return data if isinstance(data, bytes) else b""


def key_of(filename: str, data: bytes) -> str:
    """Finds the attachment again after other changes of the message (its number may be another one then)."""
    return hashlib.sha256(filename.encode("utf-8", "surrogatepass") + b"\0" + data).hexdigest()


def attachments_of_part(part: EmailMessage, archives: dict[str, Archive] | None = None) -> Attachment | None:
    """The part as an attachment, or None when it is message text (unnamed text/plain or text/html)."""
    try:
        name = part.get_filename() or ""
    except Exception:  # noqa: BLE001 — undecodable name parameter
        name = str(part.get_param("name", "") or "")
    ctype = part.get_content_type().lower()
    if not name and ctype in ("text/plain", "text/html") and part.get_content_disposition() != "attachment":
        return None
    return Attachment(name, ctype, archives.get(key_of(name, payload(part))) if archives else None)


def attachments_of(msg: EmailMessage, archives: dict[str, Archive] | None = None) -> tuple[Attachment, ...]:
    """Every leaf part that is not the message text: named parts and non-text parts."""
    found = (attachments_of_part(p, archives) for p in msg.walk() if not p.is_multipart())
    return tuple(a for a in found if a is not None)


def build(raw: bytes, direction: str, sender: str, client_ip: str | None, verdicts: dict[str, Verdict],
          received_at: datetime | None = None, archives: dict[str, Archive] | None = None) -> Facts:
    msg = parse(raw)
    return Facts(direction=direction, sender=sender or "", client_ip=client_ip, verdicts=verdicts,
                 headers=_headers(msg), attachments=attachments_of(msg, archives), archives=archives or {},
                 received_at=received_at or datetime.now(UTC), size=len(raw))
