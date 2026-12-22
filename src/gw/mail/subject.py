"""The subject of a message for the Tracking Center (ADR-0025): read, kept for a time, erased.

Personal data: it goes to the database only, never to the journal, the audit or the metrics."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from gw.db.models import Message, utcnow
from gw.db.models_rules import QuarantineItem
from gw.mail.safe_mime import parse_headers
from gw.settings import SettingsService

MAX_CHARS = 500
MAX_RAW = 16 * 1024  # of the header itself: more is not a subject anyone reads
_END = re.compile(rb"\r?\n\r?\n")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")  # PostgreSQL refuses a NUL


def clean(text: str) -> str:
    """One line that any UTF-8 database takes."""
    errors = "surrogateescape" if _bytes_only(text) else "replace"
    text = text.encode("utf-8", errors).decode("utf-8", "replace")
    return one_line(_CONTROL.sub(" ", text))[:MAX_CHARS]


def one_line(text: str) -> str:
    """The same letters written in two ways (й as one sign or as и with a mark) are one text."""
    return " ".join(unicodedata.normalize("NFC", text).split())


def _bytes_only(text: str) -> bool:
    """True when every surrogate stands for a raw byte of the message (surrogateescape)."""
    return all(0xDC80 <= ord(c) <= 0xDCFF for c in text if 0xD800 <= ord(c) <= 0xDFFF)


def read(raw: bytes) -> str:
    """The first Subject, decoded; "" when there is none."""
    end = _END.search(raw)
    msg = parse_headers(raw if end is None else raw[: end.end()])
    for name, value in msg.raw_items():
        if name.lower() != "subject":
            continue
        value = clean_raw(str(value))
        try:
            return clean(str(msg.policy.header_factory(name, value)))
        except Exception:  # noqa: BLE001 — a broken header is shown as it came
            return clean(value)
    return ""


def clean_raw(value: str) -> str:
    """Unencoded UTF-8 in the header (SMTPUTF8 and careless senders) as text, before the parser spoils it."""
    value = value[:MAX_RAW]
    if not _bytes_only(value):
        return value
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def keep(session: Session, gw_id: str, raw: bytes) -> None:
    """Store the subject. Whatever goes wrong here, the message goes on without it."""
    try:
        if SettingsService(session).get("tracking.subject") != "on":
            return
        session.execute(update(Message).where(Message.gw_id == gw_id).values(subject=read(raw)))
        session.commit()
    except Exception:  # noqa: BLE001 — never a reason to delay mail; the time limit (BaseException) still works
        session.rollback()


def purge(session: Session, now: datetime | None = None) -> int:
    """Erase subjects past their time (all of them when keeping is off). Held quarantine items keep theirs."""
    s = SettingsService(session)
    now = now or utcnow()
    days = s.get("tracking.subject_days") if s.get("tracking.subject") == "on" else 0
    before = now - timedelta(days=days)
    n = session.execute(update(Message).where(Message.subject.is_not(None), Message.received_at < before)
                        .values(subject=None)).rowcount or 0
    n += session.execute(update(QuarantineItem).where(
        QuarantineItem.state != "held", QuarantineItem.subject != "", QuarantineItem.created_at < before)
        .values(subject="")).rowcount or 0
    session.commit()
    return n
