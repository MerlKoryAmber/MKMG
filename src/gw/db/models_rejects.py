"""ADR-0020 tables: messages refused before they were accepted, and where the journal was last read."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from gw.db.models import Base, utcnow


class Reject(Base):
    """One refused recipient of one SMTP transaction, from the Postfix journal (NOQUEUE: reject)."""

    __tablename__ = "rejects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    service: Mapped[str] = mapped_column(String(16))  # postscreen | in | out | learn
    client_ip: Mapped[str | None] = mapped_column(String(64))
    sender: Mapped[str] = mapped_column(String(320), default="")
    recipient: Mapped[str] = mapped_column(String(320), default="")
    code: Mapped[str] = mapped_column(String(16))  # e.g. 550 5.7.1
    reason: Mapped[str] = mapped_column(Text)
    dnsbl: Mapped[str | None] = mapped_column(String(255))  # list named by postscreen, if any


class JournalCursor(Base):
    """Where a journal reader stopped (journalctl --after-cursor)."""

    __tablename__ = "journal_cursors"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    cursor: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
