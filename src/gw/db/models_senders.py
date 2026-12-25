"""Senders of outgoing mail over their limit (ADR-0046)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from gw.db.models import Base


class SenderBlock(Base):
    __tablename__ = "sender_blocks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sender: Mapped[str] = mapped_column(String(320), unique=True)  # envelope sender, lower-case
    action: Mapped[str] = mapped_column(String(8))  # delay | block
    since: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    recipients: Mapped[int] = mapped_column(Integer)  # the limit that was in force
    minutes: Mapped[int] = mapped_column(Integer)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
