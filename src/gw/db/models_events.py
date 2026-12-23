"""Queue of events for an external syslog server or SIEM (ADR-0039)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from gw.db.models import Base, utcnow


class EventOut(Base):
    """One event not sent yet: what happened is read from its own table (``ref``) when it is sent."""

    __tablename__ = "events_out"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True,
                                    autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(16))  # message | reject | quarantine | login | admin
    ref: Mapped[str] = mapped_column(String(32))  # gw_id of a message, id of the row otherwise
