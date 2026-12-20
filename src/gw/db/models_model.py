"""Stage 7 table (ADR-0015): labels from what people did with quarantined spam."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from gw.db.models import Base, utcnow


class Label(Base):
    """One label per message. No foreign key: a label outlives the message it was taken from."""

    __tablename__ = "labels"
    __table_args__ = (CheckConstraint("label IN ('spam', 'ham')", name="ck_labels_label"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gw_id: Mapped[str] = mapped_column(String(32), unique=True)
    label: Mapped[str] = mapped_column(String(8))  # spam | ham
    source: Mapped[str] = mapped_column(String(16))  # portal | link | cli | console — never an address
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    features: Mapped[str] = mapped_column(Text)  # JSON, gw.model.features — no message text
    features_version: Mapped[int] = mapped_column(Integer)
