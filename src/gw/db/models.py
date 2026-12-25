"""Stage 1a tables (PLAN.md §7). Other tables arrive with their stages, each by migration.

Types are portable (PostgreSQL in production, SQLite in unit tests). Times are UTC;
the console converts to МСК.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, validates


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (CheckConstraint("direction IN ('in', 'out')", name="ck_messages_direction"),)

    gw_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    port: Mapped[int] = mapped_column(Integer)
    # Direction comes from the receiving port only: mail.port_in → "in", mail.port_out → "out" (PLAN.md §4).
    direction: Mapped[str] = mapped_column(String(3))
    client_ip: Mapped[str | None] = mapped_column(String(45))
    env_from: Mapped[str | None] = mapped_column(String(998), index=True)
    size: Mapped[int | None] = mapped_column(BigInteger)
    path: Mapped[str | None] = mapped_column(Text)
    # Postfix queue id of the filter run (stage 1b): a retry of the same queue file keeps its gw_id.
    queue_id: Mapped[str | None] = mapped_column(String(32), index=True)
    outcome: Mapped[str | None] = mapped_column(String(32))
    # ADR-0025: as received, before the rules; None: not kept or erased, "": the message has none.
    subject: Mapped[str | None] = mapped_column(Text)

    recipients: Mapped[list[Recipient]] = relationship(back_populates="message", cascade="all, delete-orphan")


class Recipient(Base):
    __tablename__ = "recipients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gw_id: Mapped[str] = mapped_column(ForeignKey("messages.gw_id", ondelete="CASCADE"), index=True)
    address: Mapped[str] = mapped_column(String(320), index=True)
    status: Mapped[str] = mapped_column(String(32), default="pending", server_default="pending")

    message: Mapped[Message] = relationship(back_populates="recipients")


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text)  # JSON-encoded
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128))


class Audit(Base):
    __tablename__ = "audit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64))
    object: Mapped[str] = mapped_column(String(256))
    old_value: Mapped[str | None] = mapped_column(Text)
    new_value: Mapped[str | None] = mapped_column(Text)

    @validates("actor", "object")
    def _fit(self, name: str, value: str) -> str:
        """An address may be longer than the column: PostgreSQL would refuse the whole change."""
        return value[:self.__table__.c[name].type.length] if value else value


class AdAddress(Base):
    """Addresses that have a mailbox, as of the last successful AD download (stage 1b, ADR-0010)."""

    __tablename__ = "ad_addresses"

    address: Mapped[str] = mapped_column(String(320), primary_key=True)  # lower-case
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    owner_dn: Mapped[str | None] = mapped_column(String(1024), index=True)  # stage 3: aliases of one owner


class AdUnknown(Base):
    """First time an address that is not in the list was asked for: 550 only after a later download."""

    __tablename__ = "ad_unknown"

    address: Mapped[str] = mapped_column(String(320), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AdSyncState(Base):
    """One row (id=1): how the last AD download went."""

    __tablename__ = "ad_sync_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    address_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class Verdict(Base):
    """Result of one check for one message (stage 2). Rules (stage 3) read these; the filter writes them."""

    __tablename__ = "verdicts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gw_id: Mapped[str] = mapped_column(ForeignKey("messages.gw_id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(32))  # antivirus | spam | spf | dkim | dmarc | mime
    result: Mapped[str] = mapped_column(String(32))  # e.g. clean, virus, pass, fail, broken, not_checked
    score: Mapped[float | None] = mapped_column()
    detail: Mapped[str | None] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# Stage 3–4 tables live in their own module; importing it registers them on Base.metadata.
from gw.db import models_console, models_model, models_rejects, models_rules, models_senders  # noqa: E402, F401
