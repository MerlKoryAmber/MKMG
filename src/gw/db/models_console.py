"""Stage 5 tables (ADR-0013): console users, web sessions, personal welcome/block lists."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column

from gw.db.models import Base, utcnow


class ConsoleUser(Base):
    """A local console account. Roles: admin, qmanager, audit, helpdesk."""

    __tablename__ = "console_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)  # lower-case
    role: Mapped[str] = mapped_column(String(16))
    pw_hash: Mapped[str] = mapped_column(String(256))  # scrypt$n$r$p$salt_hex$hash_hex
    language: Mapped[str | None] = mapped_column(String(8))  # None: setting ui.default_language
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    comment: Mapped[str] = mapped_column(String(256), default="")
    second_factor: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())  # MK 2FA
    mfa_login: Mapped[str] = mapped_column(String(128), default="", server_default="")  # empty: the name
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WebSession(Base):
    """A signed-in browser. Only the SHA-256 of the cookie token is stored."""

    __tablename__ = "web_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))  # console | portal
    user_name: Mapped[str] = mapped_column(String(320), index=True)
    role: Mapped[str] = mapped_column(String(16))  # a console role, or "user" for the portal
    owner_dn: Mapped[str | None] = mapped_column(String(1024))  # portal: the AD object whose addresses count
    csrf: Mapped[str] = mapped_column(String(64))
    language: Mapped[str] = mapped_column(String(8), default="en")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class UserList(Base):
    """Personal welcome/block list entry of one mailbox owner (PLAN.md §5.3; ADR-0013 п. 7)."""

    __tablename__ = "user_lists"
    __table_args__ = (UniqueConstraint("owner", "kind", "pattern"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner: Mapped[str] = mapped_column(String(1024), index=True)  # owner DN (lower-case) or an address
    kind: Mapped[str] = mapped_column(String(8))  # welcome | block
    pattern: Mapped[str] = mapped_column(String(320))  # address, domain or *.domain; lower-case
    created_by: Mapped[str] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiKey(Base):
    """A key of the quarantine API (ADR-0042). Only the SHA-256 of the key is stored."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scope: Mapped[str] = mapped_column(String(8))  # user: only the mailbox named in the request | all
    can_view: Mapped[bool] = mapped_column(Boolean)
    can_release: Mapped[bool] = mapped_column(Boolean)
    can_delete: Mapped[bool] = mapped_column(Boolean)
    networks: Mapped[str] = mapped_column(Text, default="")  # addresses it works from; empty: any
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ip: Mapped[str | None] = mapped_column(String(64))
