"""Stage 3–4 tables: rules (PLAN.md §5, §7; ADR-0012), quarantine, actions log, AD owners and groups."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from gw.db.models import Base, utcnow


class ObjectGroup(Base):
    """Named set of objects used by rules: who / what / when. Items inside are OR-linked."""

    __tablename__ = "object_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    kind: Mapped[str] = mapped_column(String(8))  # who | what | when
    description: Mapped[str] = mapped_column(Text, default="")
    # any | all | not_all | none: how many of the items must match (ADR-0034)
    mode: Mapped[str] = mapped_column(String(8), default="any", server_default="any")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128), default="")

    items: Mapped[list[ObjectItem]] = relationship(back_populates="group", cascade="all, delete-orphan",
                                                   order_by="ObjectItem.id")


class ObjectItem(Base):
    __tablename__ = "object_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("object_groups.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    value: Mapped[Any] = mapped_column(JSON)  # a string or a small mapping, per type (gw.rules.objects)

    group: Mapped[ObjectGroup] = relationship(back_populates="items")


class Rule(Base):
    """Current state of a rule; ``body`` holds from/to/what/when (group names) and actions."""

    __tablename__ = "rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    direction: Mapped[str] = mapped_column(String(4))  # in | out | both
    priority: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    body: Mapped[Any] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128), default="")


class RuleVersion(Base):
    """Every saved state of a rule (who, when, full content), so a hit can be traced to what matched."""

    __tablename__ = "rule_versions"
    __table_args__ = (UniqueConstraint("rule_id", "version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[int] = mapped_column(ForeignKey("rules.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    snapshot: Mapped[Any] = mapped_column(JSON)  # name, direction, priority, enabled, body
    actor: Mapped[str] = mapped_column(String(128))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuleHit(Base):
    __tablename__ = "rule_hits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gw_id: Mapped[str] = mapped_column(ForeignKey("messages.gw_id", ondelete="CASCADE"), index=True)
    recipient: Mapped[str] = mapped_column(String(320))
    rule_id: Mapped[int | None] = mapped_column(Integer)  # no FK: a deleted rule keeps its history
    rule_name: Mapped[str] = mapped_column(String(128))
    rule_version: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(32))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class QuarantineItem(Base):
    """One quarantined message for one recipient. The message file is shared by all its items."""

    __tablename__ = "quarantine_items"
    __table_args__ = (UniqueConstraint("gw_id", "recipient", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gw_id: Mapped[str] = mapped_column(ForeignKey("messages.gw_id", ondelete="CASCADE"), index=True)
    recipient: Mapped[str] = mapped_column(String(320), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # spam | virus | attachment
    path: Mapped[str] = mapped_column(Text)
    subject: Mapped[str] = mapped_column(Text, default="")
    sender: Mapped[str] = mapped_column(String(998), default="")
    score: Mapped[float | None] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # held | released | deleted | expired
    state: Mapped[str] = mapped_column(String(16), default="held", index=True)
    reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # opened (ADR-0036)
    # opened by the owner of the mailbox, not by an administrator: no letter names it any more (ADR-0040)
    owner_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ActionLog(Base):
    """Who did what to a message (release and delete are separate actions; PLAN.md §7)."""

    __tablename__ = "actions_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(320))
    action: Mapped[str] = mapped_column(String(32))
    gw_id: Mapped[str | None] = mapped_column(String(32), index=True)
    recipient: Mapped[str | None] = mapped_column(String(320))
    detail: Mapped[str | None] = mapped_column(Text)


class AdOwner(Base):
    """A directory object that owns mailbox addresses (user, shared mailbox, group with mail)."""

    __tablename__ = "ad_owners"

    dn: Mapped[str] = mapped_column(String(1024), primary_key=True)  # lower-case
    sam: Mapped[str | None] = mapped_column(String(256), index=True)  # lower-case
    upn: Mapped[str | None] = mapped_column(String(320), index=True)  # lower-case


class AdGroupMember(Base):
    """Owner ↔ group, nested membership already expanded at download time."""

    __tablename__ = "ad_group_members"

    group_dn: Mapped[str] = mapped_column(String(1024), primary_key=True)  # lower-case
    owner_dn: Mapped[str] = mapped_column(String(1024), primary_key=True)  # lower-case
    group_name: Mapped[str] = mapped_column(String(256), index=True)  # cn, lower-case
