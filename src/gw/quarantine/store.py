"""Quarantine (stage 4, ADR-0012): encrypted message files, one item per recipient, release and delete.

* file ``<dir>/YYYY/MM/<gw_id>.bin`` = ``MKMG1`` + 12-byte nonce + AES-256-GCM(message), gw_id as AAD;
* the key is ``/etc/mkmg/mail.key`` (32 random bytes, created by install.sh, never in git);
* an item is held until released, deleted or expired; the file goes when no item holds it any more;
* release re-submits the original to that one recipient (``sendmail -G -i``, header ``X-MKMG-Released``);
  rules are not evaluated again; a virus is released only with an explicit administrator flag;
* every release and delete is a separate record in ``actions_log`` (PLAN.md §7).
"""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models import Message, utcnow
from gw.db.models_rules import ActionLog, QuarantineItem
from gw.mail.subject import clean
from gw.settings import SettingsService

log = logging.getLogger("mkmg.quarantine")
MAGIC = b"MKMG1"
KINDS = ("spam", "virus", "attachment")
SENDMAIL = "/usr/sbin/sendmail"
DEFAULT_KEY_FILE = "/etc/mkmg/mail.key"


class QuarantineError(Exception):
    """The item cannot be acted on (wrong state, virus without the flag, missing file)."""


@dataclass(frozen=True)
class Vault:
    """Where quarantine files live and how they are encrypted."""

    directory: Path
    key: bytes

    @classmethod
    def from_files(cls, data_dir: str, key_file: str = DEFAULT_KEY_FILE) -> Vault:
        raw = Path(key_file).read_bytes()
        key = raw if len(raw) == 32 else bytes.fromhex(raw.decode().strip())
        if len(key) != 32:
            raise QuarantineError(f"{key_file}: expected 32 bytes (or 64 hex digits)")
        return cls(Path(data_dir) / "quarantine", key)

    def path_for(self, gw_id: str, at: datetime) -> Path:
        return self.directory / f"{at:%Y}" / f"{at:%m}" / f"{gw_id}.bin"

    def write(self, path: Path, gw_id: str, raw: bytes) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if path.exists():
            return  # an earlier attempt already stored it (same gw_id, same message)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        nonce = os.urandom(12)
        data = MAGIC + nonce + AESGCM(self.key).encrypt(nonce, raw, gw_id.encode())
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(path)

    def read(self, path: Path, gw_id: str) -> bytes:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        data = path.read_bytes()
        if not data.startswith(MAGIC):
            raise QuarantineError(f"{path}: not a quarantine file")
        nonce, body = data[len(MAGIC):len(MAGIC) + 12], data[len(MAGIC) + 12:]
        try:
            return AESGCM(self.key).decrypt(nonce, body, gw_id.encode())
        except InvalidTag as exc:
            raise QuarantineError(f"{path}: cannot be decrypted (wrong key or damaged file)") from exc


def retention_days(s: SettingsService, kind: str) -> int:
    return s.get("quarantine.virus_retention_days" if kind == "virus" else "quarantine.retention_days")


def put(session: Session, vault: Vault, gw_id: str, raw: bytes, entries: list[tuple[str, str]],
        sender: str, subject: str, score: float | None | dict[str, float | None],
        now: datetime | None = None) -> list[QuarantineItem]:
    """Store the message once and add an item per (recipient, kind); repeated calls add nothing twice.
    ``score``: one for all, or by recipient (the points of the rules differ)."""
    msg = session.get(Message, gw_id)
    received = msg.received_at if msg is not None else None
    if received is not None and received.tzinfo is None:
        received = received.replace(tzinfo=UTC)  # SQLite returns naive UTC
    # dates count from the moment the gateway received the message, not from a later retry
    now = now or received or utcnow()
    path = vault.path_for(gw_id, now)
    vault.write(path, gw_id, raw)
    s = SettingsService(session)
    out = []
    for recipient, kind in entries:
        if kind not in KINDS:
            raise QuarantineError(f"unknown quarantine kind {kind!r}")
        row = session.scalars(select(QuarantineItem).where(
            QuarantineItem.gw_id == gw_id, QuarantineItem.recipient == recipient,
            QuarantineItem.kind == kind)).first()
        if row is None:
            row = QuarantineItem(gw_id=gw_id, recipient=recipient, kind=kind, path=str(path),
                                 subject=clean(subject), sender=sender,
                                 score=score.get(recipient) if isinstance(score, dict) else score,
                                 created_at=now, state="held",
                                 expires_at=now + timedelta(days=retention_days(s, kind)))
            session.add(row)
        out.append(row)
    session.commit()
    return out


def _log(session: Session, actor: str, action: str, item: QuarantineItem, detail: str = "") -> None:
    session.add(ActionLog(actor=actor, action=action, gw_id=item.gw_id, recipient=item.recipient,
                          detail=f"{item.kind}; item {item.id}" + (f"; {detail}" if detail else "")))


def _drop_file_if_unused(session: Session, item: QuarantineItem) -> None:
    """After the commit: a file is never gone while an item is still held, and of two recipients handled at
    the same time the later one removes it."""
    left = session.scalars(select(QuarantineItem.id).where(
        QuarantineItem.path == item.path, QuarantineItem.state == "held")).first()
    if left is None:
        _unlink(item.path)


def _unlink(path: str) -> None:
    """What was done to the message is done: a file that cannot go now goes with a later daily run."""
    try:
        Path(path).unlink(missing_ok=True)
    except OSError as exc:
        log.warning("quarantine file not removed, will be tried again: %s", exc)


def _held(session: Session, item_id: int) -> QuarantineItem:
    """The item, locked until the end of the transaction and read anew: of two people (or two clicks) at once
    the second one waits here and then sees that the message is handled."""
    item = session.get(QuarantineItem, item_id, with_for_update=True, populate_existing=True)
    if item is None:
        raise QuarantineError(f"no quarantine item {item_id}")
    if item.state != "held":
        raise QuarantineError(f"item {item_id} is already {item.state}")
    return item


def release(session: Session, vault: Vault, item_id: int, actor: str, allow_virus: bool = False,
            sendmail: str = SENDMAIL, run=subprocess.run) -> QuarantineItem:
    from gw.mail.filter import add_headers  # filter imports rules → quarantine; avoid the cycle

    item = _held(session, item_id)
    if item.kind == "virus" and not allow_virus:
        raise QuarantineError(
            "A message with a virus is released only by an administrator who ticks the confirmation box")
    raw = vault.read(Path(item.path), item.gw_id)
    msg = session.get(Message, item.gw_id)
    sender = msg.env_from if msg is not None and msg.env_from is not None else item.sender
    out = add_headers(raw, [("X-MKMG-ID", item.gw_id),
                            ("X-MKMG-Released", f"{item.kind} quarantine, by {actor}")])
    done = run([sendmail, "-G", "-i", "-f", sender, "--", item.recipient], input=out, capture_output=True,
               timeout=120, check=False)
    if done.returncode != 0:
        err = done.stderr.decode(errors="replace")[:300]
        raise QuarantineError(f"sendmail exit {done.returncode}: {err}")
    item.state, item.changed_at = "released", utcnow()
    _log(session, actor, "release", item)
    session.commit()
    _drop_file_if_unused(session, item)
    return item


def delete(session: Session, item_id: int, actor: str) -> QuarantineItem:
    item = _held(session, item_id)
    item.state, item.changed_at = "deleted", utcnow()
    _log(session, actor, "delete", item)
    session.commit()
    _drop_file_if_unused(session, item)
    return item


def purge(session: Session, now: datetime | None = None) -> int:
    """Expire items past their date and remove files nobody holds. Returns the number expired."""
    now = now or utcnow()
    items = list(session.scalars(select(QuarantineItem).where(
        QuarantineItem.state == "held", QuarantineItem.expires_at < now)
        .with_for_update(skip_locked=True)))
    for item in items:
        item.state, item.changed_at = "expired", now
        _log(session, "system", "expire", item)
    session.commit()
    for item in items:
        _drop_file_if_unused(session, item)
    # what an earlier call could not remove; an item changed just now is the business of its own call
    held = select(QuarantineItem.path).where(QuarantineItem.state == "held")
    for path in session.scalars(select(QuarantineItem.path).distinct().where(
            QuarantineItem.path.not_in(held), QuarantineItem.changed_at < now - timedelta(hours=12))):
        _unlink(path)
    return len(items)


def original(session: Session, vault: Vault, item_id: int) -> bytes:
    item = session.get(QuarantineItem, item_id)
    if item is None or item.state != "held":
        raise QuarantineError(f"item {item_id} is not held")
    return vault.read(Path(item.path), item.gw_id)
