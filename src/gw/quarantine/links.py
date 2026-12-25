"""Signed links of the letters about the quarantine (ADR-0012, ADR-0035; ticket).

* a message link opens one item; it ends together with the item;
* a mailbox link signs in to the quarantine portal for one address, for as long as messages are kept.

Both are an HMAC with a key derived from the quarantine key. ``quarantine.link_series`` is mixed into the
key, so a new series ends every link given out before. A link is not one-time: whoever has the letter
can use it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from gw.db.models import utcnow
from gw.db.models_console import WebSession
from gw.mail import ad
from gw.rules import store, userlists
from gw.settings import SettingsService
from gw.settings.validators import items

SERIES = "quarantine.link_series"
ACTIONS = ("release", "delete", "welcome", "block")


def _sign(mail_key: bytes, purpose: bytes, text: str) -> str:
    key = hmac.new(mail_key, purpose, hashlib.sha256).digest()
    return _b64(hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()[:18])


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))


def signing_key(mail_key: bytes, s: SettingsService) -> bytes:
    series = s.get(SERIES)
    if not series:
        return mail_key
    return hmac.new(mail_key, f"mkmg-link-series:{series}".encode(), hashlib.sha256).digest()


# --- one message -------------------------------------------------------------------------------------------
def make_token(key: bytes, item_id: int, expires: datetime) -> str:
    return _item_token(key, item_id, int(expires.timestamp()))


def _item_token(key: bytes, item_id: int, stamp: int) -> str:
    return f"{item_id}.{stamp}.{_sign(key, b'mkmg-quarantine-link-v1', f'{item_id}.{stamp}')}"


def check_token(key: bytes, token: str, now: datetime | None = None) -> int | None:
    """The item id when the token is genuine and not expired, else None."""
    try:
        item_s, stamp_s, _ = token.split(".", 2)
        item_id, stamp = int(item_s), int(stamp_s)
    except ValueError:
        return None
    if not _same(_item_token(key, item_id, stamp), token) or (now or utcnow()).timestamp() > stamp:
        return None
    return item_id


# --- a mailbox ---------------------------------------------------------------------------------------------
def make_mailbox_token(key: bytes, address: str, expires: datetime) -> str:
    return _mailbox_token(key, address, int(expires.timestamp()))


def _mailbox_token(key: bytes, address: str, stamp: int) -> str:
    name = _b64(address.encode("utf-8"))
    return f"{name}.{stamp}.{_sign(key, b'mkmg-mailbox-link-v1', f'{name}.{stamp}')}"


def check_mailbox_token(key: bytes, token: str, now: datetime | None = None) -> str | None:
    """The address when the token is genuine and not expired, else None."""
    try:
        name, stamp_s, _ = token.split(".", 2)
        address, stamp = base64.urlsafe_b64decode(name + "=" * (-len(name) % 4)).decode("utf-8"), int(stamp_s)
    except ValueError:
        return None
    if not _same(_mailbox_token(key, address, stamp), token) or (now or utcnow()).timestamp() > stamp:
        return None
    return address


# --- addresses for the letters -----------------------------------------------------------------------------
def ours(session: Session, s: SettingsService, address: str) -> bool:
    """A mailbox behind this gateway: only its owner gets letters and may use their links. Outgoing mail is
    held for foreign recipients too, and they must not release it."""
    address = address.lower().removesuffix(".")  # as the policy service does
    if address.rpartition("@")[2] not in {d.lower() for d in items(s.get("mail.relay_domains"))}:
        return False
    # where unknown recipients are told apart by a rule, a mailbox is what AD has
    return (ad.known(session, address) or not store.by_ad_list(session)
            or not store.DbDirectory(session, stale=True).list_ready())


def enabled(s: SettingsService) -> bool:
    return s.get("quarantine.link_login") == "on"


def portal_url(s: SettingsService, mail_key: bytes, address: str, now: datetime | None = None) -> str:
    """Where the owner of this mailbox opens the quarantine; empty when there is no such place."""
    base = s.get("quarantine.public_url").rstrip("/")
    if base and enabled(s):
        until = (now or utcnow()) + timedelta(days=s.get("quarantine.retention_days"))
        return f"{base}/quarantine/open/{make_mailbox_token(signing_key(mail_key, s), address, until)}"
    return f"{base}/portal/login" if base and s.get("web.portal") == "on" else ""


def item_urls(s: SettingsService, mail_key: bytes, item) -> dict[str, str]:
    """action → link of one message; all empty when links are off, no list links for a sender
    that cannot be on a list."""
    base = s.get("quarantine.public_url").rstrip("/")
    if not base or not enabled(s):
        return dict.fromkeys(ACTIONS, "")
    url = f"{base}/quarantine/{make_token(signing_key(mail_key, s), item.id, item.expires_at)}?do="
    listable = userlists.is_address(item.sender)
    return {a: url + a if a in ("release", "delete") or listable else "" for a in ACTIONS}


def revoke(session: Session, actor: str) -> int:
    """End every link given out so far and every sign-in made by one; returns the number of sign-ins."""
    SettingsService(session).set(SERIES, secrets.token_hex(16), actor)
    n = session.execute(delete(WebSession).where(
        WebSession.kind == "portal", WebSession.owner_dn.is_(None))).rowcount or 0
    session.commit()
    return n
