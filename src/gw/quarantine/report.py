"""Daily spam quarantine report and signed links (stage 4b, ADR-0012; ``dailyreport`` + ticket).

* once a day each recipient with new held items in the spam quarantine gets one message with a list;
* when ``quarantine.public_url`` is set, every line has a link to a page with "release" / "delete"
  buttons (the page only shows; the action is a POST, so link scanners in mail clients do nothing);
* a link is an HMAC over (item, expiry) with a key derived from the quarantine key; it expires with
  the item; it opens only that one item. Virus items are never listed and never released by a link.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import subprocess
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models import utcnow
from gw.db.models_rules import QuarantineItem
from gw.rules.modify import _encode
from gw.settings import SettingsService

TEXT = {
    "en": {
        "subject": "Quarantine report: {n} new message(s)",
        "intro": "These messages addressed to {rcpt} were held as spam and were not delivered. "
                 "They are deleted automatically after {days} days.",
        "head": "Received (time zone {tz}) | From | Subject | Score",
        "open": "Release or delete: {url}",
        "nolink": "Ask your administrator to release a message you need.",
    },
    "ru": {
        "subject": "Сводка карантина: новых писем — {n}",
        "intro": "Эти письма на адрес {rcpt} задержаны как спам и не доставлены. "
                 "Через {days} дн. они удаляются автоматически.",
        "head": "Получено (часовой пояс {tz}) | От | Тема | Счёт",
        "open": "Выпустить или удалить: {url}",
        "nolink": "Чтобы получить нужное письмо, обратитесь к администратору.",
    },
}


def _link_key(mail_key: bytes) -> bytes:
    return hmac.new(mail_key, b"mkmg-quarantine-link-v1", hashlib.sha256).digest()


def make_token(mail_key: bytes, item_id: int, expires: datetime) -> str:
    stamp = int(expires.timestamp())
    sig = hmac.new(_link_key(mail_key), f"{item_id}.{stamp}".encode(), hashlib.sha256).digest()[:18]
    return f"{item_id}.{stamp}.{base64.urlsafe_b64encode(sig).decode().rstrip('=')}"


def check_token(mail_key: bytes, token: str, now: datetime | None = None) -> int | None:
    """The item id when the token is genuine and not expired, else None."""
    try:
        item_s, stamp_s, _ = token.split(".", 2)
        item_id, stamp = int(item_s), int(stamp_s)
    except ValueError:
        return None
    expected = make_token(mail_key, item_id, datetime.fromtimestamp(stamp, tz=(now or utcnow()).tzinfo))
    if not hmac.compare_digest(expected, token):
        return None
    if (now or utcnow()).timestamp() > stamp:
        return None
    return item_id


def compose(rcpt: str, items: list[QuarantineItem], s: SettingsService, mail_key: bytes) -> bytes:
    lang = s.get("notify.language")
    t = TEXT.get(lang, TEXT["en"])
    tz_name = s.get("rules.timezone")
    tz = ZoneInfo(tz_name)
    base = s.get("quarantine.public_url").rstrip("/")
    sender = s.get("quarantine.report_from") or f"postmaster@{s.get('mail.hostname') or 'localhost'}"
    days = s.get("quarantine.retention_days")
    lines = [t["intro"].format(rcpt=rcpt, days=days), "", t["head"].format(tz=tz_name)]
    for it in items:
        score = f"{it.score:.1f}" if it.score is not None else "-"
        # SQLite returns naive UTC
        created = it.created_at if it.created_at.tzinfo else it.created_at.replace(tzinfo=UTC)
        when = created.astimezone(tz)
        lines.append(f"{when:%d.%m.%Y %H:%M} | {it.sender or '<>'} | {it.subject or '-'} | {score}")
        if base:
            url = f"{base}/quarantine/{make_token(mail_key, it.id, it.expires_at)}"
            lines.append("    " + t["open"].format(url=url))
    if not base:
        lines += ["", t["nolink"]]
    head = (f"From: {sender}\nTo: <{rcpt}>\nSubject: {_encode(t['subject'].format(n=len(items)))}\n"
            "Auto-Submitted: auto-generated\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n"
            "Content-Transfer-Encoding: 8bit\n\n")
    return (head + "\n".join(lines) + "\n").encode("utf-8")


def send_daily(session: Session, mail_key: bytes, sendmail: str = "/usr/sbin/sendmail", run=subprocess.run,
               now: datetime | None = None) -> int:
    """Send the reports; returns how many recipients got one. A failed send leaves items unreported."""
    s = SettingsService(session)
    if s.get("quarantine.daily_report") != "on":
        return 0
    now = now or utcnow()
    items = session.scalars(select(QuarantineItem).where(
        QuarantineItem.kind == "spam", QuarantineItem.state == "held", QuarantineItem.reported_at.is_(None),
        QuarantineItem.expires_at > now).order_by(QuarantineItem.recipient, QuarantineItem.created_at))
    by_rcpt: dict[str, list[QuarantineItem]] = {}
    for it in items:
        by_rcpt.setdefault(it.recipient, []).append(it)
    sent = 0
    sender = s.get("quarantine.report_from") or f"postmaster@{s.get('mail.hostname') or 'localhost'}"
    for rcpt, its in by_rcpt.items():
        body = compose(rcpt, its, s, mail_key)
        done = run([sendmail, "-G", "-i", "-f", sender, "--", rcpt], input=body, capture_output=True,
                   timeout=120, check=False)
        if done.returncode != 0:
            continue  # tried again tomorrow
        for it in its:
            it.reported_at = now
        session.commit()
        sent += 1
    return sent
