"""Quarantine report (ADR-0012; ``dailyreport``; schedule: ADR-0040) and the letter with a link
(ADR-0035; "Request Quarantine Link").

At the scheduled times each recipient with held spam or attachments gets one letter with a list: the new
ones, or all that the owner has not opened. The text is a template (``letters``), the links are signed
(``links``); a link only shows a page, the action is a POST, so scanners that open links do nothing. Virus
items are never listed and never released by a link.
"""

from __future__ import annotations

import logging
import subprocess
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from gw.db.models import utcnow
from gw.db.models_rules import QuarantineItem
from gw.quarantine import letters, links
from gw.quarantine.links import check_token, make_token  # noqa: F401 - used by callers of the report
from gw.settings import SettingsService

log = logging.getLogger("mkmg.report")
MAX_LISTED = 500
KINDS = ("spam", "attachment")  # a virus is never named in a letter
MAX_TIMEOUTS = 3  # in a row: the mail service hangs, the rest waits for the next run


def compose(rcpt: str, items: list[QuarantineItem], s: SettingsService, mail_key: bytes) -> bytes:
    tz_name = s.get("rules.timezone")
    tz = ZoneInfo(tz_name)
    messages = []
    for it in items[:MAX_LISTED]:
        # SQLite returns naive UTC
        created = it.created_at if it.created_at.tzinfo else it.created_at.replace(tzinfo=UTC)
        messages.append({
            "received": f"{created.astimezone(tz):%d.%m.%Y %H:%M}",
            "sender": (it.sender or "<>")[:200],
            "subject": " ".join((it.subject or "-").split())[:200] or "-",
            "score": f"{it.score:.1f}" if it.score is not None else "-",
            "attachment": it.kind == "attachment",
            **{f"{a}_url": url for a, url in links.item_urls(s, mail_key, it).items()},
        })
    ctx = {"address": rcpt, "count": len(items), "days": s.get("quarantine.retention_days"),
           "portal_url": links.portal_url(s, mail_key, rcpt), "time_zone": tz_name,
           "host": s.get("mail.hostname") or "localhost", "not_shown": max(0, len(items) - MAX_LISTED),
           "messages": messages}
    return letters.letter(s, rcpt, *letters.fill("report", s.get("notify.language"), s, ctx))


def compose_link(rcpt: str, s: SettingsService, mail_key: bytes) -> bytes:
    ctx = {"address": rcpt, "days": s.get("quarantine.retention_days"),
           "portal_url": links.portal_url(s, mail_key, rcpt), "host": s.get("mail.hostname") or "localhost"}
    return letters.letter(s, rcpt, *letters.fill("link", s.get("notify.language"), s, ctx))


def send(s: SettingsService, rcpt: str, body: bytes, sendmail: str = "/usr/sbin/sendmail",
         run=subprocess.run) -> bool:
    done = run([sendmail, "-G", "-i", "-f", letters.sender_of(s), "--", rcpt], input=body,
               capture_output=True, timeout=120, check=False)
    return done.returncode == 0


def send_reports(session: Session, mail_key: bytes, sendmail: str = "/usr/sbin/sendmail", run=subprocess.run,
                 now: datetime | None = None, failed: list[str] | None = None,
                 at: datetime | None = None) -> int:
    """Send the letters of the scheduled moment ``at`` (default: now); returns how many recipients got one.
    What came after that moment waits for the next one, so a repeated run sends nobody a second letter.
    A failed send leaves items unreported, and never stops the reports of the others; the reasons are added
    to ``failed``."""
    failed = [] if failed is None else failed
    s = SettingsService(session)
    if s.get("quarantine.daily_report") != "on":
        return 0
    now = now or utcnow()
    at = at or now
    fresh = QuarantineItem.reported_at.is_(None)
    if s.get("quarantine.report_content") == "unread":
        fresh = or_(fresh, QuarantineItem.reported_at < at)
    wanted = (
        QuarantineItem.kind.in_(KINDS), QuarantineItem.state == "held", fresh,
        QuarantineItem.owner_seen_at.is_(None), QuarantineItem.created_at <= at,
        QuarantineItem.expires_at > now)
    recipients = session.scalars(select(QuarantineItem.recipient).where(*wanted).distinct().order_by(
        QuarantineItem.recipient)).all()
    sent = hung = 0
    for rcpt in recipients:
        try:
            if not links.ours(session, s, rcpt):
                continue
            # read right before the letter: the owner may have handled some while the others got theirs
            its = list(session.scalars(select(QuarantineItem).where(QuarantineItem.recipient == rcpt, *wanted)
                                       .order_by(QuarantineItem.created_at)))
            if not its:
                continue
            body = compose(rcpt, its, s, mail_key)
            for it in its:
                it.reported_at = now
            session.flush()  # a database that takes no changes stops the letter, not only the mark after it
            if not send(s, rcpt, body, sendmail, run):
                session.rollback()
                failed.append("not accepted by the mail service")
                hung = 0
                continue  # tried again at the next run
            session.commit()
        except Exception as exc:  # noqa: BLE001 - one bad letter must not stop the others
            session.rollback()
            failed.append(type(exc).__name__)
            hung = hung + 1 if isinstance(exc, subprocess.TimeoutExpired) else 0
            if hung >= MAX_TIMEOUTS:
                break
            continue
        sent += 1
        hung = 0
    if failed:
        log.error("quarantine reports not sent: %d (%s)", len(failed), ", ".join(sorted(set(failed))))
    return sent
