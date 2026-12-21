"""Refusals on receipt for the Tracking Center (ADR-0020 п. 6).

A message refused during the SMTP session (postscreen: DNS blocklists, pregreet; smtpd: unknown recipient,
SPF, limits, access) never reaches the filter, so the database does not know it. ``mkmg rejects collect``
(timer ``mkmg-rejects``, every minute) reads the Postfix journal after the cursor it stored last time,
keeps the lines ``NOQUEUE: reject`` and writes one row per refused recipient. Rows older than
``tracking.reject_days`` are deleted on the same run.

Reading only: nothing here changes Postfix or a message.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.orm import Session

from gw.db.models_rejects import JournalCursor, Reject

CURSOR = "postfix-rejects"
FIRST_SINCE = "-1h"  # no cursor yet (first run, or the journal no longer has it)
JOURNALCTL = "/usr/bin/journalctl"
_LINE = re.compile(
    r"NOQUEUE: reject: \S+ from [^\[\s]*\[(?P<ip>[^\]]+)\](?::\d+)?: "
    r"(?P<code>[245]\d\d(?: [245]\.\d{1,3}\.\d{1,3})?) (?P<reason>.*?)"
    r"(?:; from=<(?P<sender>[^>]*)>,? to=<(?P<rcpt>[^>]*)>.*)?$"
)
_LIST = re.compile(r"blocked using ([A-Za-z0-9.\-]{1,253})")


@dataclass(frozen=True)
class Parsed:
    at: datetime
    service: str
    client_ip: str
    sender: str
    recipient: str
    code: str
    reason: str
    dnsbl: str | None


def service_of(identifier: str) -> str:
    """``postfix/postscreen`` → postscreen; ``postfix/in/smtpd`` → in; plain ``postfix/smtpd`` → in."""
    parts = identifier.split("/")
    if parts[-1] == "postscreen":
        return "postscreen"
    return parts[1][:16] if len(parts) >= 3 else "in"


def parse(entry: dict[str, Any]) -> Parsed | None:
    """One journal entry (``journalctl -o json``) as a refusal, or None when it is not one."""
    message = entry.get("MESSAGE")
    if isinstance(message, list):  # journald gives bytes that are not UTF-8 as a list of numbers
        message = bytes(message).decode("utf-8", errors="replace")
    if not isinstance(message, str):
        return None
    m = _LINE.search(message)
    ident = str(entry.get("SYSLOG_IDENTIFIER", ""))
    if m is None or not ident.startswith("postfix"):
        return None
    try:
        at = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, UTC)
    except (KeyError, TypeError, ValueError):
        return None
    reason = m.group("reason")
    found = _LIST.search(reason)
    return Parsed(at=at, service=service_of(ident), client_ip=m.group("ip")[:64],
                  sender=(m.group("sender") or "")[:320], recipient=(m.group("rcpt") or "")[:320],
                  code=m.group("code"), reason=reason[:1000], dnsbl=found.group(1).lower() if found else None)


@dataclass(frozen=True)
class Report:
    added: int
    skipped: int  # journal lines with "NOQUEUE: reject" that did not parse
    purged: int


def _read(run: Callable[..., Any], cursor: str | None) -> tuple[int, str, str]:
    argv = [JOURNALCTL, "--no-pager", "-o", "json", "-u", "postfix", "--grep", "NOQUEUE: reject"]
    argv += ["--after-cursor", cursor] if cursor else ["--since", FIRST_SINCE]
    done = run(argv, capture_output=True, text=True, timeout=120, check=False)
    return done.returncode, done.stdout or "", str(done.stderr or "")


def collect(session: Session, run: Callable[..., Any], keep_days: int, now: datetime | None = None) -> Report:
    row = session.get(JournalCursor, CURSOR)
    rc, out, err = _read(run, row.cursor if row else None)
    if rc != 0 and row is not None and "cursor" in err.lower():
        rc, out, err = _read(run, None)  # the stored cursor is gone (journal rotated): start again
    # journalctl --grep exits 1 when nothing matched: not an error
    if rc not in (0, 1):
        raise RuntimeError(f"journalctl exit {rc}: {err.strip()[:200]}")
    added = skipped = 0
    last = None
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        last = entry.get("__CURSOR") or last
        p = parse(entry)
        if p is None:
            skipped += 1
            continue
        session.add(Reject(at=p.at, service=p.service, client_ip=p.client_ip, sender=p.sender,
                           recipient=p.recipient, code=p.code, reason=p.reason, dnsbl=p.dnsbl))
        added += 1
    now = now or datetime.now(UTC)
    if last:
        if row is None:
            session.add(JournalCursor(name=CURSOR, cursor=last, updated_at=now))
        else:
            row.cursor, row.updated_at = last, now
    purged = session.execute(delete(Reject).where(Reject.at < now - timedelta(days=keep_days))).rowcount or 0
    session.commit()
    return Report(added, skipped, purged)
