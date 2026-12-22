"""Refusals on receipt for the Tracking Center (ADR-0020 п. 6).

A message refused during the SMTP session (postscreen: DNS blocklists, pregreet; smtpd: unknown recipient,
SPF, limits, access) never reaches the filter, so the database does not know it. ``mkmg rejects collect``
(timer ``mkmg-rejects``, every minute) reads the Postfix journal after the cursor it stored last time,
keeps the lines ``NOQUEUE: reject`` and the warnings about limits per client, and writes one row per refused
recipient. Rows older than ``tracking.reject_days`` are deleted on the same run.

Reading only: nothing here changes Postfix or a message.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from gw.db.models_rejects import JournalCursor, Reject

CURSOR = "postfix-rejects"
FIRST_SINCE = "-1h"  # no cursor yet (first run, or the journal no longer has it)
JOURNALCTL = "/usr/bin/journalctl"
_HEAD = (r"NOQUEUE: reject: \S+ from [^\[\s]*\[(?P<ip>[^\]]+)\](?::\d+)?: "
         r"(?P<code>[245]\d\d(?: [245]\.\d{1,3}\.\d{1,3})?) ")
# The tail Postfix adds: smtpd "from=<a> to=<b> proto=ESMTP helo=<h>", postscreen with ", ". The reply text
# before it holds addresses the client chose, so the tail is matched whole up to the end of the line and its
# values may not hold < or >: a forged "; from=<...> to=<...>" inside an address cannot take its place.
_TAIL = re.compile(_HEAD + r"(?P<reason>.*?); from=<(?P<sender>[^<>]*)>(?:,? to=<(?P<rcpt>[^<>]*)>)?"
                   r",? proto=\S+(?:,? helo=<[^<>]*>)?$")
_BARE = re.compile(_HEAD + r"(?P<reason>.*)$")  # no tail (CONNECT) or one we do not trust: no addresses
# only postscreen's own reply names the list (the rest of a reply is the client's text)
_LIST = re.compile(r"^Service unavailable; client \[[^\]]+\] blocked using ([A-Za-z0-9.\-]{1,253})$")
# Limits per client address: smtpd logs only a warning, without NOQUEUE and without the reply it gave
_LIMIT = re.compile(r"^warning: (?P<what>Connection concurrency|Connection rate|"
                    r"Message delivery request rate|Recipient address rate|"
                    r"New TLS session rate|AUTH command rate) limit exceeded: \d+ "
                    r"from [^\[\s]*\[(?P<ip>[^\]]+)\] for service \S+$")
_LIMIT_CODE = {"Connection concurrency": "421 4.7.0", "Connection rate": "421 4.7.0",
               "New TLS session rate": "421 4.7.0"}  # the rest: 450 4.7.1
# postscreen: no code in the line
_BUSY = re.compile(r"NOQUEUE: reject: CONNECT from \[(?P<ip>[^\]]+)\]:\d+: "
                   r"(?P<reason>too many connections|all server ports busy)$")
GREP = "^NOQUEUE: reject|^warning: .* limit exceeded: "
PORTION = 10_000  # journal lines read and stored at a time: a flood must not make one run endless
NO_MATCH = 1  # journalctl --grep: nothing matched (stderr empty)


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
    # From the very start of the line: Postfix also logs commands as the client typed them. Two tails: one is
    # inside an address the client chose, so neither gives addresses.
    m = (_TAIL.match(message) if message.count("; from=<") == 1 else None) or _BARE.match(message)
    limit, busy = _LIMIT.match(message), _BUSY.match(message)
    m = m or limit or busy
    ident = str(entry.get("SYSLOG_IDENTIFIER", ""))
    if m is None or not ident.startswith("postfix"):
        return None
    groups = m.groupdict()
    try:
        at = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, UTC)
    except (KeyError, TypeError, ValueError):
        return None
    service = service_of(ident)
    if m is limit or m is busy:
        code = (_LIMIT_CODE.get(limit["what"], "450 4.7.1") if m is limit
                else "421 4.7.0" if busy["reason"].startswith("too") else "421 4.3.2")
        reason = message.removeprefix("warning: ") if m is limit else busy["reason"]
        return Parsed(at=at, service=service, client_ip=m["ip"][:64], sender="", recipient="", code=code,
                      reason=reason[:1000], dnsbl=None)
    reason = m.group("reason")
    found = _LIST.match(reason) if service == "postscreen" else None
    return Parsed(at=at, service=service, client_ip=m.group("ip")[:64],
                  sender=(groups.get("sender") or "")[:320], recipient=(groups.get("rcpt") or "")[:320],
                  code=m.group("code"), reason=reason[:1000], dnsbl=found.group(1).lower() if found else None)


@dataclass(frozen=True)
class Report:
    added: int
    skipped: int  # lines found by GREP that did not parse
    purged: int


def _read(run: Callable[..., Any], cursor: str | None) -> tuple[int, str, str]:
    argv = [JOURNALCTL, "--no-pager", "-o", "json", "-u", "postfix", "--grep", GREP]
    argv += ["--lines", f"+{PORTION}"]  # the oldest first
    argv += ["--after-cursor", cursor] if cursor else ["--since", FIRST_SINCE]
    done = run(argv, capture_output=True, text=True, timeout=120, check=False)
    return done.returncode, done.stdout or "", str(done.stderr or "")


def collect(session: Session, run: Callable[..., Any], keep_days: int, now: datetime | None = None) -> Report:
    now = now or datetime.now(UTC)
    added = skipped = 0
    while True:
        lines, new, bad = _portion(session, run, now)
        added, skipped = added + new, skipped + bad
        if lines < PORTION:
            break
    purged = session.execute(delete(Reject).where(Reject.at < now - timedelta(days=keep_days))).rowcount or 0
    session.commit()
    return Report(added, skipped, purged)


def _portion(session: Session, run: Callable[..., Any], now: datetime) -> tuple[int, int, int]:
    """Read and store one portion with the cursor after it: (lines read, rows added, lines not understood)."""
    if session.get_bind().dialect.name == "postgresql":  # timer and a manual run: one reader at a time
        session.execute(text("select pg_advisory_xact_lock(20020)"))
    row = session.get(JournalCursor, CURSOR, populate_existing=True)
    rc, out, err = _read(run, row.cursor if row else None)
    if rc != 0 and row is not None and "cursor" in err.lower():
        rc, out, err = _read(run, None)  # the stored cursor is gone (journal rotated): start again
    # journalctl --grep exits 1 with nothing on stderr when nothing matched; with a message (no permission to
    # read the system journal, bad argument) it is an error, never "0 added"
    if rc not in (0, NO_MATCH) or (rc == NO_MATCH and err.strip()) or "insufficient permissions" in err:
        raise RuntimeError(f"journalctl exit {rc}: {err.strip()[:200]}")
    added = skipped = 0
    last = None
    lines = [ln for ln in out.split("\n") if ln.strip()]  # not splitlines(): U+2028 may stand inside
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        last = entry.get("__CURSOR") or last
        p = parse(entry)
        if p is None:
            skipped += 1
            continue
        session.add(Reject(at=p.at, service=p.service, client_ip=p.client_ip, sender=p.sender,
                           recipient=p.recipient, code=p.code, reason=p.reason, dnsbl=p.dnsbl))
        added += 1
    if last:
        if row is None:
            session.add(JournalCursor(name=CURSOR, cursor=last, updated_at=now))
        else:
            row.cursor, row.updated_at = last, now
    session.commit()
    return (len(lines) if last else 0), added, skipped
