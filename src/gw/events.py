"""Events for an external syslog server (ADR-0039): what goes into the queue and what an event says.

A row of ``events_out`` is written in the transaction of the event itself: an event rolled back leaves none.
For audit, quarantine actions and refusals it is done here by listeners; the filter calls ``message_done``.
Always inside a savepoint: a queue that fails must never change what happens to a message, undo a release
whose copy is already handed over, or keep anybody from signing in.
"""

from __future__ import annotations

import contextlib
import json
import re
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import event, insert, select
from sqlalchemy.orm import Session

from gw.db.models import Audit, Message, Setting, Verdict, utcnow
from gw.db.models_events import EventOut
from gw.db.models_rejects import Reject
from gw.db.models_rules import ActionLog, RuleHit

SWITCH = {"message": "syslog.send_messages", "reject": "syslog.send_rejects",
          "quarantine": "syslog.send_quarantine", "login": "syslog.send_logins", "admin": "syslog.send_admin"}
PER_LINE = 20  # recipients of a message in one event; a longer list makes several, "part" says which
MAX_TEXT = 500
INFO, NOTICE, WARNING = 6, 5, 4  # syslog severities
# paid blocklists have the key of the customer as the first label of the zone
_KEY = re.compile(r"\b[A-Za-z0-9]{16,}(?=(?:\.[A-Za-z0-9-]+)*\.(?:dq\.spamhaus\.net|abusix\.zone)\b)"
                  r"|(?:^|(?<=blocked using )|(?<=listed by domain ))[A-Za-z0-9]{16,}(?=\.)")


# --- into the queue ----------------------------------------------------------------------------------------
def _wanted(conn, kind: str) -> bool:
    keys = ("syslog.enabled", SWITCH[kind])
    got = dict(conn.execute(select(Setting.key, Setting.value).where(Setting.key.in_(keys))).all())
    return got.get(keys[0]) == '"on"' and got.get(keys[1], '"on"') == '"on"'


def _put(conn, kind: str, ref: str) -> None:
    if _wanted(conn, kind):
        _insert(conn, kind, ref)


def _insert(conn, kind: str, ref: str) -> None:
    try:
        with conn.begin_nested():
            conn.execute(insert(EventOut).values(kind=kind, ref=ref, at=utcnow()))
    except Exception as exc:  # noqa: BLE001 — the action itself matters more than its event
        print(f"syslog: event {kind} {ref} is not queued: {type(exc).__name__}", file=sys.stderr, flush=True)


def audit_kind(action: str) -> str:
    return "login" if action.startswith("login.") or action == "user.locked" else "admin"


@event.listens_for(Audit, "after_insert")
def _audit_added(_mapper, conn, row: Audit) -> None:
    if row.action == "setting.set" and row.object == "syslog.enabled" and row.old_value != row.new_value:
        # the receiver learns of both ends
        _insert(conn, "admin", str(row.id))
    else:
        _put(conn, audit_kind(row.action), str(row.id))


@event.listens_for(ActionLog, "after_insert")
def _action_added(_mapper, conn, row: ActionLog) -> None:
    if row.actor != "rules":  # what the rules did is part of the event of the message
        _put(conn, "quarantine", str(row.id))


@event.listens_for(Reject, "after_insert")
def _reject_added(_mapper, conn, row: Reject) -> None:
    _put(conn, "reject", str(row.id))


def message_done(session: Session, gw_id: str) -> None:
    """The message has its result. Whatever goes wrong here stays here: the mail is already handed over."""
    with contextlib.suppress(Exception), session.begin_nested():
        _put(session.connection(), "message", gw_id)


# --- out of the queue --------------------------------------------------------------------------------------
def _iso(t: datetime) -> str:
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="milliseconds")


def hide_keys(text: str) -> str:
    return _KEY.sub("***", text)


def _plain(key: str) -> bool:
    """A setting whose value is a number or a choice: free text may hold a key, a password, a certificate."""
    from gw.settings import REGISTRY

    d = REGISTRY.get(key)
    return d is not None and (d.type in (int, float) or bool(d.choices))


def _short(text: Any) -> str:
    return str(text or "")[:MAX_TEXT]


def _message(s: Session, ref: str, subject: bool) -> Iterator[dict[str, Any]]:
    m = s.get(Message, ref)
    if m is None:
        return
    verdicts = s.scalars(select(Verdict).where(Verdict.gw_id == ref).order_by(Verdict.id)).all()
    rules = s.scalars(select(RuleHit.rule_name).where(RuleHit.gw_id == ref).order_by(RuleHit.id)).all()
    people = [{"address": r.address, "status": r.status} for r in sorted(m.recipients, key=lambda r: r.id)]
    states = {p["status"] for p in people}
    checks = {v.source: v.result for v in verdicts}
    result = ("quarantined" if "quarantined" in states else "blocked" if "blocked" in states
              else m.outcome or "unknown")
    base = {"event": f"message.{result}", "severity": INFO if result == "delivered" else NOTICE,
            "time": _iso(m.received_at), "gw_id": ref, "queue_id": m.queue_id or "",
            "direction": m.direction, "client_ip": m.client_ip or "", "sender": m.env_from or "",
            "size": m.size or 0, "result": result, "checks": checks,
            "rules": list(dict.fromkeys(rules)), "recipients_total": len(people)}
    if checks.get("antivirus") == "virus":
        base["severity"] = WARNING
    scores = {v.source: round(v.score, 2) for v in verdicts if v.score is not None}
    if scores:
        base["scores"] = scores
    if subject:
        base["subject"] = _short(m.subject)
    parts = [people[i:i + PER_LINE] for i in range(0, len(people), PER_LINE)] or [[]]
    for n, some in enumerate(parts, 1):
        yield {"id": f"{ref}-{n}" if len(parts) > 1 else ref, **base, "recipients": some,
               **({"part": f"{n}/{len(parts)}"} if len(parts) > 1 else {})}


def _reject(s: Session, ref: str) -> Iterator[dict[str, Any]]:
    r = s.get(Reject, int(ref))
    if r is not None:
        yield {"id": f"reject-{ref}", "event": "reject", "severity": NOTICE, "time": _iso(r.at),
               "client_ip": r.client_ip or "", "sender": r.sender,
               "recipients": [{"address": r.recipient, "status": "refused"}] if r.recipient else [],
               "result": "refused", "code": r.code, "reason": hide_keys(_short(r.reason)),
               "blocklist": hide_keys(r.dnsbl or ""),
               "service": r.service}


def _action(s: Session, ref: str) -> Iterator[dict[str, Any]]:
    a = s.get(ActionLog, int(ref))
    if a is not None:
        yield {"id": f"quarantine-{ref}", "event": f"quarantine.{a.action}", "severity": NOTICE,
               "time": _iso(a.at), "actor": a.actor, "gw_id": a.gw_id or "",
               "recipients": [{"address": a.recipient, "status": a.action}] if a.recipient else [],
               "detail": _short(a.detail)}


def _audit(s: Session, ref: str, kind: str) -> Iterator[dict[str, Any]]:
    a = s.get(Audit, int(ref))
    if a is None:
        return
    bad = a.action.endswith(".failed") or a.action == "user.locked"
    out = {"id": f"audit-{ref}", "event": a.action, "severity": WARNING if bad else NOTICE,
           "time": _iso(a.at), "actor": a.actor, "object": a.object}
    if kind == "login":
        try:
            new = json.loads(a.new_value or "{}")
        except ValueError:
            new = {}
        if isinstance(new, dict):
            out |= {k: new[k] for k in ("client_ip", "account", "reason") if new.get(k)}
        out["result"] = "failure" if bad else "success"
    elif a.action == "setting.set" and _plain(a.object):  # the rest: only what and who
        out |= {"old": _short(a.old_value), "new": _short(a.new_value)}
    yield out


def describe(s: Session, row: EventOut, subject: bool = False) -> list[dict[str, Any]]:
    """The events of one row of the queue; none when the record itself is deleted already."""
    if row.kind == "message":
        return list(_message(s, row.ref, subject))
    if row.kind == "reject":
        return list(_reject(s, row.ref))
    if row.kind == "quarantine":
        return list(_action(s, row.ref))
    return list(_audit(s, row.ref, row.kind))
