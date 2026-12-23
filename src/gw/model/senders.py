"""Not-spam labels from the list of senders of normal mail (ADR-0031): ``learn.senders``.

Taken from the records of received messages, never in the mail path. The list only teaches the model. A forged
sender must not teach it, so the domain of the envelope sender has to be confirmed: SPF passed for it, or
DMARC passed for the same domain. DKIM alone does not say whose signature it was.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from gw.db.models import Message, Verdict, utcnow
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.model import features as feat
from gw.settings import SettingsService
from gw.settings.validators import items

SOURCE = "senders"
LOOK_BACK = timedelta(days=30)
CHUNK = 200


def matches(address: str, entries: frozenset[str]) -> bool:
    address = address.lower()
    domain = address.rpartition("@")[2]
    if not domain or "@" not in address:
        return False
    parents = [domain, *(domain[i + 1:] for i, c in enumerate(domain) if c == ".")]
    return address in entries or domain in entries or any(f"*.{p}" in entries for p in parents)


def entries_of(svc: SettingsService) -> frozenset[str]:
    return frozenset(e.lower() for e in items(svc.get("learn.senders")))


def _where(entry: str):
    sender = func.lower(Message.env_from)
    if "@" in entry:
        return sender == entry
    exact = sender.like("%@" + _escape(entry.removeprefix("*.")), escape="!")
    return or_(exact, sender.like("%." + _escape(entry[2:]), escape="!")) if entry.startswith("*.") else exact


def _escape(text: str) -> str:
    return text.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def confirmed(verdicts: list[tuple[str, str, float | None, str | None]], sender: str) -> bool:
    domain = sender.lower().rpartition("@")[2]
    for source, result, _score, detail in verdicts:
        if result == "pass" and (source == "spf" or (
                source == "dmarc" and (detail or "").partition(":")[0].strip().lower() == domain)):
            return True
    return False


def collect(session: Session) -> int:
    """Add the labels that are missing; drop those whose sender is no longer in the list, or no longer known:
    the record of the message is gone after its term, new messages have taken its place. Returns how many were
    added. What a person decided about a message always wins (``labels.collect`` runs first)."""
    from gw.model.labels import MARKS, forgotten

    svc = SettingsService(session)
    entries = entries_of(svc)
    gone = [i for i, sender in session.execute(
        select(Label.id, Message.env_from).outerjoin(Message, Message.gw_id == Label.gw_id)
        .where(Label.source == SOURCE)) if not matches(sender or "", entries)]
    for i in range(0, len(gone), 1000):
        session.execute(delete(Label).where(Label.id.in_(gone[i:i + 1000])))
    if not entries:
        session.commit()
        return 0
    since = utcnow() - LOOK_BACK
    found: dict[str, tuple] = {}
    ordered = sorted(entries)
    for i in range(0, len(ordered), CHUNK):
        for row in session.execute(
                select(Message.gw_id, Message.env_from, Message.received_at, Message.size)
                .where(Message.direction == "in", Message.received_at >= since,
                       or_(*(_where(e) for e in ordered[i:i + CHUNK])))):
            found[row.gw_id] = row
    limit, added = int(svc.get("learn.senders_per_day")), 0
    used: Counter[tuple[str, str]] = Counter()
    rows = sorted(found.values(), key=lambda r: (r.received_at, r.gw_id))
    forgot = forgotten(session).get(SOURCE)
    for i in range(0, len(rows), 500):
        part = rows[i:i + 500]
        ids = [r.gw_id for r in part]
        have = dict(session.execute(select(Label.gw_id, Label.source).where(Label.gw_id.in_(ids))).all())
        people = set(session.scalars(select(ActionLog.gw_id).where(
            ActionLog.gw_id.in_(ids), ActionLog.action.in_(("release", "delete", *MARKS)),
            ActionLog.actor != "system")))
        verdicts: dict[str, list] = {}
        for v in session.scalars(select(Verdict).where(Verdict.gw_id.in_(ids))):
            verdicts.setdefault(v.gw_id, []).append((v.source, v.result, v.score, v.detail))
        for r in part:
            key = (r.env_from.lower(), r.received_at.date().isoformat())
            if have.get(r.gw_id) == SOURCE:
                used[key] += 1
                continue
            got = verdicts.get(r.gw_id, [])
            if (r.gw_id in have or r.gw_id in people or used[key] >= limit or not confirmed(got, r.env_from)
                    or any(s == "antivirus" and res in ("virus", "partial") for s, res, _n, _d in got)
                    or (forgot is not None and r.received_at <= forgot)):
                continue
            used[key] += 1
            added += 1
            session.add(Label(gw_id=r.gw_id, label="ham", source=SOURCE, at=utcnow(),
                              received_at=r.received_at,
                              features=json.dumps(feat.build(got, r.size or 0, "in"), sort_keys=True),
                              features_version=feat.VERSION))
    session.commit()
    return added
