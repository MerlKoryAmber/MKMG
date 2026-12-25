"""Labels from what people did with quarantined spam (ADR-0015 п. 1): release → ham, delete → spam;
from the marks "Not spam" / "Spam" of the Tracking Center (ADR-0033);
and from the list of senders of normal mail (ADR-0031, ``gw.model.senders``)."""

from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from gw.db.models import Audit, Message, Verdict
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.model import features as feat
from gw.model import senders

LABEL_OF = {"release": "ham", "delete": "spam"}
MARKS = {"label.ham": "ham", "label.spam": "spam", "label.clear": None}  # None: a person wants no label here
BUSY = (IntegrityError, StaleDataError)  # somebody else has just added, changed or deleted the same label
SOURCE_KINDS = ("portal", "link", "cli", "api")


def source_kind(actor: str) -> str:
    """The kind of person who acted, never the address (ADR-0015 п. 2): portal, link, cli, api or console."""
    kind = actor.partition(":")[0]
    return kind if ":" in actor and kind in SOURCE_KINDS else "console"


@dataclass
class Collected:
    added: int = 0
    changed: int = 0
    skipped: int = 0  # no verdicts left (purged) or not a spam quarantine item


def forgotten(session: Session) -> dict:
    """Labels deleted on the Model tab stay deleted: source → when; what was before does not come back."""
    return dict(session.execute(select(Audit.object, func.max(Audit.at))
                                .where(Audit.action == "model.forget").group_by(Audit.object)).all())


def collect(session: Session) -> Collected:
    """Idempotent: one label per message, the latest human action wins."""
    try:
        return _collect(session)
    except BUSY:  # a mark was made meanwhile: once more, from what is there now
        session.rollback()
        return _collect(session)


def _collect(session: Session) -> Collected:
    out = Collected()
    # quarantine actions log "<kind>; item <id>" (gw.quarantine.store._log); only spam items, only people
    acts = session.scalars(
        select(ActionLog)
        .where(or_(and_(ActionLog.action.in_(tuple(LABEL_OF)), ActionLog.detail.like("spam;%")),
                   ActionLog.action.in_(tuple(MARKS))),
               ActionLog.actor != "system", ActionLog.gw_id.is_not(None))
        .order_by(ActionLog.id)).all()
    forgot = forgotten(session)
    latest: dict[str, tuple[str | None, str, object]] = {}
    for a in acts:
        kind = source_kind(a.actor)
        if kind in forgot and a.at <= forgot[kind]:
            latest.pop(a.gw_id, None)  # it had taken the place of what was done before: that does not return
            continue
        latest[a.gw_id] = ((MARKS | LABEL_OF)[a.action], kind, a.at)
    _apply(session, latest, out)
    session.commit()
    out.added += senders.collect(session)
    return out


def _apply(session: Session, latest: dict[str, tuple[str | None, str, object]], out: Collected) -> None:
    ids = list(latest)
    have = {lb.gw_id: lb for i in range(0, len(ids), 1000)  # a query takes a limited number of parameters
            for lb in session.scalars(select(Label).where(Label.gw_id.in_(ids[i:i + 1000])))}
    for gw_id, (label, actor, at) in latest.items():
        row = have.get(gw_id)
        if label is None:
            if row is not None:
                session.delete(row)
                out.changed += 1
            continue
        if row is not None:
            if (row.label, row.source) != (label, actor):  # also cleans a source written before ADR-0015
                row.label, row.source, row.at = label, actor, at
                out.changed += 1
            continue
        msg = session.get(Message, gw_id)
        verdicts = [(v.source, v.result, v.score, v.detail)
                    for v in session.scalars(select(Verdict).where(Verdict.gw_id == gw_id))]
        if msg is None or not verdicts:
            out.skipped += 1
            continue
        f = feat.build(verdicts, msg.size or 0, msg.direction)
        session.add(Label(gw_id=gw_id, label=label, source=actor, at=at, received_at=msg.received_at,
                          features=json.dumps(f, sort_keys=True), features_version=feat.VERSION))
        out.added += 1


def can_mark(verdicts: list[Verdict]) -> bool:
    """There is something to learn from; a virus teaches nothing about spam."""
    return bool(verdicts) and not any(v.source == "antivirus" and v.result == "virus" for v in verdicts)


def mark(session: Session, gw_id: str, action: str, actor: str) -> bool:
    """A person says what a message is (``MARKS``): logged and in the labels at once. Only the model learns
    from it. False: there is no such message, or nothing to learn from."""
    if session.get(Message, gw_id) is None or not can_mark(
            list(session.scalars(select(Verdict).where(Verdict.gw_id == gw_id)))):
        return False
    act = ActionLog(actor=actor, action=action, gw_id=gw_id)
    session.add(act)
    session.commit()  # the action is the source: whatever happens next, ``collect`` makes the label from it
    latest = {gw_id: (MARKS[action], source_kind(actor), act.at)}
    for _ in range(2):
        try:
            _apply(session, latest, Collected())
            session.commit()
            break
        except BUSY:
            session.rollback()
    return True


def has_port_samples(session: Session) -> bool:
    return session.scalar(select(Label.id).where(Label.source.in_(feat.PORT_SOURCES)).limit(1)) is not None


def rows_by_time(session: Session) -> list[tuple[dict[str, float], int]]:
    """Training rows, oldest message first (the holdout is the latest part).

    A sample from a learning port came through another server: nothing about the sending host is known. While
    there are such samples, those features are left out of every row, or the model would learn the way a
    message came instead of what it is (ADR-0031)."""
    out = []
    drop = has_port_samples(session)
    for lb in session.scalars(select(Label).where(Label.features_version == feat.VERSION)
                              .order_by(Label.received_at, Label.id)):
        f = json.loads(lb.features)
        out.append((feat.without_path(f) if drop else f, 1 if lb.label == "spam" else 0))
    return out
