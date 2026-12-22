"""Labels from what people did with quarantined spam (ADR-0015 п. 1): release → ham, delete → spam."""

from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from gw.db.models import Audit, Message, Verdict
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.model import features as feat

LABEL_OF = {"release": "ham", "delete": "spam"}
SOURCE_KINDS = ("portal", "link", "cli")


def source_kind(actor: str) -> str:
    """The kind of person who acted, never the address (ADR-0015 п. 2): portal, link, cli or console."""
    kind = actor.partition(":")[0]
    return kind if ":" in actor and kind in SOURCE_KINDS else "console"


@dataclass
class Collected:
    added: int = 0
    changed: int = 0
    skipped: int = 0  # no verdicts left (purged) or not a spam quarantine item


def collect(session: Session) -> Collected:
    """Idempotent: one label per message, the latest human action wins."""
    out = Collected()
    # quarantine actions log "<kind>; item <id>" (gw.quarantine.store._log); only spam items, only people
    acts = session.scalars(
        select(ActionLog)
        .where(ActionLog.action.in_(tuple(LABEL_OF)), ActionLog.actor != "system",
               ActionLog.detail.like("spam;%"), ActionLog.gw_id.is_not(None))
        .order_by(ActionLog.id)).all()
    # "Delete these labels" on the Model tab is for good: what was done before it does not come back
    forgotten = dict(session.execute(select(Audit.object, func.max(Audit.at))
                                     .where(Audit.action == "model.forget").group_by(Audit.object)).all())
    latest: dict[str, tuple[str, str, object]] = {}
    for a in acts:
        kind = source_kind(a.actor)
        if kind in forgotten and a.at <= forgotten[kind]:
            continue
        latest[a.gw_id] = (LABEL_OF[a.action], kind, a.at)
    ids = list(latest)
    have = {lb.gw_id: lb for i in range(0, len(ids), 1000)  # a query takes a limited number of parameters
            for lb in session.scalars(select(Label).where(Label.gw_id.in_(ids[i:i + 1000])))}
    for gw_id, (label, actor, at) in latest.items():
        row = have.get(gw_id)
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
    session.commit()
    return out


def rows_by_time(session: Session) -> list[tuple[dict[str, float], int]]:
    """Training rows, oldest message first (the holdout is the latest part)."""
    out = []
    for lb in session.scalars(select(Label).where(Label.features_version == feat.VERSION)
                              .order_by(Label.received_at, Label.id)):
        out.append((json.loads(lb.features), 1 if lb.label == "spam" else 0))
    return out
