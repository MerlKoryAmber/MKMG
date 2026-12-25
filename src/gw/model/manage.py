"""The model from the web (ADR-0018): train a candidate, apply it, go back, train on a schedule, the state.

Files next to ``model.path``: the model in use (``model.json``), the candidate (``candidate.json``), the
previous model (``model.prev.json``) and the last training (``last_train.json``, also when too few labels).
The web asks the root helper (``model-train`` / ``model-apply`` / ``model-revert``); the daily quarantine
timer trains when ``model.train_schedule = daily``.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from gw.db.models_model import Label
from gw.i18n import N_
from gw.model import labels, logistic
from gw.settings import SettingsService

SOURCE_NAMES = {"console": N_("Console (quarantine, tracking)"), "portal": N_("Quarantine portal"),
                "link": N_("Link in the report"), "cli": N_("Command line"), "api": N_("API"),
                "port": N_("Learning port: spam"), "hamport": N_("Learning port: normal mail"),
                "senders": N_("Senders of normal mail")}


@dataclass(frozen=True)
class Paths:
    model: Path
    candidate: Path
    prev: Path
    last: Path


def paths(svc: SettingsService) -> Paths:
    m = Path(svc.get("model.path"))
    return Paths(m, m.with_name("candidate.json"), m.with_name("model.prev.json"),
                 m.with_name("last_train.json"))


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    logistic.save(data, path)
    os.chmod(path, 0o644)  # weights and numbers only, nothing secret


def fp_percent(report: dict | None) -> float | None:
    """False positives on the holdout, % of not-spam (None: no not-spam in the holdout)."""
    if not report:
        return None
    ham = int(report.get("fp", 0)) + int(report.get("tn", 0))
    return 100.0 * int(report.get("fp", 0)) / ham if ham else None


def train_candidate(session: Session) -> dict[str, Any]:
    """Collect labels, train, write the candidate (when there are enough labels) and the summary."""
    svc = SettingsService(session)
    p = paths(svc)
    labels.collect(session)
    rows = labels.rows_by_time(session)
    need = int(svc.get("model.min_labels"))
    model, rep = logistic.fit(rows) if len(rows) >= need else (None, None)
    summary = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "labels": len(rows),
        "spam": sum(1 for _f, y in rows if y == 1),
        "need": need,
        "path_left_out": labels.has_port_samples(session),
        "written": model is not None,
        "report": (model or {}).get("report"),
        "note": "" if model is not None else (
            N_("too few labels") if len(rows) < need else N_("training needs both spam and not-spam labels")),
    }
    if rep is not None and model is None:
        summary["report"] = {"labels": rep.labels, "train": rep.train, "holdout": rep.holdout}
    if model is not None:
        _write(p.candidate, model)
    _write(p.last, summary)
    return summary


def apply_candidate(svc: SettingsService) -> str:
    """The candidate becomes the model in use; the model in use is kept as the previous one."""
    p = paths(svc)
    logistic.load(p.candidate)  # refuses a broken or foreign file
    if p.model.exists():
        shutil.copy2(p.model, p.prev)
        os.chmod(p.prev, 0o644)
    tmp = p.model.with_suffix(".json.new")
    shutil.copy2(p.candidate, tmp)
    os.chmod(tmp, 0o644)
    tmp.replace(p.model)
    p.candidate.unlink()
    return f"applied {p.model}"


def revert(svc: SettingsService) -> str:
    p = paths(svc)
    logistic.load(p.prev)
    tmp = p.model.with_suffix(".json.new")
    shutil.copy2(p.prev, tmp)
    os.chmod(tmp, 0o644)
    tmp.replace(p.model)
    p.prev.unlink()
    return f"previous model back in {p.model}"


def _load_or_none(path: Path) -> dict | None:
    try:
        return logistic.load(path)
    except (OSError, ValueError):
        return None


def auto_apply_allowed(svc: SettingsService) -> tuple[bool, str, dict[str, str]]:
    """Whether the candidate may replace the model in use by itself (ADR-0018 п. 2): (yes, msgid, params)."""
    if svc.get("model.auto_apply") != "on":
        return False, N_("automatic use is off"), {}
    p = paths(svc)
    cand = _load_or_none(p.candidate)
    if cand is None:
        return False, N_("no candidate"), {}
    fp = fp_percent(cand.get("report"))
    if fp is None:
        return False, N_("no not-spam labels among the latest: false positives unknown"), {}
    if fp > float(svc.get("model.auto_apply_max_fp_percent")):
        return False, N_("false positives {fp} % above the limit"), {"fp": f"{fp:.2f}"}
    cur = _load_or_none(p.model)
    cur_fp = fp_percent(cur.get("report")) if cur else None
    if cur_fp is not None and fp > cur_fp:
        return False, N_("false positives {fp} % worse than the model in use ({cur} %)"), \
            {"fp": f"{fp:.2f}", "cur": f"{cur_fp:.2f}"}
    return True, N_("allowed: false positives {fp} %"), {"fp": f"{fp:.2f}"}


def scheduled(session: Session) -> str:
    """The daily timer: train when asked to, then use the candidate if automatic use allows it."""
    svc = SettingsService(session)
    if svc.get("model.train_schedule") != "daily":
        return "model: training on schedule is off"
    s = train_candidate(session)
    if not s["written"]:
        return f"model: no candidate ({s['note']}, labels {s['labels']})"
    ok, msg, params = auto_apply_allowed(svc)
    why = msg.format(**params)
    if ok:
        apply_candidate(svc)
        return f"model: trained and applied ({why})"
    return f"model: candidate waits for Apply ({why})"


def status(session: Session) -> dict[str, Any]:
    svc = SettingsService(session)
    p = paths(svc)
    counts: dict[str, dict[str, int]] = {}
    for label, source, n in session.execute(
            select(Label.label, Label.source, func.count()).group_by(Label.label, Label.source)):
        counts.setdefault(source, {"spam": 0, "ham": 0})[label] = n
    last = None
    with contextlib.suppress(OSError, ValueError):
        last = json.loads(p.last.read_text(encoding="utf-8"))
    current, cand = _load_or_none(p.model), _load_or_none(p.candidate)
    return {
        "counts": counts,
        "spam": sum(c["spam"] for c in counts.values()),
        "ham": sum(c["ham"] for c in counts.values()),
        "current": current,
        "current_fp": fp_percent((current or {}).get("report")),
        "current_broken": current is None and p.model.exists(),
        "candidate": cand,
        "candidate_fp": fp_percent((cand or {}).get("report")),
        "prev": p.prev.exists(),
        "last": last,
        "auto": auto_apply_allowed(svc) if cand else None,
    }


def delete_labels(session: Session, source: str) -> int:
    n = session.execute(delete(Label).where(Label.source == source)).rowcount or 0
    session.commit()
    return n
