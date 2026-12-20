"""The model in the filter, shadow only (ADR-0015 п. 4): a verdict and a header, never a decision.

Any problem (no file, a broken file, a bug) gives the verdict ``model: error``; the message goes on
as usual.
"""

from __future__ import annotations

import os
from pathlib import Path

from gw.mail.scanners import Result
from gw.model import features as feat
from gw.model import logistic

SOURCE = "model"
_cache: dict[str, tuple[float, dict]] = {}


def _load(path: Path) -> dict:
    mtime = os.stat(path).st_mtime
    hit = _cache.get(str(path))
    if hit is not None and hit[0] == mtime:
        return hit[1]
    model = logistic.load(path)
    _cache[str(path)] = (mtime, model)
    return model


def verdict(session, results: list[Result], size: int, direction: str) -> Result | None:
    """None when the shadow model is off; otherwise a ``model`` verdict (scored: probability of spam)."""
    try:
        from gw.settings import SettingsService

        s = SettingsService(session)
        if s.get("model.shadow") != "on":
            return None
        model = _load(Path(s.get("model.path")))
        f = feat.build([(r.source, r.result, r.score, r.detail) for r in results], size, direction)
        p = logistic.predict(model["weights"], f)
        label = "spam" if p >= float(model.get("threshold", 0.5)) else "ham"
        return Result(SOURCE, label, round(p, 4), f"shadow; trained {model.get('trained_at', '?')}")
    except Exception as exc:  # noqa: BLE001 — the model must never hold or lose a message
        return Result(SOURCE, "error", None, type(exc).__name__)
