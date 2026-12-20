"""Features of a message for the shadow model: from the verdicts only, never from the message text
(ADR-0015 п. 2)."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable

VERSION = 1
_TEST = re.compile(r"^[A-Z0-9_]{1,40}$")


Row = tuple[str, str, float | None, str | None]


def build(verdicts: Iterable[Row], size: int, direction: str) -> dict[str, float]:
    """``verdicts``: (source, result, score, detail) as stored in ``verdicts`` or produced by the checks."""
    f: dict[str, float] = {"bias": 1.0, f"dir:{direction}": 1.0,
                           "size_log": round(math.log10(max(size, 1)), 3)}
    for source, result, score, detail in verdicts:
        if source == "model":
            continue  # never learn from itself
        if source == "spam" and result == "scored" and score is not None:
            f["sa_score"] = max(-20.0, min(float(score), 50.0)) / 10.0
            for test in (detail or "").split(","):
                test = test.strip()
                if _TEST.match(test):
                    f[f"sa:{test}"] = 1.0
        elif source in ("mime", "antivirus", "spf", "dkim"):
            f[f"{source}:{result}"] = 1.0
    return f
