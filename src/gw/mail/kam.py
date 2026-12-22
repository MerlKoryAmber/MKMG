"""The KAM rules in the filter (ADR-0022): a second SpamAssassin is asked at the same time as the main one.

The verdict ``kam``: what the rules that only the second one reported and the rules with another score add.
A rule only the main one reported (a DNS list that did not answer twice) is no work of KAM: its score is taken
out of the difference. Detail: the tests only the second one reported, then
``NAME*`` — a stock rule KAM gives another score, then ``-NAME`` — reported only by the main one.
It never holds a message: no answer in time or any failure gives ``error`` and the rest goes on without KAM.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from gw.mail import scanners
from gw.mail.scanners import Result

ADDR = ("127.0.0.1", 10027)  # mkmg-spamd-kam


Tables = tuple[dict[str, float], dict[str, float]]  # sa_rules.tables


def ask(raw: bytes, timeout: float, max_size: int, scan: Callable | None = None,
        tables: Callable[[], Tables] = lambda: ({}, {})) -> Callable[[Result], Result]:
    """Start the second scan; the returned function waits for it and compares it with the main result."""
    scan = scan or (lambda r, t, m: scanners.spamassassin(r, t, m, ADDR))
    got: list[Result | Exception] = []
    until = time.monotonic() + timeout

    def work() -> None:
        try:
            got.append(scan(raw, timeout, max_size))
        except Exception as exc:  # noqa: BLE001 — reported as a verdict, never as a failure of the filter
            got.append(exc)

    t = threading.Thread(target=work, name="kam", daemon=True)
    t.start()

    def finish(main: Result) -> Result:
        if main.result != "scored" or main.score is None:
            return Result("kam", "not_checked", detail=f"spam check {main.result}")
        t.join(max(0.0, until - time.monotonic()))
        if not got:
            return Result("kam", "error", detail=f"no answer in {timeout:g} s")
        if isinstance(got[0], Exception):
            return Result("kam", "error", detail=str(got[0])[:300])
        second = got[0]
        if second.result != "scored" or second.score is None:
            return Result("kam", "not_checked", detail=second.detail)
        first = [x for x in (main.detail or "").split(",") if x]
        both = [x for x in (second.detail or "").split(",") if x]
        scores, changed = tables()
        off = [x for x in first if x not in both and changed.get(x) == 0]  # switched off for KAM: not lost
        lost = [x for x in first if x not in both and x not in off]
        score = second.score - main.score + sum(scores.get(x, 0.0) for x in lost)
        if score < 0 and any(x not in scores for x in lost):  # not known: at least do not gain by it
            score = 0.0
        score = round(score, 3) + 0.0
        names = ([x for x in both if x not in first] + [f"{x}*" for x in both if x in first and x in changed]
                 + [f"{x}*" for x in off]
                 + [f"-{x}" for x in lost])
        return Result("kam", "scored", score=score, detail=",".join(names))

    return finish
