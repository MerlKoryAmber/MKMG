"""The KAM rules in the filter (ADR-0022): a second SpamAssassin is asked at the same time as the main one.

The verdict ``kam``: score = second score - main score. Detail: the tests only the second one reported, then
``NAME*`` — a stock rule KAM gives another score, then ``-NAME`` — reported only by the main one.
It never holds a message: no answer in time or any failure gives ``error`` and the rest goes on without KAM.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Collection

from gw.mail import sa_rules, scanners
from gw.mail.scanners import Result

ADDR = ("127.0.0.1", 10027)  # mkmg-spamd-kam


def _rescored() -> set[str]:
    return {r["name"] for r in sa_rules.read_index() if r["stock"] is not None}


def ask(raw: bytes, timeout: float, max_size: int, scan: Callable | None = None,
        rescored: Callable[[], Collection[str]] = _rescored) -> Callable[[Result], Result]:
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
        lost = [x for x in first if x not in both]
        score = round(second.score - main.score, 3)
        if lost and score < 0:  # e.g. a DNS list answered only the main one: no merit of the message
            score = 0.0
        changed = set(rescored()) & set(first) if set(first) & set(both) else set()
        names = ([x for x in both if x not in first] + [f"{x}*" for x in both if x in changed]
                 + [f"-{x}" for x in lost])
        return Result("kam", "scored", score=score, detail=",".join(names))

    return finish
