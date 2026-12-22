"""The KAM rules in the filter (ADR-0022): a second SpamAssassin is asked at the same time as the main one.

The verdict ``kam``: score = second score - main score, detail = the tests only the second one reported.
It never holds a message: no answer in time or any failure gives ``error`` and the rest goes on without KAM.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from gw.mail import scanners
from gw.mail.scanners import Result

ADDR = ("127.0.0.1", 10027)  # mkmg-spamd-kam


def ask(raw: bytes, timeout: float, max_size: int,
        scan: Callable | None = None) -> Callable[[Result], Result]:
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
        known = set((main.detail or "").split(","))
        new = [x for x in (second.detail or "").split(",") if x and x not in known]
        return Result("kam", "scored", score=round(second.score - main.score, 3), detail=",".join(new))

    return finish
