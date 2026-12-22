"""The filter watchdog (stage 8, ADR-0016 п. 2).

SIGALRM ends a hung run with ``FilterTimeout`` (the filter exits 75, Postfix keeps the message).
A hand-over to sendmail and the record that it happened form a critical section: an alarm that arrives
inside it is held and raised right after, so the run never stops between "sendmail accepted a copy" and
"the copy is recorded" — a retry would send that copy again. sendmail has its own timeout
(filter.SENDMAIL_TIMEOUT), so the section ends.
"""

from __future__ import annotations

import signal
from contextlib import contextmanager


class FilterTimeout(BaseException):
    """The whole filter run took longer than ``filter.time_limit_seconds``.

    Not an ``Exception``: libraries (dnspython, dkimpy) catch those, and the alarm comes only once."""


_state = {"depth": 0, "pending": False}


def on_alarm(_signum, _frame):
    if _state["depth"]:
        _state["pending"] = True
        return
    raise FilterTimeout("filter time limit reached")


def reset() -> None:
    _state["depth"], _state["pending"] = 0, False


def disarm() -> None:
    """No alarm from here on: the outcome is known, only its record is left."""
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)


@contextmanager
def critical():
    _state["depth"] += 1
    try:
        yield
    finally:
        _state["depth"] -= 1
    # reached only when the block finished without an exception: the hand-over is recorded
    if not _state["depth"] and _state["pending"]:
        _state["pending"] = False
        raise FilterTimeout("filter time limit reached (held until the delivery was recorded)")
