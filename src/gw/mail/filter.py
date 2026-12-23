"""After-queue filter (Postfix ``pipe``): give every message a gw_id, record it, hand it back to Postfix.

Postfix runs ``mkmg filter --direction in|out ...`` with the message on stdin. The filter

1. reuses the gw_id of an earlier attempt of the same queue file, or issues a new one;
2. writes the message and its recipients to the database;
3. runs the checks (stage 2) and stores their verdicts;
4. applies the rules recipient by recipient (stages 3–4, ``gw.mail.dispatch``): deliver, quarantine
   or block; every delivery re-injects with ``sendmail -G -i`` (pickup has no content filter, no loop)
   and carries ``X-MKMG-ID`` and the verdict headers (any X-MKMG-* from outside is removed).

Any failure exits with 75 (EX_TEMPFAIL): Postfix keeps the message in its queue and retries.
The message is never lost and never silently dropped (PLAN.md §1.2 п. 4).
"""

from __future__ import annotations

import contextlib
import logging
import re
import signal
import subprocess
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw import events
from gw.db.engine import storable
from gw.db.models import Message, Recipient, utcnow
from gw.gwid import new_gw_id
from gw.mail import checks, dispatch, subject, watchdog
from gw.model import shadow
from gw.quarantine.store import Vault
from gw.settings import SettingsService

EX_OK = 0
EX_TEMPFAIL = 75
HEADER = b"X-MKMG-ID"
PREFIX = b"x-mkmg-"
SENDMAIL = "/usr/sbin/sendmail"
PORT_KEYS = {"in": "mail.port_in", "out": "mail.port_out"}
# Built-in, not settings: they only bound internal bookkeeping, never what happens to a message.
# A queue id is unique only while its queue file exists: reuse a gw_id only for an unfinished attempt that may
# still be in the queue, i.e. not older than queue.lifetime_days and this margin.
REUSE_MARGIN = timedelta(days=2)
SENDMAIL_TIMEOUT = 120  # seconds; on timeout the filter exits 75 and Postfix retries
DEFAULT_TIME_LIMIT = 300  # seconds, setting filter.time_limit_seconds

log = logging.getLogger("gw.filter")


@dataclass(frozen=True)
class Envelope:
    direction: str
    queue_id: str
    client_ip: str | None
    sender: str
    recipients: tuple[str, ...]


def add_header(raw: bytes, gw_id: str) -> bytes:
    return add_headers(raw, [("X-MKMG-ID", gw_id)])


def add_headers(raw: bytes, ours: list[tuple[str, str]]) -> bytes:
    """Prepend our headers and drop every X-MKMG-* header already in the header section
    (a sender must not be able to plant a verdict or a hold)."""
    m = re.search(rb"(\r?\n)\r?\n", raw)
    head, body = (raw, b"") if m is None else (raw[: m.end(1)], raw[m.end(1) :])
    kept: list[bytes] = []
    skipping = False
    for line in re.split(rb"(?<=\n)", head):  # keeps each line's own ending (LF or CRLF)
        if not line:
            continue
        if skipping and line[:1] in (b" ", b"\t"):
            continue  # folded continuation of a removed header
        skipping = line.split(b":", 1)[0].strip().lower().startswith(PREFIX)
        if not skipping:
            kept.append(line)
    top = b"".join(f"{k}: {' '.join(v.split())}\n".encode("utf-8", errors="replace") for k, v in ours)
    return top + b"".join(kept) + body


def record(session: Session, env: Envelope, size: int) -> str:
    """Store the message (or find the earlier attempt of the same run) and return its gw_id.

    One queue file may come in several runs, each with its own part of the recipients (Postfix splits a long
    list), also at the same time. A run therefore continues an earlier attempt only when the recipients are
    the same; anything else gets its own row, so that nobody in this run is left out. Recipients that an
    earlier attempt with another split has already finished keep that status: no second copy for them."""
    since = utcnow() - timedelta(days=SettingsService(session).get("queue.lifetime_days")) - REUSE_MARGIN
    wanted = list(dict.fromkeys(env.recipients))
    finished: dict[str, str] = {}
    same: Message | None = None
    for earlier in session.scalars(
        select(Message).where(Message.queue_id == env.queue_id, Message.received_at >= since,
                              Message.direction == env.direction, Message.env_from == env.sender,
                              Message.size == size, Message.outcome.in_(("filtering", "deferred")))
        .order_by(Message.received_at.desc())
    ):
        if same is None and {r.address for r in earlier.recipients} == set(wanted):
            same = earlier
        finished.update({r.address: r.status for r in earlier.recipients if r.status in dispatch.DONE})
    if same is not None:
        for r in same.recipients:
            if r.status not in dispatch.DONE:
                r.status = finished.get(r.address, r.status)
        same.outcome = "filtering"
        session.commit()
        return same.gw_id
    msg = Message(
        gw_id=new_gw_id(), port=SettingsService(session).get(PORT_KEYS[env.direction]),
        direction=env.direction,
        client_ip=env.client_ip, env_from=env.sender, size=size, queue_id=env.queue_id,
        outcome="filtering",
        recipients=[Recipient(address=r, status=finished.get(r, "pending")) for r in wanted],
    )
    session.add(msg)
    session.commit()
    return msg.gw_id


def set_outcome(session: Session, gw_id: str, outcome: str) -> None:
    """Message outcome; recipients already finished (delivered, quarantined, ...) keep their status."""
    msg = session.get(Message, gw_id)
    if msg is not None:
        msg.outcome = outcome
        for r in msg.recipients:
            if r.status not in dispatch.DONE:
                r.status = outcome
        if outcome != "deferred":
            events.message_done(session, gw_id)  # its failure stays inside
        session.commit()


def reinject(raw: bytes, env: Envelope, sendmail: str = SENDMAIL,
             recipients: list[str] | tuple[str, ...] | None = None) -> None:
    cmd = [sendmail, "-G", "-i", "-f", env.sender, "--", *(recipients or env.recipients)]
    done = subprocess.run(cmd, input=raw, capture_output=True, timeout=SENDMAIL_TIMEOUT, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"sendmail exit {done.returncode}: {done.stderr.decode(errors='replace')[:300]}")


def _syslog(text: str) -> None:
    import syslog  # POSIX only; imported here so unit tests run anywhere

    syslog.openlog("mkmg-filter", syslog.LOG_PID, syslog.LOG_MAIL)
    # addresses come from outside: syslog refuses a NUL and bytes that are not UTF-8
    syslog.syslog(syslog.LOG_INFO, text.encode("utf-8", "backslashreplace").decode().replace("\0", "\\0"))


def _say(emit, text) -> None:
    """A journal that fails changes nothing: a delivered message stays delivered, a deferred one deferred.

    ``text``: a string, or a function that makes it (then its errors change nothing either)."""
    with contextlib.suppress(Exception, FilterTimeout):
        emit(text() if callable(text) else text)


def _no_vault() -> Vault:
    raise RuntimeError("quarantine is not available in this process (no key file given)")


FilterTimeout = watchdog.FilterTimeout  # re-exported: callers and tests use filter.FilterTimeout


def run(session_factory, env: Envelope, raw: bytes, sendmail: str = SENDMAIL, emit=_syslog,
        services: checks.Services | None = None, vault=_no_vault, limit: int | None = None) -> int:
    """Filter one message; returns the exit code for Postfix pipe(8).

    A watchdog (SIGALRM, POSIX) turns a hung run into exit 75: Postfix keeps the message and retries."""
    alarm = hasattr(signal, "SIGALRM") and limit
    if alarm:
        watchdog.reset()
        signal.signal(signal.SIGALRM, watchdog.on_alarm)
        signal.alarm(int(limit))
    try:
        return _run(session_factory, env, raw, sendmail, emit, services, vault)
    except FilterTimeout:  # the alarm came outside the part that records it; any other exit code is a bounce
        return EX_TEMPFAIL
    finally:
        watchdog.disarm()


def _run(session_factory, env: Envelope, raw: bytes, sendmail, emit, services, vault) -> int:
    if env.direction not in PORT_KEYS or not env.recipients:
        _say(emit, f"queue_id={env.queue_id} result=defer reason=bad invocation")
        return EX_TEMPFAIL
    if any(storable(a) != a for a in (env.sender, *env.recipients)):
        # kept altered and read back, it would be somebody else's address: never deliver by a guess
        _say(emit, f"queue_id={env.queue_id} result=defer reason=address is not UTF-8")
        return EX_TEMPFAIL
    gw_id = None
    finished = False
    try:
        with session_factory() as session:
            gw_id = record(session, env, len(raw))
            subject.keep(session, gw_id, raw)
            cfg = checks.CheckConfig.load(session)
            results = checks.run_checks(raw, env.direction, env.client_ip, cfg, services)
            model = shadow.verdict(session, results, len(raw), env.direction)  # shadow: never decides
            if model is not None:
                results.append(model)
            checks.store(session, gw_id, results)
            done = dispatch.dispatch(session, gw_id, env, raw, results,
                                     lambda body, rcpts: reinject(body, env, sendmail, rcpts), vault,
                                     sendmail)
            watchdog.disarm()  # every copy is handed over and recorded: nothing left worth interrupting
            set_outcome(session, gw_id, done.outcome)
            finished = True
    except (Exception, FilterTimeout) as exc:  # noqa: BLE001 — any failure must defer, never lose the message
        watchdog.disarm()
        if not finished:  # otherwise only closing the session failed: a retry would send a second copy
            _say(emit, f"gw_id={gw_id or '-'} queue_id={env.queue_id} direction={env.direction} result=defer "
                       f"reason={type(exc).__name__}: {str(exc)[:200]}")
            if gw_id is not None:
                try:
                    with session_factory() as session:
                        set_outcome(session, gw_id, "deferred")
                except (Exception, FilterTimeout):  # noqa: BLE001, S110 — the DB may be the thing that failed
                    pass
            return EX_TEMPFAIL

    def line() -> str:
        summary = " ".join(f"{r.source}={r.result}" + (f"/{r.score:.1f}" if r.score is not None else "")
                           for r in results)
        return (f"gw_id={gw_id} queue_id={env.queue_id} direction={env.direction} "
                f"client={env.client_ip or '-'} from=<{env.sender}> rcpt={len(env.recipients)} "
                f"size={len(raw)} {summary} result={done.outcome} ({done.summary})")

    _say(emit, line)
    return EX_OK
