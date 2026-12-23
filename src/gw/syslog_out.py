"""Sender of events to an external syslog server or SIEM (ADR-0039): format, transport, the loop of the
service ``mkmg-syslog``.

At least once: rows leave the queue only after the server took them. TCP has no answer of its own, so each
batch has a connection that we close first and then wait for the server to close too: it has read everything.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from gw import __version__, events
from gw.db.models_events import EventOut
from gw.db.models_rejects import JournalCursor
from gw.settings import SettingsService

STATE = "syslog-state.json"  # in the data directory: the page and the daily report read it
CURSOR = "syslog-postfix"
JOURNALCTL = "/usr/bin/journalctl"
BATCH = 500
TIMEOUT = 15  # seconds to connect, and for each write
CLOSE_WAIT = 5  # seconds for the server to close after us
MAX_LINE = 8192  # bytes: what every receiver takes; a longer text is cut
PAUSE, IDLE, MAX_PAUSE = 5, 15, 60  # seconds: between looks at the queue; while off; after failures
FACILITY = {f"local{i}": 16 + i for i in range(8)}
MAIL = 2


@dataclass(frozen=True)
class Config:
    enabled: bool
    host: str
    port: int
    protocol: str
    format: str
    framing: str
    facility: str
    tls_ca: str
    tls_name: str
    postfix: bool
    subject: bool
    max_pending: int
    hostname: str

    @classmethod
    def load(cls, session: Session) -> Config:
        s = SettingsService(session)
        g = lambda k: s.get(f"syslog.{k}")  # noqa: E731
        return cls(g("enabled") == "on", g("host"), g("port"), g("protocol"), g("format"), g("framing"),
                   g("facility"), g("tls_ca"), g("tls_name"), g("send_postfix") == "on", g("subject") == "on",
                   g("max_pending"), s.get("mail.hostname") or socket.gethostname())


# --- format ------------------------------------------------------------------------------------------------
def _word(text: str, limit: int) -> str:
    """A field of the syslog header: printable ASCII without spaces."""
    return re.sub(r"[^\x21-\x7e]", "_", text)[:limit] or "-"


def _line(facility: int, severity: int, at: str, host: str, app: str, msgid: str, text: str) -> bytes:
    head = f"<{facility * 8 + severity}>1 {at} {_word(host, 255)} {_word(app, 48)} - {_word(msgid, 32)} - "
    body = re.sub(r"[\x00-\x1f\x7f]", " ", text).encode("utf-8", "replace")
    return (head.encode("ascii") + body)[:MAX_LINE].decode("utf-8", "ignore").encode("utf-8")


def _cut(e: dict[str, Any]) -> dict[str, Any]:
    """JSON that fits: a line cut in the middle could not be read by anybody."""
    for key in ("detail", "reason", "old", "new", "subject", "rules", "object", "sender", "recipients"):
        if len(json.dumps(e, ensure_ascii=False).encode("utf-8", "replace")) <= MAX_LINE - 512:
            break
        if e.get(key):
            e = {**e, key: e[key][:3] if isinstance(e[key], list) else e[key][:100], "cut": True}
    return e


def _cef_head(text: Any) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_value(text: Any) -> str:
    return str(text).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def cef(e: dict[str, Any]) -> str:
    ms = int(datetime.fromisoformat(e["time"]).timestamp() * 1000)
    people = e.get("recipients") or []
    ext: list[tuple[str, Any]] = [
        ("rt", ms), ("externalId", e["id"]), ("src", e.get("client_ip")), ("suser", e.get("sender")),
        ("duser", ",".join(p["address"] for p in people)), ("act", e.get("result")),
        ("deviceDirection", {"in": 0, "out": 1}.get(e.get("direction", ""))),
        ("in", e.get("size")),
        ("reason", e.get("reason") or e.get("detail")), ("msg", e.get("subject") or e.get("object")),
        ("sourceUserName", e.get("actor")),
    ]
    custom = {"gatewayId": e.get("gw_id"), "queueId": e.get("queue_id"),
              "rules": ", ".join(e.get("rules", [])),
              "checks": " ".join(f"{k}:{v}" for k, v in e.get("checks", {}).items()),
              "scores": " ".join(f"{k}:{v}" for k, v in e.get("scores", {}).items()),
              "status": ",".join(p["status"] for p in people)}
    if "old" in e:
        custom |= {"oldValue": e["old"], "newValue": e["new"]}
    if e.get("code"):
        custom |= {"reply": e["code"], "blocklist": e.get("blocklist")}
    for n, (label, value) in enumerate(((k, v) for k, v in custom.items() if v), 1):
        if n > 6:  # CEF has six custom strings
            break
        ext += [(f"cs{n}Label", label), (f"cs{n}", value)]
    level = {events.WARNING: 7, events.NOTICE: 4}.get(e["severity"], 2)
    parts = ("CEF:0", "MK", "MK MG", __version__, e["event"], e["event"], level)
    head = "|".join(_cef_head(x) for x in parts)
    return head + "|" + " ".join(f"{k}={_cef_value(v)}" for k, v in ext if k and v not in (None, ""))


def render(e: dict[str, Any], cfg: Config) -> bytes:
    e = _cut(e)
    if cfg.format == "cef":
        text = cef(e)
    else:
        body = {k: v for k, v in e.items() if k != "severity" and v not in ("", None)}
        text = json.dumps({"product": "MK MG", "gateway": cfg.hostname, **body}, ensure_ascii=False)
    return _line(FACILITY[cfg.facility], e["severity"], e["time"], cfg.hostname, "mkmg", e["event"], text)


# --- transport ---------------------------------------------------------------------------------------------
def _context(cfg: Config) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cadata=cfg.tls_ca or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # the certificate of the server itself may be given instead of its authority
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def send(lines: list[bytes], cfg: Config) -> None:
    """Hand the lines over or raise OSError (ssl errors are one too). Part of them may have arrived then."""
    if not cfg.host:
        raise OSError("no server is set")
    if cfg.protocol == "udp":
        family, kind, proto, _name, addr = socket.getaddrinfo(cfg.host, cfg.port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect(addr)
            for n, line in enumerate(lines, 1):
                sock.send(line)
                if n % 50 == 0:
                    time.sleep(0.01)  # a burst overflows the buffer of the receiver
            time.sleep(0.05)
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)  # "nobody listens" of a host nearby
            if err:
                raise OSError(err, "the server does not take UDP on this port")
        return
    data = b"".join(b"%d %s" % (len(x), x) if cfg.framing == "length" else x + b"\n" for x in lines)
    with socket.create_connection((cfg.host, cfg.port), timeout=TIMEOUT) as raw:
        sock = raw
        if cfg.protocol == "tls":
            sock = _context(cfg).wrap_socket(raw, server_hostname=cfg.tls_name or cfg.host)
        with sock:
            sock.sendall(data)
            _finish(sock)


def _finish(sock: socket.socket) -> None:
    """Close our side and wait for the other: a reset means the server did not read everything."""
    sock.settimeout(CLOSE_WAIT)
    try:
        if isinstance(sock, ssl.SSLSocket):
            sock.unwrap()  # says goodbye and waits for the answer
            return
        sock.shutdown(socket.SHUT_WR)
        while sock.recv(4096):
            pass
    except TimeoutError:  # it keeps the connection open: alive, everything is handed over
        return
    except (ssl.SSLEOFError, ssl.SSLZeroReturnError):  # closed without the TLS goodbye
        return
    except ssl.SSLError as exc:
        if "APPLICATION_DATA_AFTER_CLOSE_NOTIFY" not in str(exc):
            raise
    except OSError as exc:
        if exc.errno:  # 0: the end of the connection without the TLS goodbye
            raise


# --- queue → server ----------------------------------------------------------------------------------------
def _journal(session: Session, run: Callable[..., Any]) -> tuple[list[dict[str, Any]], str | None]:
    """The next lines of the Postfix log and the cursor after them. The first look only marks the place."""
    row = session.get(JournalCursor, CURSOR, populate_existing=True)
    base = [JOURNALCTL, "--no-pager", "-o", "json", "-u", "postfix"]

    def read(*more: str) -> tuple[int, list[str], str]:
        done = run([*base, *more], capture_output=True, text=True, timeout=60, check=False)
        return (done.returncode, [x for x in (done.stdout or "").split("\n") if x.strip()],
                str(done.stderr or ""))

    if row is not None:
        rc, lines, err = read("--after-cursor", row.cursor, "--lines", f"+{BATCH}")
        if rc == 0:
            got = [json.loads(x) for x in lines]
            return got, got[-1]["__CURSOR"] if got else None
        if "cursor" not in err.lower():
            raise RuntimeError(f"journalctl exit {rc}: {err.strip()[:200]}")
    rc, lines, err = read("--lines", "1")
    if rc != 0 and err.strip():
        raise RuntimeError(f"journalctl exit {rc}: {err.strip()[:200]}")
    return [], json.loads(lines[-1])["__CURSOR"] if lines else None


def _postfix_line(entry: dict[str, Any], cfg: Config) -> bytes:
    text = entry.get("MESSAGE")
    if isinstance(text, list):  # bytes that are not UTF-8
        text = bytes(text).decode("utf-8", "replace")
    at = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, UTC)
    level = str(entry.get("PRIORITY", "6"))
    return _line(MAIL, int(level) if level in "01234567" else 6, at.isoformat(timespec="milliseconds"),
                 cfg.hostname, str(entry.get("SYSLOG_IDENTIFIER") or "postfix"), "-", str(text or ""))


def _keep_cursor(session: Session, cursor: str) -> None:
    row = session.get(JournalCursor, CURSOR)
    if row is None:
        session.add(JournalCursor(name=CURSOR, cursor=cursor))
    else:
        row.cursor, row.updated_at = cursor, datetime.now(UTC)


def _lines(session: Session, row: EventOut, cfg: Config) -> list[bytes]:
    """An event that cannot be put into words must not hold up the others for ever."""
    try:
        return [render(e, cfg) for e in events.describe(session, row, cfg.subject)]
    except SQLAlchemyError:
        raise
    except Exception as exc:  # noqa: BLE001 — said in the journal, and the event goes without its details
        print(f"syslog: event {row.kind} {row.ref}: {type(exc).__name__}", file=sys.stderr, flush=True)
        return [render({"id": f"{row.kind}-{row.ref}", "event": f"{row.kind}.unreadable",
                        "severity": events.WARNING, "time": datetime.now(UTC).isoformat()}, cfg)]


def step(session: Session, cfg: Config, run: Callable[..., Any] = subprocess.run,
         out: Callable[[list[bytes], Config], None] = send) -> int:
    """Send one batch and take it out of the queue; returns how many lines went."""
    rows = session.scalars(select(EventOut).order_by(EventOut.id).limit(BATCH)).all()
    ids = [r.id for r in rows]
    lines = [line for r in rows for line in _lines(session, r, cfg)]
    cursor = None
    if cfg.postfix:
        entries, cursor = _journal(session, run)
        lines += [_postfix_line(e, cfg) for e in entries]
    session.rollback()  # nothing is held in the database while the server is slow
    if lines:
        out(lines, cfg)
    if ids:
        session.execute(delete(EventOut).where(EventOut.id.in_(ids)))
    if cursor:
        _keep_cursor(session, cursor)
    session.commit()
    return len(lines)


def trim(session: Session, keep: int) -> int:
    """Drop the oldest events above the limit; returns how many."""
    edge = session.scalar(select(EventOut.id).order_by(EventOut.id.desc()).offset(keep).limit(1))
    if edge is None:
        return 0
    n = session.execute(delete(EventOut).where(EventOut.id <= edge)).rowcount or 0
    session.commit()
    return n


def clear(session: Session) -> None:
    """Switched off: nothing waits, and the next start begins from then on."""
    session.execute(delete(EventOut))
    session.execute(delete(JournalCursor).where(JournalCursor.name == CURSOR))
    session.commit()


def waiting(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(EventOut)) or 0


# --- state -------------------------------------------------------------------------------------------------
def read_state(data_dir: str) -> dict[str, Any]:
    try:
        got = json.loads((Path(data_dir) / STATE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        got = None
    return got if isinstance(got, dict) else {}


def write_state(data_dir: str, **changes: Any) -> None:
    path = Path(data_dir) / STATE
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(read_state(data_dir) | changes), encoding="utf-8")
    tmp.replace(path)


def reason(exc: BaseException) -> str:
    """What the page shows: the words of the system without numbers of errors."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"certificate: {exc.verify_message}"
    if isinstance(exc, TimeoutError):
        return "no answer in time"
    return str(getattr(exc, "strerror", None) or exc)[:300]


class Sender:
    def __init__(self, factory: Callable[[], Session], data_dir: str,
                 run: Callable[..., Any] = subprocess.run,
                 out: Callable[[list[bytes], Config], None] = send) -> None:
        self.factory, self.data_dir, self.run, self.out = factory, data_dir, run, out
        self.fails = 0

    def round(self) -> float:
        """One look at the queue; returns the seconds until the next."""
        now = lambda: datetime.now(UTC).isoformat(timespec="seconds")  # noqa: E731
        with self.factory() as s:
            cfg = Config.load(s)
            if not cfg.enabled:
                clear(s)
                (Path(self.data_dir) / STATE).unlink(missing_ok=True)
                self.fails = 0
                return IDLE
            try:
                n = step(s, cfg, self.run, self.out)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                s.rollback()
                self.fails += 1
                state = read_state(self.data_dir)
                since = state.get("failing_since") or now()
                lost = trim(s, cfg.max_pending)
                write_state(self.data_dir, error=reason(exc), error_at=now(), failing_since=since,
                            lost=int(state.get("lost") or 0) + lost)
                if self.fails == 1:
                    print(f"syslog: not sent, trying again: {reason(exc)}", file=sys.stderr, flush=True)
                return min(MAX_PAUSE, PAUSE * 2 ** min(self.fails, 6))
        if n or read_state(self.data_dir).get("failing_since"):
            if self.fails:
                print("syslog: the server takes events again", flush=True)
            self.fails = 0
            write_state(self.data_dir, ok_at=now(), failing_since=None)
        return 0 if n >= BATCH else PAUSE

    def forever(self) -> None:
        while True:
            try:
                pause = self.round()
            except Exception as exc:  # noqa: BLE001 — the database may be restarting: the queue waits in it
                print(f"syslog: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr, flush=True)
                pause = IDLE
            time.sleep(pause)


def probe(cfg: Config) -> bytes:
    now = datetime.now(UTC)
    return render({"id": f"test-{int(now.timestamp())}", "event": "test", "severity": events.INFO,
                   "time": now.isoformat(timespec="milliseconds"), "object": "Test event of MK MG"}, cfg)
