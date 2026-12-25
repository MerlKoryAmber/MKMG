"""The second factor of the console: a client of the API of MK 2FA (ADR-0047).

The gateway checks the password itself, then asks MK 2FA to confirm the person: a button in Express or a code,
as its policy says. Only a successful ``consume`` lets in, and only for the same person and the same attempt.
An attempt lives in the memory of the console (one process). The secret goes nowhere but the request header.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from gw.settings import SettingsService

API = "/api/v1/mfa"
MAX_ANSWER = 64 * 1024
LIFE = 600.0  # seconds: MK 2FA ends the request earlier
MAX_ATTEMPTS = 500
POLL, POLL_MAX = 3, 30  # seconds between questions; one service may ask 30 times a minute
CODE = re.compile(r"[0-9]{6,10}")
_ID = re.compile(r"[A-Za-z0-9._~-]{1,200}")
PENDING = ("pending_push", "pending_code")

Answer = tuple[int, dict[str, Any], int]  # HTTP status, body, Retry-After in seconds


class MfaError(Exception):
    """``reason``: down (no useful answer), busy (429), refused (403: no second factor for this person)."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class Config:
    url: str
    ca: str
    timeout: int
    secret: str

    @property
    def ready(self) -> bool:
        return bool(self.url and self.secret)


def read_secret(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def config(svc: SettingsService, secret_file: str) -> Config:
    url = svc.get("mfa.url").rstrip("/")
    if url and not url.endswith(API):
        url += API
    return Config(url, svc.get("mfa.ca"), svc.get("mfa.timeout_seconds"), read_secret(secret_file))


def request(cfg: Config, method: str, path: str, body: dict[str, Any] | None = None, key: str = "") -> Answer:
    """One request. Redirects are not followed: the secret must not travel. Raises MfaError("down")."""
    where = urlsplit(cfg.url)
    headers = {"Authorization": f"Bearer {cfg.secret}", "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json"
    if key:
        headers["Idempotency-Key"] = key
    conn = None
    try:
        ctx = ssl.create_default_context(cadata=cfg.ca or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # as in syslog_out
        conn = http.client.HTTPSConnection(where.hostname or "", where.port or 443, timeout=cfg.timeout,
                                           context=ctx)
        conn.request(method, where.path + path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_ANSWER + 1)
        after = resp.headers.get("Retry-After", "")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise MfaError("down", _why(exc)) from exc
    finally:
        if conn is not None:
            conn.close()
    try:
        got = json.loads(raw) if len(raw) <= MAX_ANSWER else None
    except ValueError:
        got = None
    if not isinstance(got, dict):
        raise MfaError("down", f"HTTP {resp.status}")
    return resp.status, got, int(after) if after.isascii() and after.isdecimal() and len(after) < 6 else 0


def _why(exc: Exception) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"certificate: {exc.verify_message}"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, OSError) and exc.strerror:
        return exc.strerror
    return type(exc).__name__  # never the text: a ValueError of a header quotes its value


Call = Callable[..., Answer]


def check(cfg: Config, call: Call = request) -> None:
    """The address and the secret are right: a request that does not exist is answered "not found"."""
    status, got, _after = call(cfg, "GET", f"/challenges/mkmg-check-{secrets.token_hex(8)}")
    error = got.get("error")
    if status == 404 and isinstance(error, dict) and error.get("code") == "not_found":
        return
    reason = "denied" if status in (401, 403) else "busy" if status == 429 else "down"
    raise MfaError(reason, f"HTTP {status}")


@dataclass
class Attempt:
    """A password that was right, waiting for the second factor."""

    user: str
    stamp: str  # of the account as it was: a password changed meanwhile ends the attempt
    login: str  # the name in MK 2FA
    lang: str
    next: str
    ip: str
    ends: float
    context: str = field(default_factory=lambda: "mkmg-" + secrets.token_hex(16))
    consume_key: str = field(default_factory=lambda: secrets.token_hex(16))
    consuming: bool = False  # asked for the result, the answer may be lost
    challenge: str = ""
    status: str = ""
    wait: int = POLL
    note: str = ""  # shown once: wrong_code, reused_code, bad_code, busy, down
    lock: threading.Lock = field(default_factory=threading.Lock)


def same_person(a: str, b: str) -> bool:
    """``CORP\\ivanov``, ``ivanov@corp.example`` and ``Ivanov`` are one login, as MK 2FA takes them."""

    def bare(name: str) -> str:
        return name.strip().rpartition("\\")[2].partition("@")[0].casefold()

    return bool(bare(a)) and bare(a) == bare(b)


class Second:
    """The steps of one attempt. ``waiting``, ``ok``, ``denied``, ``over`` (start again) or ``down`` (MK 2FA
    does not know this gateway any more)."""

    def __init__(self, cfg: Config, call: Call = request) -> None:
        self.cfg, self.call = cfg, call

    def _twice(self, method: str, path: str, body: dict[str, Any], key: str) -> Answer:
        """A lost answer is asked for again under the same key: no second push, no code used up."""
        try:
            got = self.call(self.cfg, method, path, body, key)
        except MfaError:
            return self.call(self.cfg, method, path, body, key)
        return self.call(self.cfg, method, path, body, key) if got[0] == 503 else got

    def start(self, a: Attempt, action: str) -> None:
        if not self.cfg.ready:
            raise MfaError("down", "not configured")
        body = {"username": a.login, "context": a.context, "action": action, "client_ip": a.ip}
        status, got, _after = self._twice("POST", "/challenges", body, secrets.token_hex(16))
        if status == 403:
            raise MfaError("refused")
        if status == 429:
            raise MfaError("busy")
        if status not in (200, 201) or not _ID.fullmatch(str(got.get("challenge_id", ""))) \
                or got.get("status") not in PENDING:
            raise MfaError("down", f"HTTP {status}")
        a.challenge = got["challenge_id"]
        self._state(a, got)

    def _state(self, a: Attempt, got: dict[str, Any]) -> None:
        a.status = got["status"]
        ms = got.get("poll_after_ms")
        a.wait = min(POLL_MAX, max(POLL, ms // 1000)) if isinstance(ms, int) else POLL

    def poll(self, a: Attempt) -> str:
        try:
            status, got, after = self.call(self.cfg, "GET", f"/challenges/{a.challenge}")
        except MfaError:
            a.note = "down"
            return "waiting"
        if status == 429 or status >= 500:
            a.wait = min(POLL_MAX, max(POLL, after))
            return "waiting"
        now = got.get("status")
        if status == 200 and now in PENDING:
            self._state(a, got)
            return "waiting"
        if status == 200 and (now == "approved" or (now == "consumed" and a.consuming)):
            return self._consume(a)
        if status in (401, 403):  # the secret was changed meanwhile
            return "down"
        return "denied" if status == 200 and now == "denied" else "over"

    def code(self, a: Attempt, code: str) -> str:
        if a.status != "pending_code":
            return self.poll(a)
        code = "".join(code.split())
        if not CODE.fullmatch(code):
            a.note = "bad_code"
            return "waiting"
        try:
            status, got, _after = self._twice("POST", f"/challenges/{a.challenge}/verify", {"code": code},
                                              secrets.token_hex(16))
        except MfaError:
            a.note = "down"
            return "waiting"
        if status == 200 and got.get("status") == "approved":
            return self._consume(a)
        if status == 422:
            if got.get("status") == "denied":
                return "denied"
            error = got.get("error")
            reused = isinstance(error, dict) and error.get("code") == "code_reused"
            a.note = "reused_code" if reused else "wrong_code"
            return "waiting"
        if status == 429 or status >= 500:
            a.note = "busy" if status == 429 else "down"
            return "waiting"
        return self.poll(a) if status in (401, 403, 409) else "over"

    def _consume(self, a: Attempt) -> str:
        """The only way in. Without an answer the attempt goes on: the next poll asks under the same key."""
        a.consuming = True
        try:
            status, got, _after = self._twice("POST", f"/challenges/{a.challenge}/consume",
                                              {"context": a.context}, a.consume_key)
        except MfaError:
            status, got = 503, {}
        if status == 429 or status >= 500:
            a.note, a.status = "down", "pending_push"  # keeps the page asking
            return "waiting"
        ok = (status == 200 and got.get("status") == "consumed" and got.get("context") == a.context
              and same_person(str(got.get("username", "")), a.login))
        return "ok" if ok else "over"

    def cancel(self, a: Attempt) -> None:
        with contextlib.suppress(MfaError):  # it ends by itself in a minute or two
            self.call(self.cfg, "POST", f"/challenges/{a.challenge}/cancel")


class Attempts:
    """Attempts by the token of their cookie; one for an account, the new one takes the place of the old."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock, self._rows, self.clock = threading.Lock(), {}, clock

    def add(self, a: Attempt) -> tuple[str, list[Attempt]]:
        """(token, attempts it replaced)."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = self.clock()
            old = [t for t, x in self._rows.items() if x.user == a.user or x.ends <= now]
            gone = [x for x in (self._rows.pop(t) for t in old) if x.ends > now]
            while len(self._rows) >= MAX_ATTEMPTS:
                self._rows.pop(next(iter(self._rows)))
            self._rows[token] = a
        return token, gone

    def get(self, token: str | None) -> Attempt | None:
        with self._lock:
            a = self._rows.get(token or "")
            return a if a is not None and a.ends > self.clock() else None

    def pop(self, token: str | None) -> Attempt | None:
        with self._lock:
            return self._rows.pop(token or "", None)
