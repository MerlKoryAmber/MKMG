"""Postfix policy service (``check_policy_service inet:127.0.0.1:10040``) and the AD list downloader.

Decides at RCPT time, before the message is accepted, from the database only (AD is not asked here):

* gateway database unreachable                        → ``450 4.3.0`` (both ports);
* inbound, an address of the gateway host itself (``<postmaster>``, ``root@[ip]``) → ``550 5.7.1``;
* inbound, address in the mailbox list      → ``DUNNO`` (accept);
* no enabled rule that only blocks addresses not in AD (ADR-0043), or no list yet → ``DUNNO`` (accept);
* such a rule, and the list is older than ad.max_list_age_hours → ``450 4.4.3``;
* such a rule, the address first asked before the latest successful download → ``550 5.1.1``;
* such a rule, the address first asked after it (maybe a new mailbox)       → ``450 4.2.0``.

Outbound: at most ``out.rate_limit_per_domain`` messages a minute per sender domain, more
→ ``450 4.7.1`` (the sender's server retries; nothing is lost). A message counts once (Postfix ``instance``).
One sender address has a limit of recipients (ADR-0046): over it ``450 4.7.1``, or ``550 5.7.1`` until an
administrator unblocks the sender.

Inbound from a domain that needs TLS (``tls.domains``, ADR-0044) over an open connection → ``450 4.7.10``.
SPF is not asked for ``smtp.skip_senders`` (ADR-0045).

So 550 is given only when a list downloaded *after* the first attempt still lacks the address
(CLAUDE.md, «Грабли»: 450 vs 550). The same process downloads the list every ad.sync_interval_minutes.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import text

from gw.mail import ad, sender_limit
from gw.mail.postfix import tls_needs
from gw.mail.spf import SpfChecker
from gw.model.senders import matches
from gw.rules import store
from gw.rules.engine import RuleError, RuleSet, refused_on_receipt
from gw.settings import SettingsService
from gw.settings.validators import items

log = logging.getLogger("gw.policy")
REFRESH_SECONDS = 5
OUTBOUND_PORT = "26"  # only for a Postfix whose files are older than policy_context (ADR-0032)
UNKNOWN_KEEP = timedelta(days=2)

DUNNO = "DUNNO"
DB_DOWN = "450 4.3.0 Mail system temporarily unavailable, try again later"
LIST_STALE = "450 4.4.3 <{rcpt}>: Recipient check temporarily unavailable, try again later"
NOT_YET = "450 4.2.0 <{rcpt}>: Recipient not yet known, try again later"
NO_MAILBOX = "550 5.1.1 <{rcpt}>: Recipient address rejected: no such mailbox"
BLOCKED = "550 5.7.1 <{rcpt}>: Recipient address rejected: blocked by a rule"
LOCAL = "550 5.7.1 <{rcpt}>: Relay access denied"
RATE_LIMITED = "450 4.7.1 Too many messages from {domain} this minute, try again later"
SENDER_DELAYED = "450 4.7.1 Too many recipients from this sender for now, try again later"
SENDER_BLOCKED = ("550 5.7.1 This sender is blocked by the mail gateway for sending too much, "
                  "ask its administrator")
TLS_NEEDED = "450 4.7.10 This gateway takes mail from {domain} over an encrypted connection only"
RATE_WINDOW = 60.0
NOTE_AGAIN = 60.0  # seconds: the row of a delayed sender is not written at every refusal
SEEN_KEEP = 10000  # message instances remembered (one count per message)

KEYS = ("mail.relay_domains", "ad.servers", "ad.security", "ad.base_dn", "ad.bind_user",
        "ad.sync_filter", "ad.timeout_seconds", "ad.sync_interval_minutes", "ad.max_list_age_hours",
        "ad.sync_max_drop_percent", "spf.check", "spf.fail_action",
        "check.timeout_seconds", "mail.trusted_networks",
        "dnsbl.skip_networks", "mail.hostname", "out.rate_limit_per_domain",
        "tls.domains", "smtp.skip_senders", "out.sender_limit", "out.sender_limit_minutes",
        "out.sender_limit_action", "out.sender_limit_skip")


def outbound(attrs: dict[str, str]) -> bool:
    """Our Postfix files say it (``policy_context``): a changed port never turns outbound into inbound."""
    context = attrs.get("policy_context")
    return context == "out" if context in ("in", "out") else attrs.get("server_port") == OUTBOUND_PORT


def aware(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything stored is UTC."""
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass
class State:
    db_ok: bool = False
    domains: frozenset[str] = frozenset()
    rules: RuleSet | None = None  # only when one of them refuses on receipt
    values: dict | None = None
    need_tls: frozenset[str] = frozenset()  # sender domains
    blocked: frozenset[str] = frozenset()  # senders
    loaded_at: float = 0.0


class Policy:
    def __init__(self, session_factory, secret_file: str, fetch=ad.ldap3_fetch, clock=time.monotonic,
                 now=lambda: datetime.now(UTC), spf: SpfChecker | None = None):
        self.spf = spf or SpfChecker()
        self.session_factory = session_factory
        self.secret_file = secret_file
        self.fetch = fetch
        self.clock = clock
        self.now = now
        self.state = State()
        self._broken = ""
        self._sent: dict[str, deque[float]] = {}  # sender domain → times of counted messages
        self._recipients = sender_limit.Counter()
        self._noted: dict[str, float] = {}  # sender → when its row was written
        self._seen: OrderedDict[str, bool] = OrderedDict()  # message instance → allowed

    # --- settings -------------------------------------------------------------------------------
    def refresh(self, force: bool = False) -> None:
        if not force and self.clock() - self.state.loaded_at < REFRESH_SECONDS:
            return
        try:
            with self.session_factory() as session:
                session.execute(text("select 1"))
                s = SettingsService(session)
                values = {k: s.get(k) for k in KEYS}
                rules = self._rules(session)
                blocked = sender_limit.blocked(session)
        except Exception as exc:  # noqa: BLE001 — any DB problem means "database unavailable"
            if self.state.db_ok:
                log.warning("database unavailable: %s", exc)
            self.state = State(db_ok=False, loaded_at=self.clock())
            return
        for sender in self.state.blocked - blocked:  # unblocked: counted from nothing again
            self._recipients.reset(sender)
        self.state = State(
            need_tls=frozenset(d for d, _out, incoming in tls_needs(values["tls.domains"])
                               if incoming == "encrypt"),
            blocked=blocked, db_ok=True,
            domains=frozenset(d.lower() for d in items(values["mail.relay_domains"])),
            rules=rules, values=values, loaded_at=self.clock(),
        )

    def _rules(self, session) -> RuleSet | None:
        if not store.by_ad_list(session):
            return None
        try:
            rs = store.load(session)
        except RuleError as exc:  # the filter holds the mail then: nobody is refused by broken rules
            if str(exc) != self._broken:  # asked every few seconds: said once
                log.warning("rules: %s", exc)
            self._broken = str(exc)
            return None
        self._broken = ""
        return rs if any(r.refuses_on_receipt for r in rs.rules) else None

    def ad_config(self) -> ad.AdConfig:
        v = self.state.values or {}
        try:
            password = Path(self.secret_file).read_text(encoding="utf-8").strip()
        except OSError:
            password = ""
        return ad.AdConfig(servers=tuple(items(v.get("ad.servers", ""))),
                           security=v.get("ad.security", "ldaps"),
                           base_dn=v.get("ad.base_dn", ""), bind_user=v.get("ad.bind_user", ""),
                           password=password, sync_filter=v.get("ad.sync_filter", ""),
                           timeout=v.get("ad.timeout_seconds", 30))

    # --- decision -------------------------------------------------------------------------------
    def decide(self, attrs: dict[str, str]) -> str:
        if attrs.get("protocol_state", "").upper() != "RCPT":
            return DUNNO
        self.refresh()
        rcpt = attrs.get("recipient", "")
        if not self.state.db_ok:
            return DB_DOWN
        if outbound(attrs):
            action = self._blocked(attrs) or self._rate(attrs)
            return self._sender(attrs) if action == DUNNO else action
        rcpt = rcpt.removesuffix(".")  # user@domain. is the same mailbox
        domain = rcpt.rpartition("@")[2].lower() if "@" in rcpt else ""
        # Postfix takes these as local (mydestination, its own IP): nobody outside writes to root of this host
        if domain in ("", "localhost") or domain.startswith("["):
            return LOCAL.format(rcpt=rcpt)
        if domain not in self.state.domains:
            return DUNNO  # not ours: reject_unauth_destination decides
        sender_domain = attrs.get("sender", "").rpartition("@")[2].lower()
        if sender_domain in self.state.need_tls and not attrs.get("encryption_protocol"):
            return TLS_NEEDED.format(domain=sender_domain)
        action = self._recipient(rcpt, attrs) if self.state.rules is not None else DUNNO
        if action != DUNNO:
            return action
        return self._spf(attrs) or DUNNO

    def _exempt(self, attrs: dict[str, str], key: str) -> bool:
        entries = frozenset(e.lower() for e in items((self.state.values or {}).get(key, "")))
        return bool(entries) and matches(attrs.get("sender", ""), entries)

    def _blocked(self, attrs: dict[str, str]) -> str | None:
        if attrs.get("sender", "").lower() not in self.state.blocked:
            return None
        return None if self._exempt(attrs, "out.sender_limit_skip") else SENDER_BLOCKED

    def _sender(self, attrs: dict[str, str]) -> str:
        """Each RCPT is one recipient. A non-delivery report has no sender and is not counted."""
        v, sender = self.state.values or {}, attrs.get("sender", "").lower()
        limit = v.get("out.sender_limit", 0)
        if not limit or not sender or self._exempt(attrs, "out.sender_limit_skip"):
            return DUNNO
        minutes, action, now = v["out.sender_limit_minutes"], v["out.sender_limit_action"], self.clock()
        if self._recipients.take(sender, limit, minutes * 60.0, now):
            return DUNNO
        block = action == sender_limit.BLOCK
        if block or now - self._noted.get(sender, -NOTE_AGAIN) >= NOTE_AGAIN:
            self._noted = {s: t for s, t in self._noted.items() if now - t < NOTE_AGAIN} | {sender: now}
            try:
                with self.session_factory() as session:
                    sender_limit.note(session, sender[:320], action, limit, minutes, self.now())
            except Exception as exc:  # noqa: BLE001 — not written down: refused for now, never for good
                log.warning("sender over the limit is not recorded: %s", exc)
                self._noted.pop(sender, None)
                return SENDER_DELAYED
        if not block:
            return SENDER_DELAYED
        # in force at once; the count is over, so that nothing of it is left after "Unblock"
        self.state = replace(self.state, blocked=self.state.blocked | {sender})
        self._recipients.reset(sender)
        return SENDER_BLOCKED

    def _rate(self, attrs: dict[str, str]) -> str:
        limit = (self.state.values or {}).get("out.rate_limit_per_domain", 0)
        domain = attrs.get("sender", "").rpartition("@")[2].lower()
        if not limit or not domain:
            return DUNNO
        instance = attrs.get("instance", "")
        if instance and instance in self._seen:  # the next RCPT of a message already counted
            return DUNNO if self._seen[instance] else RATE_LIMITED.format(domain=domain)
        now = self.clock()
        # Postfix sends ``instance`` in every smtpd policy request (since 2.2). Without it each RCPT counts:
        # stricter, never looser (a key by client and sender would merge different messages).
        self._forget(now)
        times = self._sent.setdefault(domain, deque())
        allowed = len(times) < limit
        if allowed:
            times.append(now)
        if instance:
            self._seen[instance] = allowed
            while len(self._seen) > SEEN_KEEP:
                self._seen.popitem(last=False)
        return DUNNO if allowed else RATE_LIMITED.format(domain=domain)

    def _forget(self, now: float) -> None:
        """Drop the times older than the window and the domains left without any (bounded memory)."""
        for domain in list(self._sent):
            times = self._sent[domain]
            while times and now - times[0] >= RATE_WINDOW:
                times.popleft()
            if not times:
                del self._sent[domain]

    def _spf(self, attrs: dict[str, str]) -> str | None:
        v = self.state.values
        if v["spf.check"] != "on" or self._exempt(attrs, "smtp.skip_senders"):
            return None
        skip = tuple(items(v["mail.trusted_networks"])) + tuple(items(v["dnsbl.skip_networks"]))
        return self.spf.decide(attrs, skip, v["spf.fail_action"], v["mail.hostname"] or "mkmg",
                               timeout=float(v["check.timeout_seconds"]))

    def _recipient(self, rcpt: str, attrs: dict[str, str]) -> str:
        try:
            with self.session_factory() as session:
                now = self.now()
                last_ok = aware(ad.state(session).last_ok_at)
                rule = refused_on_receipt(self.state.rules, attrs.get("sender", ""),
                                          attrs.get("client_address"), rcpt, now,
                                          store.DbDirectory(session, now, stale=True))
                if rule is None:
                    return DUNNO
                if ad.known(session, rcpt):  # the rule names this mailbox too: nothing to wait for
                    return self._sure(session, last_ok, BLOCKED, rcpt)
                max_age = timedelta(hours=self.state.values["ad.max_list_age_hours"])
                if last_ok is None or now - last_ok > max_age:
                    session.rollback()
                    return LIST_STALE.format(rcpt=rcpt)
                first = aware(ad.first_seen_unknown(session, rcpt, now))
                if last_ok > first:
                    return self._sure(session, last_ok, NO_MAILBOX, rcpt)
        except Exception as exc:  # noqa: BLE001
            log.warning("database error at RCPT: %s", exc)
            return DB_DOWN
        return NOT_YET.format(rcpt=rcpt)

    @staticmethod
    def _sure(session, last_ok: datetime | None, refusal: str, rcpt: str) -> str:
        """A refusal for good only when the list is the one it was at the first question: a download that came
        in between may have brought this very mailbox."""
        session.rollback()
        session.expire_all()
        same = aware(ad.state(session).last_ok_at) == last_ok
        return (refusal if same else NOT_YET).format(rcpt=rcpt)

    # --- download -------------------------------------------------------------------------------
    def sync_once(self) -> tuple[bool, str]:
        self.refresh(force=True)
        if not self.state.db_ok:
            return False, "database unavailable"
        with self.session_factory() as session:
            ok, msg = ad.sync(session, self.ad_config(), self.state.domains,
                              self.state.values["ad.sync_max_drop_percent"], fetch=self.fetch, now=self.now())
            ad.purge_unknown(session, self.now() - UNKNOWN_KEEP)
        return ok, msg

    def interval_seconds(self) -> int:
        v = self.state.values or {}
        return 60 * int(v.get("ad.sync_interval_minutes", 15))


# --- Postfix policy delegation protocol (name=value lines, empty line ends a request) -------------
async def _handle(policy: Policy, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    loop = asyncio.get_running_loop()
    try:
        while True:
            attrs: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=300)
                if not line:
                    return
                line = line.rstrip(b"\r\n")
                if not line:
                    break
                name, _, value = line.decode("utf-8", errors="replace").partition("=")
                attrs[name] = value
            try:  # DB calls block: keep them off the event loop
                action = await loop.run_in_executor(None, policy.decide, attrs)
            except Exception:  # noqa: BLE001 — an internal error must defer the sender, never 5xx
                log.exception("policy error")
                action = DB_DOWN
            if attrs.get("protocol_state", "").upper() == "RCPT":
                log.info("client=%s from=<%s> rcpt=<%s> port=%s action=%s", attrs.get("client_address"),
                         attrs.get("sender"), attrs.get("recipient"), attrs.get("server_port"), action)
            writer.write(f"action={action}\n\n".encode())
            await writer.drain()
    except (TimeoutError, ConnectionError):
        return
    finally:
        writer.close()


async def _sync_loop(policy: Policy) -> None:
    loop = asyncio.get_running_loop()
    while True:
        ok = False
        try:
            ok, msg = await loop.run_in_executor(None, policy.sync_once)
            (log.info if ok else log.warning)("AD mailbox list download: %s", msg)
        except Exception:  # noqa: BLE001 — keep serving RCPT with the previous list
            log.exception("AD mailbox list download failed")
        # after a failure retry within a minute; the previous list keeps serving meanwhile
        await asyncio.sleep(policy.interval_seconds() if ok else min(60, policy.interval_seconds()))


async def serve(policy: Policy, host: str, port: int) -> None:
    server = await asyncio.start_server(lambda r, w: _handle(policy, r, w), host, port)
    log.info("policy service listening on %s:%s", host, port)
    sync_task = asyncio.create_task(_sync_loop(policy))
    try:
        async with server:
            await server.serve_forever()
    finally:
        sync_task.cancel()
