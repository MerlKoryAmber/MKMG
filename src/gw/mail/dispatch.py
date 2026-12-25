"""What happens to a checked message, recipient by recipient (stages 3–4, ADR-0012).

The rules give each recipient a decision; recipients with the same decision and the same changes get
one delivery. Each finished recipient is written to the database right after its step, so when a later
step fails (exit 75, Postfix retries the whole message) the retry skips the recipients already done.
Nobody loses a message. Delivery is at-least-once: only a crash in the moment between a successful
``sendmail`` and the database commit can repeat that one group on the retry (never a loss).

Order inside one attempt: quarantine first (the encrypted original is on disk before anything else),
then deliveries group by group, then blocks: ``block`` reports to the sender if ``rules.ndr_on_block``,
``bounce`` always, ``drop`` never. A group may go to another recipient (``redirect``, written to actions_log)
or through another delivery host (``route``: X-MKMG-Route, a FILTER in the re-inject header checks); a host
that is not in ``mail.delivery_hosts`` defers the message (it waits in the queue, never lost).
Before all of them: notify / bcc of the matched rules (stage 6), each sent once per message.
Outgoing mail is DKIM-signed right before it is handed on (``dkim.sign``); no key → defer (ADR-0014).
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC

from sqlalchemy import delete
from sqlalchemy.orm import Session

from gw.db.models import Message, Recipient
from gw.db.models_rules import ActionLog, RuleHit
from gw.mail import checks, dkim_sign, side, watchdog
from gw.mail.scanners import Result
from gw.quarantine import store as qstore
from gw.rules import engine, modify, userlists
from gw.rules import facts as F
from gw.rules.store import DbDirectory
from gw.settings import SettingsService

DONE = ("delivered", "blocked", "quarantined", "held")  # a retry does not touch these recipients
NDR_TEXT = {
    "en": ("Undelivered: {subject}",
           "Your message was not delivered to the following recipients: it was blocked by the mail "
           "gateway policy.\n\n{rcpts}\n\nMessage id: {gw_id}\n"),
    "ru": ("Не доставлено: {subject}",
           "Ваше письмо не доставлено следующим получателям: его заблокировала политика почтового "
           "шлюза.\n\n{rcpts}\n\nИдентификатор письма: {gw_id}\n"),
}


@dataclass
class Outcome:
    by_status: dict[str, list[str]] = field(default_factory=dict)
    removed: list[str] = field(default_factory=list)
    sent: list[str] = field(default_factory=list)  # notices and copies (stage 6)

    @property
    def summary(self) -> str:
        parts = [f"{k}={len(v)}" for k, v in sorted(self.by_status.items())]
        if self.removed:
            parts.append(f"attachments_removed={len(self.removed)}")
        if self.sent:
            parts.append(f"sent={len(self.sent)}")
        return " ".join(parts)

    @property
    def outcome(self) -> str:
        keys = [k for k, v in self.by_status.items() if v]
        return keys[0] if len(keys) == 1 else "split"


def _verdicts(results: list[Result], model_allowed: bool = False,
              kam_allowed: bool = False) -> dict[str, F.Verdict]:
    # the model is a fact for the rules only when "the model may influence mail" is on (ADR-0018 п. 3)
    return {r.source: F.Verdict(r.result, r.score, r.detail) for r in results
            if (r.source != "kam" or kam_allowed)  # ADR-0022: in shadow the rules do not see it
            and (r.source != "model"
                 or (model_allowed and r.result in ("spam", "ham") and r.score is not None))}


def _mark(session: Session, rows: list[Recipient], status: str, out: Outcome) -> None:
    for r in rows:
        r.status = status
        out.by_status.setdefault(status, []).append(r.address)
    session.commit()


def dispatch(session: Session, gw_id: str, env, raw: bytes, results: list[Result],
             reinject: Callable[[bytes, list[str]], None], vault: Callable[[], qstore.Vault],
             sendmail: str, run=None, key_dir=None) -> Outcome:
    """Deliver, quarantine or block every recipient not finished by an earlier attempt."""
    from gw.mail.filter import add_headers  # filter imports this module

    out = Outcome()
    msg = session.get(Message, gw_id)
    pending = [r for r in msg.recipients if r.status not in DONE]
    for r in msg.recipients:
        if r.status in DONE:
            out.by_status.setdefault(r.status, []).append(r.address)
    if not pending:
        return out
    if env.direction == "out":  # sign what leaves; a missing key raises: the message waits in the queue
        signer = dkim_sign.Signer.load(SettingsService(session), key_dir)
        plain = reinject

        def reinject(body: bytes, rcpts: list[str]) -> None:  # noqa: F811 — the signing wrapper
            plain(signer.sign(body), rcpts)

    ruleset = load_rules(session)
    if ruleset.empty:
        return _legacy_hold(session, gw_id, raw, results, pending, reinject, add_headers, out)
    s = SettingsService(session)
    lang = s.get("notify.language")
    received = msg.received_at if msg.received_at.tzinfo else msg.received_at.replace(tzinfo=UTC)
    # facts from the message without any X-MKMG-* planted by the sender (they are removed on delivery too)
    allowed = s.get("model.influence") == "on" and s.get("model.shadow") == "on"
    shown = add_headers(raw, [])
    facts = F.build(shown, env.direction, env.sender, env.client_ip,
                    _verdicts(results, allowed, s.get("kam.mode") == "on"), received_at=received,
                    archives=checks.archives_of(results))
    directory = DbDirectory(session)
    decisions, listed = {}, {}
    for r in pending:
        delta, kind = (0.0, None)
        if env.direction == "in":  # personal lists belong to our mailboxes (inbound)
            delta, kind = userlists.adjust(session, directory, r.address, env.sender)
        f = replace(facts, score_adjust=delta) if delta else facts
        decisions[r.address] = engine.evaluate(ruleset, f, r.address, directory)
        if kind:
            listed[r.address] = kind
    _store_hits(session, gw_id, decisions, listed)
    ours = [("X-MKMG-ID", gw_id), *checks.headers(results, None)]

    # 0. notices and copies (once per message, recorded in actions_log)
    if any(d.side for d in decisions.values()):
        runner = run or subprocess.run

        def notice(body: bytes, to: str) -> None:
            done = runner([sendmail, "-G", "-i", "-f", "", "--", to], input=body, capture_output=True,
                          timeout=120, check=False)
            if done.returncode != 0:
                raise RuntimeError(f"notice sendmail exit {done.returncode}")

        out.sent += side.run(session, gw_id, env, raw, facts, decisions, s, lang, s.get("mail.hostname"),
                             notice, reinject, lambda body: add_headers(body, ours))

    # 1. quarantine: the original, encrypted, before anything leaves
    entries = [(a, d.kind) for a, d in decisions.items() if d.final == "quarantine"]
    entries += [(a, "attachment") for a, d in decisions.items() if d.final == "accept" and any(
        c.type == "remove_attachments" and dict(c.params).get("quarantine", True) for c in d.changes)]
    if any(r.source == "antivirus" and r.result == "virus" for r in results):
        # whatever rule held it: a found virus is only for administrators (owner 25.12.2026)
        entries = [(a, "virus") for a, _kind in entries]
    if entries:
        qstore.put(session, vault(), gw_id, raw, entries, env.sender, facts.subject,
                   {a: replace(facts, points=d.points).spam_score for a, d in decisions.items()})
    by_addr = {r.address: r for r in pending}
    _mark(session, [by_addr[a] for a, d in decisions.items() if d.final == "quarantine"], "quarantined", out)

    # 2. deliveries, one per distinct set of changes and points (the points are in a header)
    groups: dict[tuple, list[str]] = {}
    for a, d in decisions.items():
        if d.final == "accept":
            groups.setdefault((d.changes, d.points), []).append(a)
    hosts = delivery_hosts(s.get("mail.delivery_hosts"))
    for (changes, points), addrs in groups.items():
        body, removed = modify.apply(shown, changes, replace(facts, points=points), gw_id, lang)
        targets, route = destination(changes, addrs, hosts)
        extra = [("X-MKMG-Rule-Score", f"{points:+.1f}")] if points is not None else []
        if route:
            extra.append(("X-MKMG-Route", route))
        with watchdog.critical():  # never stop between "sendmail accepted" and "recorded"
            reinject(add_headers(body, ours + extra), targets)
            out.removed += removed
            if targets != addrs:
                session.add_all(ActionLog(actor="rules", action="redirect", gw_id=gw_id, recipient=a,
                                          detail=targets[0][:500]) for a in addrs)
            _mark(session, [by_addr[a] for a in addrs], "delivered", out)

    # 3. blocks: block (report as the setting says), bounce (always a report), drop (never)
    blocked = [a for a, d in decisions.items() if d.final in engine.BLOCKING]
    if blocked:
        ndr_on = s.get("rules.ndr_on_block") == "on"
        report = [a for a in blocked if decisions[a].final == "bounce"
                  or (decisions[a].final == "block" and ndr_on)]
        with watchdog.critical():  # the report and its record together: a retry never sends a second one
            if report and env.sender:
                _send_ndr(env.sender, report, facts.subject, gw_id, lang, sendmail, run or subprocess.run)
            _mark(session, [by_addr[a] for a in blocked], "blocked", out)
    return out


def delivery_hosts(value: str) -> dict[str, str]:
    """``name=[host]:port`` entries of mail.delivery_hosts → {name: next hop}."""
    out = {}
    for item in str(value or "").split():
        name, _eq, hop = item.partition("=")
        if name and hop:
            out[name.lower()] = hop
    return out


def destination(changes: tuple[engine.Change, ...], addrs: list[str],
                hosts: dict[str, str]) -> tuple[list[str], str | None]:
    """Recipients and delivery host of one group; the last redirect / route of the rules wins."""
    targets, route = addrs, None
    for c in changes:
        p = dict(c.params)
        if c.type == "redirect":
            targets = [str(p["to"]).strip()]
        elif c.type == "route":
            route = str(p["host"])
    if route is not None and route not in hosts:
        # the rule names a host that was removed from the list: wait in the queue until it is fixed
        raise RuntimeError(f"delivery host {route!r} is not in mail.delivery_hosts")
    return targets, route


def load_rules(session: Session) -> engine.RuleSet:
    from gw.rules import store

    return store.load(session)


def _store_hits(session: Session, gw_id: str, decisions: dict[str, engine.Decision],
                listed: dict[str, str] | None = None) -> None:
    session.execute(delete(RuleHit).where(RuleHit.gw_id == gw_id, RuleHit.recipient.in_(list(decisions))))
    for a, kind in (listed or {}).items():
        session.add(RuleHit(gw_id=gw_id, recipient=a, rule_id=None, rule_name=f"User {kind}list",
                            rule_version=0, action=f"score{userlists.DELTA[kind]:+g}"))
    for a, d in decisions.items():
        for h in d.hits:
            session.add(RuleHit(gw_id=gw_id, recipient=a, rule_id=h.rule_id, rule_name=h.rule_name,
                                rule_version=h.rule_version, action=h.action))
    session.commit()


def _legacy_hold(session, gw_id, raw, results, pending, reinject, add_headers, out: Outcome) -> Outcome:
    """No rules in the database (fresh install before the starter set): stage 2 behaviour, never less safe."""
    hold = checks.hold_reason(results)
    ours = [("X-MKMG-ID", gw_id), *checks.headers(results, hold)]
    with watchdog.critical():
        reinject(add_headers(raw, ours), [r.address for r in pending])
        _mark(session, pending, "held" if hold else "delivered", out)
    return out


def _send_ndr(sender: str, rcpts: list[str], subject: str, gw_id: str, lang: str, sendmail: str, run) -> None:
    title, text = NDR_TEXT.get(lang, NDR_TEXT["en"])
    body = (f"From: Mail Delivery System <MAILER-DAEMON>\nTo: <{sender}>\n"
            f"Subject: {modify._encode(title.format(subject=subject or '-'))}\n"
            f"Auto-Submitted: auto-replied\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n"
            f"Content-Transfer-Encoding: 8bit\n\n" + text.format(rcpts="\n".join(rcpts), gw_id=gw_id))
    done = run([sendmail, "-G", "-i", "-f", "", "--", sender], input=body.encode("utf-8"),
               capture_output=True, timeout=120, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"NDR sendmail exit {done.returncode}")
