"""Rule actions that send a separate message: notify and bcc (ADR-0014 п. 2).

They never change the decision. Each is sent once per message: before sending, ``actions_log`` is checked for
the same (message, rule, action, address); after sending it is written and committed, so a retry of the
message (exit 75) does not send it again.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from sqlalchemy import select
from sqlalchemy.orm import Session

from gw.db.models_rules import ActionLog
from gw.mail import watchdog
from gw.rules import engine, modify
from gw.rules import facts as F

TEXT = {
    "en": (
        "Mail gateway notice: {subject}",
        'The mail gateway applied the rule "__RULE__" to a message.\n\nSender: __SENDER__\n'
        "Recipients: __RCPTS__\nSubject: __SUBJECT__\nMessage id: __GW_ID__\n",
    ),
    "ru": (
        "Уведомление почтового шлюза: {subject}",
        "Почтовый шлюз применил правило «__RULE__» к письму.\n\nОтправитель: __SENDER__\n"
        "Получатели: __RCPTS__\nТема: __SUBJECT__\nИдентификатор письма: __GW_ID__\n",
    ),
}


def _macros(text: str, rule: str, sender: str, rcpts: list[str], subject: str, gw_id: str) -> str:
    return (
        text.replace("__RULE__", rule)
        .replace("__SENDER__", sender or "<>")
        .replace("__RCPTS__", ", ".join(rcpts))
        .replace("__SUBJECT__", subject)
        .replace("__GW_ID__", gw_id)
    )


def run(
    session: Session,
    gw_id: str,
    env,
    raw: bytes,
    facts: F.Facts,
    decisions: dict[str, engine.Decision],
    settings,
    lang: str,
    gw_hostname: str,
    send_notice: Callable[[bytes, str], None],
    send_copy: Callable[[bytes, list[str]], None],
    add_ours: Callable[[bytes], bytes],
) -> list[str]:
    """Send every notify/bcc of the decisions; returns what was sent (for the log line)."""
    jobs: dict[tuple[str, str, str, bool], tuple[engine.Change, list[str], engine.Decision]] = {}
    for addr, d in decisions.items():
        for c in d.side:
            params = dict(c.params)
            to = str(params.get("to", "")).strip()
            if to == "__SENDER__":
                to = env.sender
            elif to == "__ADMIN__":
                to = settings.get("notify.admin_address")
            elif to == "__RCPT__":  # each recipient the rule matched gets its own notice
                to = addr
            if not to:  # no sender (bounce) or no administrator address: nothing to send
                continue
            key = (c.rule_name, c.type, to.lower(), bool(params.get("original", True)))
            jobs.setdefault(key, (c, [], d))[1].append(addr)
    sent: list[str] = []
    for (rule, kind, to, original), (c, rcpts, d) in jobs.items():
        tag = f"{kind}:{rule}:{to}"[:500]
        done = session.scalars(
            select(ActionLog.id).where(
                ActionLog.gw_id == gw_id, ActionLog.action == kind, ActionLog.detail == tag
            )
        ).first()
        if done is not None:
            continue
        params = dict(c.params)
        if kind == "notify":
            subject_t, body_t = TEXT.get(lang, TEXT["en"])
            msg = EmailMessage()
            sender = settings.get("quarantine.report_from") or f"postmaster@{gw_hostname}"
            msg["From"] = sender
            msg["To"] = to
            msg["Subject"] = _macros(
                str(params.get("subject") or subject_t.format(subject=facts.subject)),
                rule,
                env.sender,
                rcpts,
                facts.subject,
                gw_id,
            )
            msg["Date"] = formatdate(localtime=True)
            msg["Message-ID"] = make_msgid(domain=gw_hostname or None)
            msg["Auto-Submitted"] = "auto-generated"
            msg.set_content(
                _macros(str(params.get("body") or body_t), rule, env.sender, rcpts, facts.subject, gw_id)
            )
            payload, send, targets = msg.as_bytes(), send_notice, to
        else:  # bcc: the original, or the message as the rules changed it for the first such recipient
            f = replace(facts, points=d.points)
            body = raw if original else modify.apply(raw, d.changes, f, gw_id, lang)[0]
            payload, send, targets = add_ours(body), send_copy, [to]
        with watchdog.critical():  # sent and recorded together: a retry never sends it twice
            send(payload, targets)
            session.add(ActionLog(actor="rules", action=kind, gw_id=gw_id, recipient=to, detail=tag))
            session.commit()
        sent.append(f"{kind}->{to}")
    return sent
