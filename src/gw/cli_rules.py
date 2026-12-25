"""CLI for rules and quarantine (stages 3–4, ADR-0012); the console takes over at stage 5.

    mkmg rules import FILE|- [--apply] | rules import --starter [--apply] [--if-empty] [--add-missing]
    mkmg rules export | rules list
    mkmg rules test FILE.eml --to ADDR [--to ADDR] [--from ADDR] [--direction in|out] [--client IP] [--at ISO]
    mkmg quarantine list [--recipient ADDR] [--state held] | show ID
    mkmg quarantine release ID [--virus-confirmed] | delete ID | daily | report
"""

from __future__ import annotations

import argparse
import getpass
import re
import sys
from dataclasses import replace
from datetime import datetime

from sqlalchemy import select

from gw import config
from gw.db import make_engine, make_session_factory


def _session(cfg: config.BootstrapConfig):
    return make_session_factory(make_engine(cfg.database_url))()


def _read(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as fh:
        return fh.read()


def _actor(args: argparse.Namespace) -> str:
    return args.actor or f"cli:{getpass.getuser()}"


def cmd_rules_import(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.rules import store

    if args.starter == bool(args.file):
        print("give either FILE (or - for stdin) or --starter", file=sys.stderr)
        return 2
    text = store.starter_text() if args.starter else _read(args.file).decode("utf-8")
    with _session(cfg) as session:
        empty = args.if_empty and not store.has_rules(session)
        add_missing = getattr(args, "add_missing", False)
        if args.if_empty and not empty and not add_missing:
            print("rules already exist: nothing imported")
            return 0
        # a new host gets the set as it is written, switched on; an update adds it switched off
        if add_missing and not (empty and store.is_new_host(session)):
            rep = store.add_missing(session, text, _actor(args), apply=args.apply)
        else:
            rep = store.import_rules(session, text, _actor(args), apply=args.apply)
    print("\n".join(rep.lines()))
    if not rep.changed:
        print("nothing to change")
    elif not args.apply:
        print("dry run: nothing written; add --apply to make these changes")
    else:
        print("applied")
    return 0


def cmd_rules_export(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.rules import store

    with _session(cfg) as session:
        sys.stdout.write(store.export_rules(session))
    return 0


def cmd_rules_list(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.db.models_rules import Rule

    with _session(cfg) as session:
        for r in session.scalars(select(Rule).order_by(Rule.priority.desc(), Rule.name)):
            body = r.body or {}
            fields = " ".join(f"{f}={','.join(body.get(f) or []) or 'any'}"
                              for f in ("from", "to", "what", "when"))
            acts = ",".join(a if isinstance(a, str)  # a built-in action or an action object (ADR-0019)
                            else a.get("type", "?") + (f":{a['kind']}" if "kind" in a else "")
                            for a in body.get("actions") or [])
            print(f"{r.priority:>3} {'on ' if r.enabled else 'off'} {r.direction:<4} v{r.version:<3} "
                  f"{r.name} | {fields} | {acts}")
    return 0


def cmd_rules_test(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """Dry run: run the checks and the rules on a file; nothing is stored, delivered or quarantined."""
    from gw.mail import checks
    from gw.mail.dispatch import _verdicts
    from gw.rules import engine, store, userlists
    from gw.rules import facts as F

    raw = _read(args.file)
    with _session(cfg) as session:
        cc = checks.CheckConfig.load(session)
        results = checks.run_checks(raw, args.direction, args.client or None, cc)
        from gw.model import shadow
        from gw.settings import SettingsService

        model = shadow.verdict(session, results, len(raw), args.direction)
        if model is not None:
            results.append(model)
        svc = SettingsService(session)
        allowed = svc.get("model.influence") == "on" and svc.get("model.shadow") == "on"
        kam = svc.get("kam.mode") == "on"
        ruleset = store.load(session)
        at = datetime.fromisoformat(args.at) if args.at else None
        if at is not None and at.tzinfo is None:
            raise ValueError("--at needs a time zone, e.g. 2026-12-21T01:30+03:00")
        facts = F.build(raw, args.direction, args.sender, args.client or None,
                        _verdicts(results, allowed, kam), received_at=at,
                        archives=checks.archives_of(results))
        shown = (f"{r.source}={r.result}"
                 + (f"/{r.score:.{2 if r.source == 'model' else 1}f}" if r.score is not None else "")
                 for r in results)
        print("verdicts: " + " ".join(shown))
        print("attachments: " + (", ".join(f"{a.filename or '(no name)'} [{a.content_type}]"
                                           for a in facts.attachments) or "none"))
        if ruleset.empty:
            print("no rules in the database: stage 2 behaviour (virus / broken MIME held)")
        directory = store.DbDirectory(session)
        for rcpt in args.to:
            delta, kind = (userlists.adjust(session, directory, rcpt, args.sender)
                           if args.direction == "in" else (0.0, None))
            f = replace(facts, score_adjust=delta)
            d = engine.evaluate(ruleset, f, rcpt, directory)
            score = replace(f, points=d.points).spam_score
            early = (engine.refused_on_receipt(ruleset, args.sender, args.client or None, rcpt, f.received_at,
                                               store.DbDirectory(session, stale=True))
                     if args.direction == "in" else None)
            if early is not None:
                print(f"{rcpt}: refused on receipt by {early.name}; if the message were taken:")
            final = d.final + (f" ({d.kind})" if d.kind else "")
            changes = ", ".join(f"{c.type} by {c.rule_name}" for c in d.changes) or "none"
            hits = ("; ".join(f"{h.rule_name} v{h.rule_version} → {h.action}" for h in d.hits)
                    or "no rule matched")
            print(f"{rcpt}: {final} | changes: {changes} | {hits}"
                  + (f" | personal {kind}list" if kind else "")
                  + (f" | spam score {score:.1f}" if score is not None else ""))
    return 0


def _vault(cfg: config.BootstrapConfig):
    from gw.quarantine.store import Vault

    return Vault.from_files(cfg.data_dir, cfg.mail_key_file)


def cmd_q_list(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.db.models_rules import QuarantineItem as Q

    with _session(cfg) as session:
        q = select(Q).order_by(Q.created_at.desc()).limit(args.limit)
        if args.recipient:
            q = q.where(Q.recipient == args.recipient.lower())
        if args.state != "any":
            q = q.where(Q.state == args.state)
        for it in session.scalars(q):
            score = f"{it.score:.1f}" if it.score is not None else "-"
            print(f"{it.id:>6} {it.created_at:%Y-%m-%d %H:%M}Z {it.state:<8} {it.kind:<10} {it.gw_id} "
                  f"{it.recipient} <{it.sender}> score={score} {it.subject[:60]!r}")
    return 0


def cmd_q_show(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.quarantine import store as q

    with _session(cfg) as session:
        raw = q.original(session, _vault(cfg), args.id)
    head = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0]
    sys.stdout.write(head.decode("utf-8", errors="replace") + "\n")
    return 0


def cmd_q_release(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.quarantine import store as q

    with _session(cfg) as session:
        item = q.release(session, _vault(cfg), args.id, _actor(args), allow_virus=args.virus_confirmed)
    print(f"released item {item.id} ({item.kind}) to {item.recipient}")
    return 0


def cmd_q_delete(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.quarantine import store as q

    with _session(cfg) as session:
        item = q.delete(session, args.id, _actor(args))
    print(f"deleted item {item.id} ({item.kind}) of {item.recipient}")
    return 0


def cmd_q_daily(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    """Timer job: erase and delete what is past its time, expire old items, train the model."""
    from gw.mail import retention, subject
    from gw.quarantine import store as q

    erased = True
    try:  # first: nothing below keeps subjects past their time
        with _session(cfg) as session:
            print(f"subjects erased {subject.purge(session)}")
    except Exception as exc:  # noqa: BLE001
        erased = False
        print(f"subjects: not erased: {type(exc).__name__}")
    try:
        with _session(cfg) as session:
            n = retention.purge(session)
            print(f"records deleted: messages {n[retention.MESSAGES]}, actions {n[retention.ACTIONS]}")
    except Exception as exc:  # noqa: BLE001
        erased = False
        print(f"records: not deleted: {type(exc).__name__}")
    with _session(cfg) as session:
        expired = q.purge(session)
    print(f"expired {expired}")
    from gw.model import manage

    try:  # the model never stops the quarantine maintenance
        with _session(cfg) as session:
            print(manage.scheduled(session))
    except Exception as exc:  # noqa: BLE001
        print(f"model: training failed: {type(exc).__name__}: {exc}")
    return 0 if erased else 1


def cmd_q_report(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    """Timer job, every five minutes: the letters to mailbox owners when their time has come (ADR-0040)."""
    from gw.db.models import utcnow
    from gw.quarantine import report, schedule

    failed: list[str] = []
    with _session(cfg) as session:
        now = utcnow()
        at = schedule.due(session, cfg.data_dir, now)
        if at is None:
            return 0  # nothing in the journal every five minutes
        sent = report.send_reports(session, _vault(cfg).key, now=now, failed=failed, at=at)
    print(f"quarantine reports of {at:%Y-%m-%d %H:%M} UTC: sent {sent}, not sent {len(failed)}")
    if failed:
        return 1  # the next run tries these recipients again
    schedule.finish(cfg.data_dir, at)
    return 0


def add_parsers(sub) -> None:
    from gw.quarantine.store import QuarantineError
    from gw.rules.engine import RuleError

    # errors of these commands are user errors: printed, exit 2 (gw.cli.main catches ValueError/RuntimeError)
    assert issubclass(RuleError, ValueError) and issubclass(QuarantineError, Exception)

    ru = sub.add_parser("rules", help="rules (YAML until the console)")
    ru = ru.add_subparsers(dest="ru_cmd", required=True)
    im = ru.add_parser("import", help="make the rules exactly as in FILE (dry run without --apply)")
    im.add_argument("file", nargs="?", help="YAML file, or - for stdin")
    im.add_argument("--starter", action="store_true", help="the built-in starter set (PLAN §5.4)")
    im.add_argument("--apply", action="store_true", help="write the changes")
    im.add_argument("--if-empty", action="store_true", help="only when there are no rules yet (install)")
    im.add_argument("--add-missing", action="store_true",
                    help="only add groups and rules missing by name (added rules switched off); "
                         "with --if-empty: "
                         "the whole set on an empty database, else only what is missing")
    im.add_argument("--actor")
    im.set_defaults(func=cmd_rules_import)
    ru.add_parser("export", help="print all groups and rules as YAML").set_defaults(func=cmd_rules_export)
    ru.add_parser("list", help="rules by priority").set_defaults(func=cmd_rules_list)
    te = ru.add_parser("test", help="dry run of checks and rules on a message file")
    te.add_argument("file", help=".eml file, or - for stdin")
    te.add_argument("--to", action="append", required=True, help="recipient (repeat for several)")
    te.add_argument("--from", dest="sender", default="", help="envelope sender")
    te.add_argument("--direction", choices=("in", "out"), default="in")
    te.add_argument("--client", default="", help="client IP address")
    te.add_argument("--at", help="time of receipt for \"when\" conditions (ISO with zone); default: now")
    te.set_defaults(func=cmd_rules_test)

    qu = sub.add_parser("quarantine", help="quarantine").add_subparsers(dest="q_cmd", required=True)
    ls = qu.add_parser("list", help="items, newest first")
    ls.add_argument("--recipient")
    ls.add_argument("--state", choices=("held", "released", "deleted", "expired", "any"), default="held")
    ls.add_argument("--limit", type=int, default=50)
    ls.set_defaults(func=cmd_q_list)
    sh = qu.add_parser("show", help="headers of the original message")
    sh.add_argument("id", type=int)
    sh.set_defaults(func=cmd_q_show)
    rl = qu.add_parser("release", help="deliver the original to its recipient")
    rl.add_argument("id", type=int)
    rl.add_argument("--virus-confirmed", action="store_true",
                    help="administrator releases a virus deliberately")
    rl.add_argument("--actor")
    rl.set_defaults(func=cmd_q_release)
    de = qu.add_parser("delete", help="delete an item")
    de.add_argument("id", type=int)
    de.add_argument("--actor")
    de.set_defaults(func=cmd_q_delete)
    qu.add_parser("daily", help="daily job: expire old items").set_defaults(func=cmd_q_daily)
    qu.add_parser("report", help="letters to mailbox owners, if it is time (timer)").set_defaults(
        func=cmd_q_report)
