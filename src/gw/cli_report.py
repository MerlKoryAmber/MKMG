"""``mkmg report daily|backup|senders``: mail to the administrator (ADR-0027). Runs as the service user."""

from __future__ import annotations

import argparse
import sys

from gw import config


def _session(cfg: config.BootstrapConfig):
    from gw.db import make_engine, make_session_factory

    return make_session_factory(make_engine(cfg.database_url))()


def cmd_daily(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import admin_mail

    with _session(cfg) as s:
        if args.show:
            r = admin_mail.build(s, cfg.data_dir)
            print(admin_mail.compose(admin_mail.SettingsService(s), str(r.day), r.problems, r.sections)
                  .get_body(("plain",)).get_content(), end="")
            return 0
        try:
            print(f"daily report: {admin_mail.daily(s, cfg.data_dir)}")
        except admin_mail.NotSent as exc:
            print(f"daily report: NOT sent: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_backup(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import admin_mail

    text = sys.stdin.read()
    try:  # before the database: it may be what is broken
        admin_mail.note_backup(cfg.data_dir, args.result == "ok")
    except OSError as exc:
        print(f"the time of the backup is not kept: {exc}", file=sys.stderr)
    with _session(cfg) as s:
        try:
            print(f"mail about the backup: {admin_mail.backup_result(s, args.result == 'ok', text)}")
        except admin_mail.NotSent as exc:
            print(f"mail about the backup: NOT sent: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_senders(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import admin_mail

    with _session(cfg) as s:
        try:
            print(f"senders over the limit: {admin_mail.senders(s)}")
        except admin_mail.NotSent as exc:
            print(f"senders over the limit: NOT sent: {exc}", file=sys.stderr)
            return 1
    return 0


def add_parsers(sub) -> None:
    rp = sub.add_parser("report", help="mail to the administrator (ADR-0027)")
    rps = rp.add_subparsers(dest="rp_cmd", required=True)
    d = rps.add_parser("daily", help="send the daily report if it is due (hourly timer)")
    d.add_argument("--show", action="store_true", help="print the report now, send nothing")
    d.set_defaults(func=cmd_daily)
    n = rps.add_parser("senders", help="mail about senders over the outgoing limit (timer, every minute)")
    n.set_defaults(func=cmd_senders)
    b = rps.add_parser("backup", help="mail the result of a backup, its text on stdin (used by `backup run`)")
    b.add_argument("--result", choices=("ok", "error"), required=True)
    b.set_defaults(func=cmd_backup)
