"""``mkmg events run``: the sender of events to a syslog server (ADR-0039), service ``mkmg-syslog``."""

from __future__ import annotations

import argparse

from gw import config


def cmd_run(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw import syslog_out
    from gw.db import make_engine, make_session_factory

    syslog_out.Sender(make_session_factory(make_engine(cfg.database_url)), cfg.data_dir).forever()
    return 0


def add_parsers(sub) -> None:
    ev = sub.add_parser("events", help="events for a syslog server or SIEM (ADR-0039)")
    evs = ev.add_subparsers(dest="ev_cmd", required=True)
    evs.add_parser("run", help="send events as they come (service mkmg-syslog)").set_defaults(func=cmd_run)
