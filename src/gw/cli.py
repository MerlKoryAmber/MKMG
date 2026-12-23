"""``mkmg`` command line: the supported way to change the gateway until the console exists.

    mkmg db upgrade
    mkmg settings list [--lang en|ru]
    mkmg settings get KEY
    mkmg settings set KEY VALUE [--actor NAME]
    mkmg health
    mkmg web
    (mail commands: see gw.cli_mail; rules and quarantine: gw.cli_rules; console: gw.cli_console)
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import urllib.error
import urllib.request

from gw import (
    __version__,
    cli_console,
    cli_events,
    cli_mail,
    cli_model,
    cli_net,
    cli_ops,
    cli_report,
    cli_rules,
    cli_spamrules,
    config,
)
from gw.db import make_engine, make_session_factory, upgrade_to_head
from gw.i18n import LANGUAGES, tr
from gw.quarantine.store import QuarantineError
from gw.settings import REGISTRY, SettingError, SettingsService


def _session(cfg: config.BootstrapConfig):
    return make_session_factory(make_engine(cfg.database_url))()


def cmd_db_upgrade(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    upgrade_to_head(cfg.database_url)
    print("database: up to date")
    return 0


def cmd_settings_list(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    with _session(cfg) as session:
        svc = SettingsService(session)
        for key, d in REGISTRY.items():
            value = svc.get(key)
            unit = f" {tr(d.unit, args.lang)}" if d.unit else ""
            if svc.stored_invalid(key):
                mark = "  ! " + tr("stored value is invalid, the default is used", args.lang)
            elif not svc.is_default(key):
                mark = "  *"
            else:
                mark = ""
            print(f"{key} = {value}{unit}{mark}")
            print(f"    {tr(d.label, args.lang)} — {tr(d.hint, args.lang)}")
    print("(* — " + tr("changed from default", args.lang) + ")")
    return 0


def cmd_settings_get(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    with _session(cfg) as session:
        print(json.dumps(SettingsService(session).get(args.key)))
    return 0


def cmd_settings_set(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    actor = args.actor or f"cli:{getpass.getuser()}"
    with _session(cfg) as session:
        value = SettingsService(session).set(args.key, args.value, actor)
    print(f"{args.key} = {value}")
    return 0


def cmd_health(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    url = f"http://{cfg.web_host}:{cfg.web_port}/health"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 — local, fixed scheme
            print(resp.read().decode())
            return 0
    except urllib.error.HTTPError as exc:
        print(exc.read().decode())
        return 1
    except OSError as exc:
        print(f"{tr('web not reachable at')} {url}: {exc}", file=sys.stderr)
        return 2


def cmd_web(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    import uvicorn

    from gw.quarantine.store import Vault
    from gw.web.app import create_app

    app = create_app(make_engine(cfg.database_url),
                     vault=lambda: Vault.from_files(cfg.data_dir, cfg.mail_key_file))
    uvicorn.run(app, host=cfg.web_host, port=cfg.web_port, log_level="info", access_log=False,
                timeout_graceful_shutdown=3)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mkmg", description="MK MG mail gateway")
    p.add_argument("--version", action="version", version=f"mkmg {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    db = sub.add_parser("db", help="database").add_subparsers(dest="db_cmd", required=True)
    db.add_parser("upgrade", help="apply migrations").set_defaults(func=cmd_db_upgrade)

    st = sub.add_parser("settings", help="settings").add_subparsers(dest="st_cmd", required=True)
    ls = st.add_parser("list", help="all settings with values")
    ls.add_argument("--lang", choices=LANGUAGES, default="en")
    ls.set_defaults(func=cmd_settings_list)
    g = st.add_parser("get", help="one value")
    g.add_argument("key")
    g.set_defaults(func=cmd_settings_get)
    s = st.add_parser("set", help="change a value (validated, audited)")
    s.add_argument("key")
    s.add_argument("value")
    s.add_argument("--actor")
    s.set_defaults(func=cmd_settings_set)

    sub.add_parser("health", help="query the local /health").set_defaults(func=cmd_health)
    sub.add_parser("web", help="run the web service").set_defaults(func=cmd_web)
    cli_mail.add_parsers(sub)
    cli_rules.add_parsers(sub)
    cli_console.add_parsers(sub)
    cli_model.add_parsers(sub)
    cli_ops.add_parsers(sub)
    cli_spamrules.add_parsers(sub)
    cli_report.add_parsers(sub)
    cli_net.add_parsers(sub)
    cli_events.add_parsers(sub)
    return p


# Commands that only touch the database: as root they are re-run as the service user (peer auth).
DB_COMMANDS = ("settings", "db", "ad", "rules", "quarantine", "users", "labels", "model", "metrics",
               "rejects", "report", "audit-add")


def _reexec_as_service_user(argv: list[str], args: argparse.Namespace) -> int:
    import subprocess
    from pathlib import Path

    if hasattr(args, "actor") and not args.actor:
        argv = [*argv, "--actor", f"cli:{getpass.getuser()}"]
    stdin = None
    path = getattr(args, "file", None)
    if path and path != "-":
        # the service user may not read root's files: read here, hand over on stdin
        with open(path, "rb") as fh:
            stdin = fh.read()
        argv = ["-" if a == path else a for a in argv]
    mkmg = str(Path(sys.executable).with_name("mkmg"))
    return subprocess.run(["runuser", "-u", cli_mail.SERVICE_USER, "--", mkmg, *argv], cwd="/",
                          input=stdin, check=False).returncode


# Run by Postfix pipe(8): there any exit code it does not know is a bounce, so every failure is "try later".
PIPE_COMMANDS = ("filter", "learn")
EX_TEMPFAIL = 75


def _pipe_main(argv: list[str]) -> int:
    try:
        args = build_parser().parse_args(argv)
        return args.func(config.load_for_cli(), args)
    except BaseException as exc:  # noqa: BLE001 — argparse leaves with SystemExit, a bad mkmg.env with ValueError
        try:
            from gw.mail.filter import _syslog

            why = f"{type(exc).__name__}: {str(exc)[:200]}"
            if isinstance(exc, SystemExit):
                why = "bad arguments"
            _syslog(f"command={argv[0]} result=defer reason={why}")
        except Exception:  # noqa: BLE001, S110 — the code matters more than the line
            pass
        return EX_TEMPFAIL


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in PIPE_COMMANDS:
        return _pipe_main(argv)
    args = build_parser().parse_args(argv)
    if args.cmd in DB_COMMANDS and cli_mail._is_root():
        return _reexec_as_service_user(argv, args)
    try:
        cfg = config.load_for_cli()
        return args.func(cfg, args)
    except (SettingError, ValueError, RuntimeError, QuarantineError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
