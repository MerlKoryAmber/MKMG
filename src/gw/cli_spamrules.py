"""``mkmg spamrules update | rollback | status`` (ADR-0022): the rule sets of SpamAssassin, run by root."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import time

from gw import config

UNIT = "mkmg-spamd-kam"
LOCK = "/run/mkmg-spamrules.lock"
PROBE_WAIT = 60  # seconds for a restarted service to answer


@contextlib.contextmanager
def _lock():
    """One change of the rule files at a time (timer, console, installer); the others wait."""
    import fcntl  # POSIX only

    with open(LOCK, "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def _probe(addr: tuple[str, int], name: str) -> None:
    """The service must score a sample message, otherwise the change of the rules is undone."""
    from gw.mail import sa_rules, scanners

    until, last = time.monotonic() + PROBE_WAIT, ""
    while time.monotonic() < until:
        try:
            if scanners.spamassassin(sa_rules.SAMPLE, 30, 1 << 20, addr).result == "scored":
                return
        except scanners.CheckUnavailable as exc:
            last = str(exc)
        time.sleep(1)
    raise sa_rules.RulesError(f"{name} does not answer: {last[:200]}")


def _systemctl(*args: str) -> int:
    import subprocess

    return subprocess.run(["systemctl", *args], capture_output=True, check=False, timeout=120).returncode


def _start_kam(store) -> None:
    from gw.mail import kam, sa_rules

    store.link_kam()
    store.prepare_site()
    store.lint(store.kam_rules, store.kam_site)
    _systemctl("enable", UNIT)
    if _systemctl("restart", UNIT) != 0:
        raise sa_rules.RulesError(f"{UNIT} does not start")
    _probe(kam.ADDR, UNIT)


def _activate(cfg: config.BootstrapConfig, store, channel: str):
    """After new rule files: the configuration made from them, restarts, a sample message."""

    def go() -> None:
        from gw.cli_mail import _render_checks
        from gw.mail import sa_rules, scanners, services_conf

        files = _render_checks(cfg)
        ok, text = services_conf.apply(files)  # restarts the main instance
        if not ok:
            raise sa_rules.RulesError(text)
        if channel == "stock":
            _probe(scanners.SPAMD, "spamassassin")
        if files.get(str(services_conf.KAM_CF)) is not None:
            try:
                _start_kam(store)
            except sa_rules.RulesError as exc:
                if channel == "kam":
                    raise
                store.note("kam", error=str(exc)[:600])  # new stock rules are kept: only KAM suffers

    return go


def apply_kam(cfg: config.BootstrapConfig, files: dict[str, str | None]) -> str:
    """Bring the KAM instance to what the settings say; returns what happened. Never raises RulesError."""
    from gw.mail import sa_rules, services_conf

    if files.get(str(services_conf.KAM_CF)) is None:
        _systemctl("disable", "--now", UNIT)
        return "KAM off"
    store = sa_rules.Store()
    try:
        with _lock():
            if sa_rules.version_of(store.current("kam"), "kam") is None:  # turned on for the first time
                return "KAM " + store.update("kam", _activate(cfg, store, "kam"))
            _start_kam(store)
            store.note("kam", error=None)
            return "KAM running"
    except (sa_rules.RulesError, OSError) as exc:
        with contextlib.suppress(OSError):
            store.note("kam", error=str(exc)[:600])
        return f"KAM NOT running (mail goes on without it): {exc}"


def _need_root() -> bool:
    from gw.cli_mail import _is_root

    if not _is_root():
        print("mkmg spamrules: run as root", file=sys.stderr)
        return False
    return True


def cmd_update(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.cli_ops import _setting_as_service_user as setting
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    if args.auto and setting("spamrules.auto_update") != "on":
        print("automatic updates are off")
        return 0
    channels = ["stock"] + (["kam"] if setting("kam.mode") != "off" else [])
    store, rc = sa_rules.Store(), 0
    with _lock():
        for ch in channels:
            try:
                print(store.update(ch, _activate(cfg, store, ch), by_hand=not args.auto))
            except sa_rules.RulesError as exc:
                print(f"{ch}: NOT updated: {exc}", file=sys.stderr)
                rc = 1
    return rc


def cmd_rollback(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    store = sa_rules.Store()
    with _lock():
        try:
            print(store.go_back(args.channel, _activate(cfg, store, args.channel)))
        except sa_rules.RulesError as exc:
            print(f"{args.channel}: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_status(_cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.mail import sa_rules

    print(json.dumps({**sa_rules.read_state(), "rules_listed": len(sa_rules.read_index())}, indent=1))
    return 0


def add_parsers(sub) -> None:
    sp = sub.add_parser("spamrules", help="rule sets of SpamAssassin: updates and going back")
    sp = sp.add_subparsers(dest="spamrules_cmd", required=True)
    u = sp.add_parser("update", help="install the newest rules after checking them (root)")
    u.add_argument("--auto", action="store_true", help="by the timer: only if spamrules.auto_update is on")
    u.set_defaults(func=cmd_update)
    r = sp.add_parser("rollback", help="swap the rules in use and the previous version (root)")
    r.add_argument("--channel", choices=("stock", "kam"), required=True)
    r.set_defaults(func=cmd_rollback)
    sp.add_parser("status", help="versions and dates").set_defaults(func=cmd_status)
