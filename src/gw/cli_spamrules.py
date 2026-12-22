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
LOCK_WAIT = 300  # seconds; less than the limit of a console request (rootreq, 600)
PROBE_WAIT = 60  # seconds for a restarted service to answer


@contextlib.contextmanager
def lock():
    """One change of the rule files and their settings at a time (timer, console, installer)."""
    import fcntl  # POSIX only

    with open(LOCK, "w") as fh:
        until = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > until:
                    raise RuntimeError("another change of the spam rules is running, try later") from None
                time.sleep(1)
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

    from gw.mail.sa_rules import RulesError

    try:
        return subprocess.run(["systemctl", *args], capture_output=True, check=False, timeout=120).returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RulesError(f"systemctl {' '.join(args)}: {exc}") from exc


def _start_kam(store) -> None:
    """The service reads its files again, unless it already runs with exactly these."""
    from gw.mail import kam, sa_rules

    store.link_kam()
    store.prepare_site()
    sign = store.kam_signature()
    if store.state().get("kam", {}).get("running") == sign and _systemctl("is-active", "--quiet", UNIT) == 0:
        return
    store.lint(store.kam_rules, store.kam_site)
    store.note("kam", running=None)
    _systemctl("enable", UNIT)
    _systemctl("reset-failed", UNIT)
    if _systemctl("restart", UNIT) != 0:
        raise sa_rules.RulesError(f"{UNIT} does not start")
    _probe(kam.ADDR, UNIT)
    store.note("kam", running=sign)


def _activate(cfg: config.BootstrapConfig, store, channel: str):
    """After new rule files: the configuration made from them, restarts, a sample message."""

    def go() -> None:
        from gw.cli_mail import _render_checks
        from gw.mail import sa_rules, scanners, services_conf

        files = _render_checks(cfg)
        ok, text = services_conf.apply(files)
        if not ok:
            raise sa_rules.RulesError(text)
        if channel == "stock":  # started even if the rules before these brought it down
            _systemctl("reset-failed", "spamassassin")
            if _systemctl("restart", "spamassassin") != 0:
                raise sa_rules.RulesError("spamassassin does not start")
            _probe(scanners.SPAMD, "spamassassin")
        if files.get(str(services_conf.KAM_CF)) is not None:
            try:
                _start_kam(store)
            except Exception as exc:
                if channel == "kam":
                    raise
                store.note("kam", error=str(exc)[:600])  # new stock rules are kept: only KAM suffers

    return go


def _recover(cfg: config.BootstrapConfig, store) -> None:
    for ch in ("stock", "kam"):
        text = store.recover(ch, _activate(cfg, store, ch))
        if text:
            print(text, file=sys.stderr)


def apply_kam(cfg: config.BootstrapConfig, files: dict[str, str | None]) -> str:
    """Bring the KAM instance to what the settings say (under ``lock``); returns what happened, never raises:
    trouble with KAM must not stop the gateway."""
    from gw.mail import sa_rules, services_conf

    store = sa_rules.Store()
    try:
        _recover(cfg, store)
        if files.get(str(services_conf.KAM_CF)) is None:
            _systemctl("disable", "--now", UNIT)
            return "KAM off"
        if sa_rules.version_of(store.current("kam"), "kam") is None:  # turned on for the first time
            if sa_rules.version_of(store.live(), "stock") is None:  # a new host: nothing downloaded yet
                store.update("stock", _activate(cfg, store, "stock"))
            return "KAM " + store.update("kam", _activate(cfg, store, "kam"))
        _start_kam(store)
        store.note("kam", error=None)
        return "KAM running"
    except Exception as exc:  # noqa: BLE001 — see above
        with contextlib.suppress(OSError):
            store.note("kam", error=str(exc)[:600])
        with contextlib.suppress(sa_rules.RulesError):
            if _systemctl("is-active", "--quiet", UNIT) == 0:
                return f"KAM change NOT applied, it runs as before: {exc}"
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
    store, rc = sa_rules.Store(), 0
    with lock():
        try:
            _recover(cfg, store)  # also with automatic updates off: the timer runs it after a reboot
        except Exception as exc:  # noqa: BLE001 — the update below may still repair it
            print(f"recovery: {exc}", file=sys.stderr)
            rc = 1
        if args.auto and setting("spamrules.auto_update") != "on":
            print("automatic updates are off")
            return rc
        for ch in ["stock"] + (["kam"] if setting("kam.mode") != "off" else []):
            try:
                print(store.update(ch, _activate(cfg, store, ch), by_hand=not args.auto))
            except sa_rules.RulesError as exc:
                print(f"{ch}: NOT updated: {exc}", file=sys.stderr)
                rc = 1
                continue
            if ch == "kam":  # nothing newer is not enough: it must also run (no restart if it does)
                try:
                    _start_kam(store)
                except Exception as exc:  # noqa: BLE001 — shown in the console, mail goes on without KAM
                    store.note("kam", error=str(exc)[:600])
                    print(f"kam: NOT running: {exc}", file=sys.stderr)
                    rc = 1
    return rc


def cmd_rollback(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    store = sa_rules.Store()
    with lock():
        try:
            _recover(cfg, store)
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
