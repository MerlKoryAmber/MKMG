"""``mkmg spamrules update | rollback | recover | status`` (ADR-0022): SpamAssassin rules, as root."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import time
from pathlib import Path

from gw import config

UNIT = "mkmg-spamd-kam"
LOCK = "/run/mkmg-spamrules.lock"
UNIT_FILES = Path("/etc/systemd/system")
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


def _ping(addr: tuple[str, int], name: str) -> None:
    """Does a running service answer? No scan: slow DNS lists must not look like a hanging service."""
    import socket

    from gw.mail.sa_rules import RulesError

    try:
        with socket.create_connection(addr, timeout=30) as s:
            s.sendall(b"PING SPAMC/1.2\r\n\r\n")
            answer = s.recv(200)
    except OSError as exc:
        raise RulesError(f"{name} does not answer: {exc}") from exc
    if b"PONG" not in answer:
        raise RulesError(f"{name} does not answer: {answer[:80]!r}")


def _systemctl(*args: str) -> int:
    import subprocess

    from gw.mail.sa_rules import RulesError

    try:
        return subprocess.run(["systemctl", *args], capture_output=True, check=False, timeout=120).returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RulesError(f"systemctl {' '.join(args)}: {exc}") from exc


def _follow(store, channel: str) -> None:
    """The service of the channel runs with exactly the files in place: started again when it does not.

    Whoever changed the files (an update, going back, the settings) and whatever happened after that, the next
    call repairs it: the signature is noted only after the service answered with them."""
    from gw.mail import kam, sa_rules, scanners

    unit, addr = (UNIT, kam.ADDR) if channel == "kam" else ("spamassassin", scanners.SPAMD)
    if channel == "kam":
        store.link_kam()
        store.prepare_site()
    sign = store.signature(channel, UNIT_FILES / f"{unit}.service")
    if (store.state().get(channel, {}).get("running") == sign
            and _systemctl("is-active", "--quiet", unit) == 0):
        try:
            _ping(addr, unit)
            return
        except sa_rules.RulesError:  # it hangs
            pass
    if channel == "kam":  # the main one: services_conf.apply has checked it
        store.lint(store.kam_rules, store.kam_site)
        _systemctl("enable", unit)
    store.note(channel, running=None)
    _systemctl("reset-failed", unit)
    if _systemctl("restart", unit) != 0:
        raise sa_rules.RulesError(f"{unit} does not start")
    _probe(addr, unit)
    store.note(channel, running=sign)


def _activate(cfg: config.BootstrapConfig, store, channel: str):
    """After new rule files: the configuration made from them, the services, a sample message."""

    def go() -> None:
        from gw.cli_mail import _render_checks
        from gw.mail import sa_rules, services_conf

        try:
            files = _render_checks(cfg)
            ok, text = services_conf.apply(files)
            if not ok:
                raise sa_rules.RulesError(text)
        finally:  # the main service leaves rules that are no longer there even with the database down
            if channel == "stock":
                _follow(store, "stock")
        if files.get(str(services_conf.KAM_CF)) is not None:
            try:
                _follow(store, "kam")
            except Exception as exc:
                if channel == "kam":
                    raise
                store.note("kam", error=str(exc)[:600])  # new stock rules are kept: only KAM suffers

    return go


def _recover(store) -> None:
    for ch in ("stock", "kam"):
        text = store.recover(ch)
        if text:
            print(text, file=sys.stderr)
    store.follow_index()


def apply_checks(cfg: config.BootstrapConfig) -> tuple[bool, str]:
    """``mkmg checks apply`` (under ``lock``): files from the settings, SpamAssassin, then KAM.

    Trouble with KAM is only reported: it must not stop the gateway."""
    from gw.cli_mail import _render_checks
    from gw.mail import sa_rules, services_conf

    store = sa_rules.Store()
    notes = []
    try:
        _recover(store)  # first: the check of the files fails on half a rule set
    except Exception as exc:  # noqa: BLE001 — the check below decides
        notes.append(f"recovery of the rules: {exc}")
    files = _render_checks(cfg)
    ok, text = services_conf.apply(files)
    if ok:
        try:
            _follow(store, "stock")
        except (sa_rules.RulesError, OSError) as exc:
            ok = False
            notes.append(str(exc))
        notes.append(apply_kam(cfg, store, files))
    return ok, "; ".join([text, *notes])


def apply_kam(cfg: config.BootstrapConfig, store, files: dict[str, str | None]) -> str:
    """Bring the KAM instance to what the settings say; returns what happened, never raises."""
    from gw.mail import sa_rules, services_conf

    def installed() -> bool:
        return sa_rules.version_of(store.current("kam"), "kam") is not None

    try:
        if files.get(str(services_conf.KAM_CF)) is None:
            _systemctl("disable", "--now", UNIT)
            return "KAM off"
        if not installed():  # turned on for the first time
            if sa_rules.version_of(store.live(), "stock") is None:  # a new host: nothing downloaded yet
                store.update("stock", _activate(cfg, store, "stock"))
            return "KAM " + store.update("kam", _activate(cfg, store, "kam"))
        _follow(store, "kam")
        store.note("kam", error=None)
        return "KAM running"
    except Exception as exc:  # noqa: BLE001 — see above
        with contextlib.suppress(OSError):
            store.note("kam", error=str(exc)[:600])
        with contextlib.suppress(sa_rules.RulesError):
            if not installed():  # the set that did not work is gone, its service must not go on with it
                _systemctl("disable", "--now", UNIT)
            elif _systemctl("is-active", "--quiet", UNIT) == 0:
                return f"KAM change NOT applied, the service is up: {exc}"
        return f"KAM NOT running (mail goes on without it): {exc}"


def _need_root() -> bool:
    from gw.cli_mail import _is_root

    if not _is_root():
        print("mkmg spamrules: run as root", file=sys.stderr)
        return False
    return True


def cmd_update(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.backup_root import Service
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    setting = Service().setting
    store, rc = sa_rules.Store(), 0
    with lock():
        try:
            _recover(store)
        except Exception as exc:  # noqa: BLE001 — Store.update refuses a channel that is not recovered
            print(f"recovery: {exc}", file=sys.stderr)
            rc = 1
        auto = not args.auto or setting("spamrules.auto_update") == "on"
        if not auto:
            print("automatic updates are off")
        for ch in ["stock"] + (["kam"] if setting("kam.mode") != "off" else []):
            try:
                if auto:
                    print(store.update(ch, _activate(cfg, store, ch), by_hand=not args.auto))
            except sa_rules.RulesError as exc:
                print(f"{ch}: NOT updated: {exc}", file=sys.stderr)
                rc = 1
                if store.state().get(ch, {}).get("pending"):
                    continue
                if sa_rules.version_of(store.current(ch), ch) is None:  # the set that did not work is gone
                    if ch == "kam":
                        _systemctl("disable", "--now", UNIT)
                    continue
                error = str(exc)
            else:
                error = None
            try:  # nothing newer is not enough: the service must run with it (no restart if it does)
                _follow(store, ch)
            except Exception as exc:  # noqa: BLE001 — shown in the console
                store.note(ch, error=f"{error or ''} {exc}".strip()[:600])
                print(f"{ch}: NOT running: {exc}", file=sys.stderr)
                rc = 1
    return rc


def cmd_rollback(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    store = sa_rules.Store()
    with lock():
        try:
            _recover(store)
            print(store.go_back(args.channel, _activate(cfg, store, args.channel)))
        except Exception as exc:  # noqa: BLE001 — reported to the console task
            print(f"{args.channel}: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_recover(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """At boot (before the services) and after a root task that may have been killed: no database."""
    from gw.mail import sa_rules

    if not _need_root():
        return 2
    store = sa_rules.Store()
    if not store.unfinished():  # the usual case: at once, without the lock
        return 0
    with lock():
        try:
            _recover(store)
            if not args.files_only:
                _follow(store, "stock")
                if _systemctl("is-active", "--quiet", UNIT) == 0:
                    _follow(store, "kam")
        except Exception as exc:  # noqa: BLE001
            print(f"recovery: {exc}", file=sys.stderr)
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
    c = sp.add_parser("recover", help="undo a change of the rules that was cut short (root)")
    c.add_argument("--files-only", action="store_true", help="the services are started by somebody else")
    c.set_defaults(func=cmd_recover)
    sp.add_parser("status", help="versions and dates").set_defaults(func=cmd_status)
