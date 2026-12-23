"""Mail commands of ``mkmg`` (stage 1b).

    mkmg filter --direction in|out --queue-id ID [--client IP] --sender=ADDR -- RCPT...   (run by Postfix)
    mkmg policy                                                                       (systemd service)
    mkmg postfix render | apply
    mkmg trace GW_ID
    mkmg ad sync | status
    mkmg checks render | apply
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from sqlalchemy import select

from gw import config
from gw.db import make_engine, make_session_factory
from gw.db.models import Message, Verdict


def _factory(cfg: config.BootstrapConfig):
    return make_session_factory(make_engine(cfg.database_url))


def cmd_filter(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.mail import filter as mfilter

    env = mfilter.Envelope(direction=args.direction, queue_id=args.queue_id, client_ip=args.client or None,
                           sender=args.sender, recipients=tuple(args.recipients))
    raw = sys.stdin.buffer.read()
    try:
        factory = _factory(cfg)
    except Exception:  # noqa: BLE001 — a broken URL must defer, not bounce
        return mfilter.EX_TEMPFAIL
    from gw.quarantine.store import Vault
    from gw.settings import SettingsService

    try:  # the watchdog limit; a database that is down is the run's own problem (it defers)
        with factory() as s:
            limit = int(SettingsService(s).get("filter.time_limit_seconds"))
    except Exception:  # noqa: BLE001
        limit = mfilter.DEFAULT_TIME_LIMIT
    return mfilter.run(factory, env, raw, vault=lambda: Vault.from_files(cfg.data_dir, cfg.mail_key_file),
                       limit=limit)


def cmd_policy(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.mail.policy import Policy, serve

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    policy = Policy(_factory(cfg), cfg.ad_secret_file)
    asyncio.run(serve(policy, "127.0.0.1", cfg.policy_port))
    return 0


SERVICE_USER = "mkmg"


def _as_service_user(argv: list[str]) -> str:
    """The database admits only the service user (peer auth): root runs the DB part through runuser."""
    mkmg = str(Path(sys.executable).with_name("mkmg"))
    done = subprocess.run(["runuser", "-u", SERVICE_USER, "--", mkmg, *argv],
                          capture_output=True, text=True, check=False, cwd="/")
    if done.returncode != 0:
        raise RuntimeError(f"mkmg {argv[0]} as {SERVICE_USER} failed: {done.stderr.strip()[:500]}")
    return done.stdout


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _render(cfg: config.BootstrapConfig) -> dict[str, str]:
    from gw.mail import postfix
    from gw.settings import SettingsService

    if _is_root():
        return json.loads(_as_service_user(["postfix", "render", "--json"]))
    with _factory(cfg)() as session:
        ms = postfix.MailSettings.from_service(SettingsService(session))
    return postfix.render(ms, postfix.resolve_hostname(ms.hostname))


def cmd_postfix_render(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    files = _render(cfg)
    if args.json:
        print(json.dumps(files))
        return 0
    for name, body in files.items():
        print(f"===== {name}\n{body}")
    return 0


def cmd_postfix_apply(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.mail import postfix

    files = _render(cfg)
    etc, backup = Path("/etc/postfix"), Path(cfg.data_dir) / "postfix-backup"
    if not _is_root():
        ok, text = postfix.apply(files, etc, backup)
        print(text, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    return apply_ports(files, etc, backup)


def apply_ports(files: dict[str, str], etc: Path, backup: Path, wait: float = 15) -> int:
    """Files, SELinux and firewall follow the ports of ``files`` together (ADR-0032), or nothing changes."""
    from gw import consoleport
    from gw.mail import firewall, postfix, selinux_ports

    def say(note: str) -> bool:
        if note:
            print(note, file=sys.stderr if note.startswith("ERROR") else sys.stdout)
        return not note.startswith("ERROR")

    want = postfix.ports_of(files["master.cf"])
    before = {n: (etc / n).read_text(encoding="utf-8") for n in postfix.FILES if (etc / n).exists()}
    had = postfix.ports_of(before.get("master.cf", ""))
    new = [p for p in want.values() if p not in had.values()]
    console = consoleport.open_ports()  # while a change waits, the previous port of the console is not free
    busy = [p for p in new if p in console or firewall.port_busy(p)]
    if busy:
        print(f"port {', '.join(map(str, busy))} is already in use by another service: choose another port "
              "(nothing applied)", file=sys.stderr)
        return 1
    if not say(selinux_ports.sync(want.values(), keep=had.values())):  # before Postfix asks for the ports
        print("choose another port (nothing applied)", file=sys.stderr)
        return 1
    was_active = _postfix_active()
    ok, text = postfix.apply(files, etc, backup)
    print(text, file=sys.stdout if ok else sys.stderr)
    if not ok:
        return 1
    if was_active:  # a reload answers before its master has the ports, and without a port the master ends
        until = time.monotonic() + wait
        while (deaf := [p for p in want.values() if not firewall.port_busy(p)]) and time.monotonic() < until:
            time.sleep(0.5)
        if deaf:  # the previous files, and start it again
            postfix.apply(before, etc, backup)
            subprocess.run(["systemctl", "restart", "postfix"], check=False)
            selinux_ports.sync(had.values())
            print(f"Postfix does not listen on port {', '.join(map(str, deaf))}: previous files are back",
                  file=sys.stderr)
            return 1
    notes = (firewall.sync_learn_ports([want.get("spam", 0), want.get("ham", 0)]),
             firewall.sync_main_ports([want["in"], want["out"], *console]),
             selinux_ports.sync(want.values()))
    fine = all([say(n) for n in notes])
    if new and not firewall.MANAGED.exists():
        print(f"firewall: not managed by MK MG; open {', '.join(map(str, new))} yourself")
    return 0 if fine else 1


def _postfix_active() -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", "postfix"], check=False).returncode == 0


def cmd_trace(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """Message record from the database plus its Postfix log lines (all queue ids it went through)."""
    record = json.loads(_as_service_user(["trace", args.gw_id, "--db-only"])) if _is_root() \
        else _db_record(cfg, args.gw_id)
    if args.db_only:
        print(json.dumps(record))
        return 0
    if record is None:
        print(f"{args.gw_id}: not in the database", file=sys.stderr)
    else:
        print(json.dumps(record, ensure_ascii=False, indent=2))
    since = "-7d" if not args.since else args.since
    first = _journal([f"--since={since}", f"--grep={args.gw_id}"])
    queue_ids = sorted({m for line in first for m in QUEUE_ID.findall(line)}
                       | ({record["queue_id"]} if record and record.get("queue_id") else set()))
    lines = _journal([f"--since={since}", "--grep=" + "|".join(queue_ids)]) if queue_ids else first
    print("\n".join(lines) if lines else "(no log lines; run as root or a member of systemd-journal)")
    return 0 if record is not None else 1


def _db_record(cfg: config.BootstrapConfig, gw_id: str) -> dict | None:
    with _factory(cfg)() as session:
        msg = session.get(Message, gw_id)
        if msg is None:
            return None
        return {
            "gw_id": msg.gw_id, "received_at": msg.received_at.isoformat(), "direction": msg.direction,
            "port": msg.port, "client_ip": msg.client_ip, "from": msg.env_from, "size": msg.size,
            "queue_id": msg.queue_id, "outcome": msg.outcome,
            "recipients": [{"address": r.address, "status": r.status} for r in msg.recipients],
            "verdicts": [{"check": v.source, "result": v.result, "score": v.score, "detail": v.detail}
                         for v in session.scalars(
                             select(Verdict).where(Verdict.gw_id == gw_id).order_by(Verdict.id))],
        }


QUEUE_ID = re.compile(r"\b([0-9A-F]{6,12}):")


def _journal(extra: list[str]) -> list[str]:
    done = subprocess.run(["journalctl", "--no-pager", "-o", "short-iso", "SYSLOG_FACILITY=2", *extra],
                          capture_output=True, text=True, check=False)
    return [ln for ln in done.stdout.splitlines() if ln and not ln.startswith("-- ")]


def cmd_ad_sync(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.mail.policy import Policy

    ok, msg = Policy(_factory(cfg), cfg.ad_secret_file).sync_once()
    print(("ok: " if ok else "refused: ") + msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def cmd_ad_status(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.mail import ad

    with _factory(cfg)() as session:
        st = session.get(ad.AdSyncState, 1)
        print(json.dumps({
            "addresses": ad.count(session),
            "last_ok_at": st.last_ok_at.isoformat() if st and st.last_ok_at else None,
            "last_attempt_at": st.last_attempt_at.isoformat() if st and st.last_attempt_at else None,
            "last_error": st.last_error if st else None,
        }, ensure_ascii=False, indent=2))
    return 0


def _render_checks(cfg: config.BootstrapConfig) -> dict:
    from gw.mail import services_conf
    from gw.settings import SettingsService

    if _is_root():
        return json.loads(_as_service_user(["checks", "render", "--json"]))
    with _factory(cfg)() as session:
        return services_conf.render(SettingsService(session))


def cmd_checks_render(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    files = _render_checks(cfg)
    if args.json:
        print(json.dumps(files))
        return 0
    for name, body in files.items():
        print(f"===== {name}\n{body if body is not None else '(removed)'}")
    return 0


def cmd_checks_apply(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw import cli_spamrules

    with cli_spamrules.lock():  # read and written under one lock: an update makes the same files
        ok, text = cli_spamrules.apply_checks(cfg)
    print(text, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def add_parsers(sub) -> None:
    ch = sub.add_parser("checks", help="configuration of SpamAssassin and the signature updater")
    ch = ch.add_subparsers(dest="ch_cmd", required=True)
    cr = ch.add_parser("render", help="print the generated files")
    cr.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    cr.set_defaults(func=cmd_checks_render)
    ch.add_parser("apply", help="write the files, lint, reload spamd").set_defaults(func=cmd_checks_apply)

    a = sub.add_parser("ad", help="mailbox list from Active Directory")
    a = a.add_subparsers(dest="ad_cmd", required=True)
    a.add_parser("sync", help="download the list now").set_defaults(func=cmd_ad_sync)
    a.add_parser("status", help="last download, address count, last error").set_defaults(func=cmd_ad_status)

    f = sub.add_parser("filter", help="(run by Postfix) record a message and hand it back")
    f.add_argument("--direction", required=True, choices=("in", "out"))
    f.add_argument("--queue-id", required=True)
    f.add_argument("--client", default="")
    f.add_argument("-f", "--sender", dest="sender", required=True)  # -f: master.cf before 0.8.0
    f.add_argument("recipients", nargs="+")
    f.set_defaults(func=cmd_filter)

    sub.add_parser("policy", help="run the recipient policy service").set_defaults(func=cmd_policy)

    pf = sub.add_parser("postfix", help="Postfix configuration").add_subparsers(dest="pf_cmd", required=True)
    r = pf.add_parser("render", help="print the generated files")
    r.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    r.set_defaults(func=cmd_postfix_render)
    pf.add_parser("apply", help="write, check and reload").set_defaults(func=cmd_postfix_apply)

    t = sub.add_parser("trace", help="find a message by gw_id")
    t.add_argument("gw_id")
    t.add_argument("--since", help="journal period, e.g. -1d or 2026-12-19")
    t.add_argument("--db-only", action="store_true", help=argparse.SUPPRESS)
    t.set_defaults(func=cmd_trace)
