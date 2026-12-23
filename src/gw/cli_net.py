"""Network change on the root side (ADR-0029); used by the root service, a timer and the boot unit.

mkmg net show                 the network as the console sees it
mkmg net settle --id ID       (timer) the time of an unconfirmed change is over: the previous network returns
mkmg net revert               take back a waiting change now, at the server itself
mkmg net recover              (boot, before NetworkManager) the same after a reboot in the waiting time
mkmg console-port show|set PORT|settle --id ID     the port of the console (ADR-0032)
mkmg audit-add                (service user) one audit line, JSON on stdin
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from gw import config, consoleport, netconf, rootreq
from gw.consoleport import ConsolePort
from gw.netapply import Failed, Net

AUDIT_PREFIXES = ("network.", "time.", "terminal.", "console.")


def audit(actor: str, action: str, old: Any, new: Any) -> None:
    """Root has no database login (peer auth): the line is written by the CLI as the service user."""
    from gw.cli_mail import SERVICE_USER

    mkmg = str(Path(sys.executable).with_name("mkmg"))
    line = json.dumps({"actor": actor, "action": action, "old": old, "new": new})
    done = subprocess.run(["/usr/sbin/runuser", "-u", SERVICE_USER, "--", mkmg, "audit-add"], input=line,
                          capture_output=True, text=True, cwd="/", check=False, timeout=60)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip()[-300:])


def net() -> Net:
    return Net(str(Path(sys.executable).with_name("mkmg")), audit=audit)


def port() -> ConsolePort:
    return ConsolePort(str(Path(sys.executable).with_name("mkmg")), audit=audit)


def _keep(n: Net, change_id: str, actor: str, data_dir: str) -> str:
    text, mail = n.keep(actor, change_id)
    if mail:  # the mail services take the new DNS and host name in the queue of the long tasks
        rootreq.submit_root(data_dir, "apply")
        text += "\nthe mail services take the new values: task \"apply\""
    return text


def handlers(data_dir: str, make=net, make_port=port) -> dict[str, Any]:
    """Root requests of the console: kind → function(args) → (exit code, text)."""

    def guard(work, make=make):
        def call(args: dict[str, Any]) -> tuple[int, str]:
            actor = args.get("actor") or "root"
            try:
                return 0, work(make(), {k: v for k, v in args.items() if k != "actor"}, actor)
            except (netconf.NetError, Failed) as exc:
                return 1, str(exc)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                return 1, f"{type(exc).__name__}: {exc}"  # an answer in any case: the queue must go on
        return call

    return {
        "net-apply": guard(lambda n, a, who: n.apply(a, who)),
        "net-keep": guard(lambda n, a, who: _keep(n, a["id"], who, data_dir)),
        "net-revert": guard(lambda n, _a, who: n.revert(who)),
        "net-audit": guard(lambda n, _a, _who: f"{n.audit_boot()}; {make_port().audit_boot_port()}"),
        "port-apply": guard(lambda c, a, who: c.apply_port(a["port"], who), make_port),
        "port-keep": guard(lambda c, a, who: c.keep_port(a["id"], who), make_port),
        "timezone": guard(lambda n, a, who: n.timezone(a["zone"], who)),
    }


def _root() -> bool:
    from gw.cli_mail import _is_root

    if not _is_root():
        print("mkmg net: run as root", file=sys.stderr)
        return False
    return True


def cmd_show(_cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    print(json.dumps({"network": netconf.read(subprocess.run), "time": netconf.read_time(subprocess.run),
                      "last": netconf.public_state()}, indent=1, ensure_ascii=False))
    return 0


def cmd_settle(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    if not _root():
        return 2
    try:
        print(net().settle(args.id))
    except Failed as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_revert(_cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    if not _root():
        return 2
    try:
        print(net().revert("cli"))
    except (netconf.NetError, Failed) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_recover(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    if not _root():
        return 2
    if net().boot():
        print("a network change was not confirmed before the reboot: the previous settings are back")
        rootreq.submit_root(cfg.data_dir, "net-audit")  # the line is written when the database is up
    if port().boot_port():
        print("a new port of the console was not confirmed before the reboot: the previous port is back")
        rootreq.submit_root(cfg.data_dir, "net-audit")  # and the firewall, when firewalld is up
    return 0


def cmd_port_show(_cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    print(json.dumps({"port": consoleport.current(), "last": consoleport.read_state()}, indent=1))
    return 0


def cmd_port(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    if not _root():
        return 2
    try:
        if args.p_cmd == "settle":
            print(port().settle_port(args.id))
        else:  # at the server itself nobody is locked out: no waiting for a sign-in
            print(port().apply_port(args.port, "cli"))
            print(port().keep_port(consoleport.read_state()["id"], "cli"))
    except (netconf.NetError, Failed) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_audit_add(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.db import make_engine, make_session_factory
    from gw.rules.store import _audit

    line = json.loads(sys.stdin.read(rootreq.MAX_SIZE))
    if not str(line.get("action", "")).startswith(AUDIT_PREFIXES):
        print("audit-add: not an action of the server", file=sys.stderr)
        return 2
    with make_session_factory(make_engine(cfg.database_url))() as session:
        _audit(session, str(line["actor"])[:128], line["action"][:64], "", line.get("old"), line.get("new"))
        session.commit()
    return 0


def add_parsers(sub) -> None:
    n = sub.add_parser("net", help="network of the server (ADR-0029)")
    n = n.add_subparsers(dest="n_cmd", required=True)
    n.add_parser("show", help="interfaces, DNS, host name, time").set_defaults(func=cmd_show)
    s = n.add_parser("settle", help="(timer) take back a change nobody confirmed")
    s.add_argument("--id", required=True)
    s.set_defaults(func=cmd_settle)
    v = n.add_parser("revert", help="take back a change that waits for confirmation (as Return now)")
    v.set_defaults(func=cmd_revert)
    r = n.add_parser("recover", help="(boot) take back a change the reboot found unconfirmed")
    r.set_defaults(func=cmd_recover)
    c = sub.add_parser("console-port", help="the port of the console (ADR-0032)")
    c = c.add_subparsers(dest="p_cmd", required=True)
    c.add_parser("show", help="the port and the last change").set_defaults(func=cmd_port_show)
    s = c.add_parser("set", help="change the port at the server itself")
    s.add_argument("port", type=int)
    s.set_defaults(func=cmd_port)
    s = c.add_parser("settle", help="(timer) put back a port nobody opened")
    s.add_argument("--id", required=True)
    s.set_defaults(func=cmd_port)
    sub.add_parser("audit-add", help="(service) one audit line from stdin").set_defaults(func=cmd_audit_add)
