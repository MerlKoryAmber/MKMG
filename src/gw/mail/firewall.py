"""firewalld for the ports of the gateway: only ``--add-port`` / ``--remove-port``, never a reload.

Managed only where install.sh opened the firewall (``/etc/mkmg/firewall-ports``: the mail ports and the
console). The learning ports (ADR-0018) are kept in ``/etc/mkmg/firewall-learn-port``. Each file lists exactly
what we opened, so a change of a port or "off" closes exactly it, and uninstall too.
"""

from __future__ import annotations

import socket
import subprocess
from collections.abc import Iterable
from pathlib import Path

MANAGED = Path("/etc/mkmg/firewall-ports")
STATE = Path("/etc/mkmg/firewall-learn-port")


def port_busy(port: int) -> bool:
    """Something already listens on the port (any address)."""
    for family, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):  # noqa: S104 — a bind probe
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                # only a listener counts: TIME_WAIT leftovers of the last samples must not block an apply
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((addr, port))
        except OSError as exc:
            if exc.errno in (98, 48, 10048):  # EADDRINUSE on Linux / BSD / Windows
                return True
    return False


def _both(run, verb: str, port: str) -> bool:
    ok = run(["firewall-cmd", "-q", f"--{verb}-port={port}"], check=False).returncode == 0
    perm = run(["firewall-cmd", "-q", "--permanent", f"--{verb}-port={port}"], check=False).returncode == 0
    return ok and perm


def _open(run, port: str) -> tuple[bool, bool]:
    """(open now, open after a restart)"""
    return (run(["firewall-cmd", "-q", f"--query-port={port}"], check=False).returncode == 0,
            run(["firewall-cmd", "-q", "--permanent", f"--query-port={port}"], check=False).returncode == 0)


def _listed(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").split() if path.exists() else []


def _sync(ports: Iterable[int], run, managed: Path, state: Path, other: Path) -> str:
    want = [f"{p}/tcp" for p in dict.fromkeys(ports) if p]
    prev = _listed(state)
    if set(want) == set(prev):
        return ""
    if not managed.exists():
        return ("firewall: not managed by MK MG (install without --open-firewall); "
                f"open {' '.join(want)} yourself") if want else ""
    if run(["systemctl", "is-active", "--quiet", "firewalld"], check=False).returncode != 0:
        return "firewall: firewalld is not running, nothing changed"
    notes, failed, now = [], [], []
    for p in want:  # open first: a port that only changes its purpose is never closed in between
        if p not in prev and p not in _listed(other):
            now_open, after_restart = _open(run, p)
            if now_open or after_restart:  # not by us: it is not ours to close later either
                if not (now_open and after_restart):
                    when = "until a restart" if now_open else "after a restart"
                    notes.append(f"{p} was opened by somebody else only {when}: open it yourself")
                continue
        if p in prev or _both(run, "add", p):
            now.append(p)
            if p not in prev:
                notes.append(f"opened {p}")
        else:
            _both(run, "remove", p)  # half open would look like somebody else's port next time
            failed.append(f"could not open {p}")
    for p in prev:
        if p in want:
            continue
        if p in _listed(other) or _both(run, "remove", p):
            notes.append(f"closed {p}")
        else:  # stays in the file: the next apply (or uninstall) tries again
            now.append(p)
            failed.append(f"could not close {p} (still recorded in {state})")
    if now or state == managed:  # an empty "managed" file still says that the firewall is ours
        state.write_text(" ".join(now) + "\n", encoding="utf-8")
    else:
        state.unlink(missing_ok=True)
    if not notes and not failed:
        return ""
    text = "firewall: " + ", ".join(notes + failed) + " (no reload)"
    return ("ERROR " + text) if failed else text


def sync_learn_ports(ports: Iterable[int], run=subprocess.run, managed: Path = MANAGED,
                     state: Path = STATE) -> str:
    """Open the learning ports and close the ones opened before.

    Returns a note for the log, empty when nothing changed."""
    return _sync(ports, run, managed, state, managed)


def sync_main_ports(ports: Iterable[int], run=subprocess.run, managed: Path = MANAGED,
                    state: Path = STATE) -> str:
    """The same for the mail ports and the console. Nothing at all where the firewall is not ours."""
    return _sync(ports, run, managed, managed, state) if managed.exists() else ""
