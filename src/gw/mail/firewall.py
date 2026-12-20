"""firewalld for the learning port (ADR-0018 п. 5): only ``--add-port`` / ``--remove-port``, never a reload.

Managed only where install.sh opened the firewall (``/etc/mkmg/firewall-ports``); the opened port is kept in
``/etc/mkmg/firewall-learn-port`` so a change of port or "off" closes exactly it, and uninstall too.
"""

from __future__ import annotations

import socket
import subprocess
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
                s.bind((addr, port))
        except OSError as exc:
            if exc.errno in (98, 48, 10048):  # EADDRINUSE on Linux / BSD / Windows
                return True
    return False


def _both(run, verb: str, port: str) -> bool:
    ok = run(["firewall-cmd", "-q", f"--{verb}-port={port}"], check=False).returncode == 0
    perm = run(["firewall-cmd", "-q", "--permanent", f"--{verb}-port={port}"], check=False).returncode == 0
    return ok and perm


def sync_learn_port(port: int, run=subprocess.run, managed: Path = MANAGED, state: Path = STATE) -> str:
    """Open the learning port (or close the one opened before).

    Returns a note for the log, empty when nothing changed."""
    want = f"{port}/tcp" if port else ""
    prev = state.read_text(encoding="utf-8").strip() if state.exists() else ""
    if want == prev:
        return ""
    if not managed.exists():
        return f"firewall: not managed by MK MG (install without --open-firewall); open {want} yourself" \
            if want else ""
    if run(["systemctl", "is-active", "--quiet", "firewalld"], check=False).returncode != 0:
        return "firewall: firewalld is not running, nothing changed"
    notes, failed = [], []
    if prev:
        if _both(run, "remove", prev):
            state.unlink(missing_ok=True)
            notes.append(f"closed {prev}")
        else:  # keep the state: the next apply (or uninstall) tries again
            failed.append(f"could not close {prev} (still recorded in {state})")
    if want:
        if _both(run, "add", want):
            if not failed:  # one recorded port: a failed close keeps the old one for the next try
                state.write_text(want + "\n", encoding="utf-8")
            notes.append(f"opened {want}")
        else:
            failed.append(f"could not open {want}")
    text = "firewall: " + ", ".join(notes + failed) + " (no reload)"
    return ("ERROR " + text) if failed else text
