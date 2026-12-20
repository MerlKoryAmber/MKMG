"""firewalld for the learning port (ADR-0018 п. 5): only ``--add-port`` / ``--remove-port``, never a reload.

Managed only where install.sh opened the firewall (``/etc/mkmg/firewall-ports``); the opened port is kept in
``/etc/mkmg/firewall-learn-port`` so a change of port or "off" closes exactly it, and uninstall too.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

MANAGED = Path("/etc/mkmg/firewall-ports")
STATE = Path("/etc/mkmg/firewall-learn-port")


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
    notes = []
    if prev:
        _both(run, "remove", prev)
        state.unlink(missing_ok=True)
        notes.append(f"closed {prev}")
    if want:
        if not _both(run, "add", want):
            return "firewall: could not open " + want
        state.write_text(want + "\n", encoding="utf-8")
        notes.append(f"opened {want}")
    return "firewall: " + ", ".join(notes) + " (no reload)"
