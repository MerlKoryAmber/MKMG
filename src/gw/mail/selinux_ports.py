"""SELinux: Postfix may listen only on ports of the type smtp_port_t (25, 465, 587 from the policy).

The other mail ports get that type here; ``/etc/mkmg/selinux-ports`` lists what we added. The mode of the host
is never changed, a port that already has its own type in the policy is left alone (semanage refuses it).
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable
from pathlib import Path

STATE = Path("/etc/mkmg/selinux-ports")
STOCK = (25, 465, 587)


def sync(ports: Iterable[int], run=subprocess.run, state: Path = STATE) -> str:
    """Returns a note for the log, empty when nothing changed."""
    def call(*argv: str) -> int:
        try:
            return run(list(argv), capture_output=True, text=True, check=False, timeout=120).returncode
        except (OSError, subprocess.SubprocessError):
            return 1

    want = {str(p) for p in ports if p and p not in STOCK}
    prev = set(state.read_text(encoding="utf-8").split()) if state.exists() else set()
    if want == prev or call("/usr/sbin/selinuxenabled") != 0:
        return ""
    notes, now = [], prev & want
    for p in sorted(want - prev, key=int):
        if call("/usr/sbin/semanage", "port", "-a", "-t", "smtp_port_t", "-p", "tcp", p) == 0:
            now.add(p)
            notes.append(f"{p}/tcp is a mail port")
        else:
            notes.append(f"{p}/tcp NOT labelled (Postfix may be refused the port on an enforcing host)")
    for p in sorted(prev - want, key=int):
        if call("/usr/sbin/semanage", "port", "-d", "-t", "smtp_port_t", "-p", "tcp", p) == 0:
            notes.append(f"{p}/tcp released")
        else:
            now.add(p)
            notes.append(f"{p}/tcp NOT released")
    if now:
        state.write_text(" ".join(sorted(now, key=int)) + "\n", encoding="utf-8")
    else:
        state.unlink(missing_ok=True)
    return "SELinux: " + ", ".join(notes)
