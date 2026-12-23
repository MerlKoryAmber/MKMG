"""SELinux: Postfix may listen only on ports of the type smtp_port_t (25, 465, 587 from the policy).

The other mail ports get that type here; ``/etc/mkmg/selinux-ports`` lists what we added. The mode of the host
is never changed. A port that has another type of its own is refused: ``semanage -a`` would change it.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable
from pathlib import Path

STATE = Path("/etc/mkmg/selinux-ports")
STOCK = (25, 465, 587)


def _enforcing(run) -> bool:
    try:
        done = run(["/usr/sbin/getenforce"], capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return (done.stdout or "").strip() == "Enforcing"


def _types(run) -> dict[str, str]:
    """Single TCP ports with a type of their own; ranges only give the default."""
    try:
        done = run(["/usr/sbin/semanage", "port", "-l"], capture_output=True, text=True, check=False,
                   timeout=120)
    except (OSError, subprocess.SubprocessError):
        return {}
    out = {}
    for line in (done.stdout or "").splitlines():
        kind, proto, ports = (line.split(None, 2) + ["", "", ""])[:3]
        if proto == "tcp":
            out.update({p.strip(): kind for p in ports.split(",") if p.strip().isdigit()})
    return out


def sync(ports: Iterable[int], run=subprocess.run, state: Path = STATE, keep: Iterable[int] = ()) -> str:
    """``keep``: ports still in use until the change is done, their labels of ours stay for now.
    Returns a note for the log, empty when nothing changed; "ERROR …" when Postfix could not listen."""
    def call(*argv: str) -> int:
        try:
            return run(list(argv), capture_output=True, text=True, check=False, timeout=120).returncode
        except (OSError, subprocess.SubprocessError):
            return 1

    prev = set(state.read_text(encoding="utf-8").split()) if state.exists() else set()
    want = {str(p) for p in ports if p and p not in STOCK} | ({str(p) for p in keep} & prev)
    if want == prev or call("/usr/sbin/selinuxenabled") != 0:
        return ""
    types = _types(run)
    foreign = sorted((p for p in want - prev if types.get(p, "smtp_port_t") != "smtp_port_t"), key=int)
    if foreign:
        return "ERROR SELinux: " + ", ".join(f"port {p} belongs to {types[p]}" for p in foreign)
    want -= {p for p in want - prev if p in types}  # a mail port already, not by us
    if want == prev:
        return ""
    enforcing = call("/usr/sbin/selinuxenabled") == 0 and _enforcing(run)
    notes, now, failed = [], prev & want, False
    for p in sorted(want - prev, key=int):
        if call("/usr/sbin/semanage", "port", "-a", "-t", "smtp_port_t", "-p", "tcp", p) == 0:
            now.add(p)
            notes.append(f"{p}/tcp is a mail port")
        else:
            failed = True
            notes.append(f"{p}/tcp NOT labelled")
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
    return ("ERROR " if failed and enforcing else "") + "SELinux: " + ", ".join(notes)
