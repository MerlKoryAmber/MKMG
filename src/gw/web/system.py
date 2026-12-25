"""Read-only views of the host for the console: service states, journal, Postfix queue.

All commands are fixed argv lists without a shell; the web service user can run them (``postqueue`` is
setgid postdrop; ``journalctl`` needs the ``systemd-journal`` group, given at install). Changes go through
``gw.rootreq``.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from gw.mail.services_conf import KAM_CF
from gw.rootreq import OUR_SERVICES, QUEUE_ID

STATUS_UNITS = (
    *OUR_SERVICES,
    "mkmg-root.path",
    "mkmg-terminal.socket",
    "mkmg-preview.socket",
    "mkmg-quarantine.timer",
    "mkmg-qreport.timer",
    "mkmg-rejects.timer",
    "mkmg-metrics.timer",
    "mkmg-freshclam.timer",
    "mkmg-spamrules.timer",
    "mkmg-backup.timer",
    "mkmg-report.timer",
    "mkmg-senders.timer",
    "postgresql",
)
LOG_UNITS = (
    "postfix",
    "mkmg-policy",
    "mkmg-web",
    "mkmg-console",
    "mkmg-root",
    "mkmg-clamd",
    "spamassassin",
    "mkmg-unbound",
    "mkmg-quarantine",
    "mkmg-qreport",
    "mkmg-freshclam",
    "mkmg-rejects",
    "mkmg-spamrules",
    "mkmg-backup",
    "mkmg-report",
    "mkmg-senders",
    "mkmg-syslog",
)
_SAFE_TEXT = re.compile(r"^[A-Za-z0-9@._+\-]{1,320}$")


def service_states(run: Callable[..., Any]) -> list[tuple[str, str]]:
    try:
        done = run(
            ["/usr/bin/systemctl", "is-active", *STATUS_UNITS],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        states = (done.stdout or "").split()
    except (OSError, ValueError, subprocess.SubprocessError):
        states = []
    states += ["unknown"] * (len(STATUS_UNITS) - len(states))
    # os.path: False, not an exception, when the folder cannot be read
    off = {} if os.path.exists(KAM_CF) else {"mkmg-spamd-kam": "off"}  # off by "KAM rules", not a fault
    return [(n, off.get(n, st) if st == "inactive" else st)
            for n, st in zip(STATUS_UNITS, states, strict=False)]


def journal(run: Callable[..., Any], unit: str, lines: int = 300,
            grep: str | tuple[str, ...] = "", precise: bool = False) -> list[str]:
    if unit not in LOG_UNITS:
        return []
    argv = [
        "/usr/bin/journalctl",
        "--no-pager",
        "-o",
        "short-iso-precise" if precise else "short-iso",
        "-n",
        str(min(max(lines, 10), 2000)),
        "-u",
        unit,
    ]
    if grep:
        words = (grep,) if isinstance(grep, str) else grep
        if not all(_SAFE_TEXT.match(w) for w in words):
            return []
        argv += ["--grep", "|".join(re.escape(w) for w in words)]
    try:
        done = run(argv, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    return [ln for ln in (done.stdout or "").splitlines() if ln and not ln.startswith("-- ")]


@dataclass(frozen=True)
class QueuedMessage:
    queue: str
    queue_id: str
    arrived: datetime | None
    size: int
    sender: str
    recipients: tuple[tuple[str, str], ...]  # (address, delay reason)


def queue(run: Callable[..., Any]) -> tuple[list[QueuedMessage], str]:
    """Messages in the Postfix queue (``postqueue -j``) and an error text ("" when fine)."""
    try:
        done = run(["/usr/sbin/postqueue", "-j"], capture_output=True, text=True, timeout=60, check=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return [], str(exc)
    if done.returncode != 0:
        return [], (done.stderr or "").strip()[:500] or f"postqueue exit {done.returncode}"
    out = []
    for line in (done.stdout or "").splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        qid = str(m.get("queue_id", ""))
        if not QUEUE_ID.match(qid):
            continue
        t = m.get("arrival_time")
        out.append(
            QueuedMessage(
                queue=str(m.get("queue_name", "")),
                queue_id=qid,
                arrived=datetime.fromtimestamp(int(t), UTC) if isinstance(t, int | float) else None,
                size=int(m.get("message_size") or 0),
                sender=str(m.get("sender", "")),
                recipients=tuple(
                    (str(r.get("address", "")), str(r.get("delay_reason", "")))
                    for r in m.get("recipients") or []
                ),
            )
        )
    out.sort(key=lambda q: q.arrived or datetime.min.replace(tzinfo=UTC), reverse=True)
    return out, ""
