"""Queue metrics in the Prometheus text format (stage 8, ADR-0016 п. 6).

``mkmg metrics --write`` (timer every minute, user mkmg) writes /var/lib/mkmg/metrics/mkmg.prom for the
node_exporter textfile collector.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections import Counter
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from gw.db.models import Message, utcnow
from gw.db.models_rules import QuarantineItem

QUEUES = ("maildrop", "incoming", "active", "deferred", "hold")
DEFAULT_PATH = Path("/var/lib/mkmg/metrics/mkmg.prom")


def postfix_queue(run: Callable = subprocess.run, now: float | None = None) -> tuple[Counter, float]:
    """(messages per queue, age in seconds of the oldest deferred message)."""
    done = run(["postqueue", "-j"], capture_output=True, check=False, timeout=60)
    if done.returncode != 0:
        raise RuntimeError("postqueue -j failed")
    counts: Counter = Counter()
    oldest = 0.0
    now = now or time.time()
    for line in done.stdout.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        q = item.get("queue_name", "")
        counts[q] += 1
        if q == "deferred":
            oldest = max(oldest, now - float(item.get("arrival_time", now)))
    return counts, oldest


def collect(session: Session, alert_deferred: int, run: Callable = subprocess.run) -> str:
    lines: list[str] = []

    def metric(name: str, help_: str, values: list[tuple[str, float]]) -> None:
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} gauge")
        for labels, v in values:
            lines.append(f"{name}{labels} {v:g}")

    try:
        counts, oldest = postfix_queue(run)
        up = 1
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        counts, oldest, up = Counter(), 0.0, 0
    metric("mkmg_postfix_queue_up", "1 if postqueue answered", [("", up)])
    metric(
        "mkmg_postfix_queue_messages",
        "Messages in the Postfix queue",
        [(f'{{queue="{q}"}}', counts.get(q, 0)) for q in QUEUES],
    )
    metric(
        "mkmg_postfix_deferred_oldest_seconds", "Age of the oldest deferred message", [("", round(oldest))]
    )
    deferred = counts.get("deferred", 0)
    metric(
        "mkmg_queue_alert",
        "1 when deferred messages exceed queue.alert_deferred",
        [("", int(bool(alert_deferred) and deferred > alert_deferred))],
    )
    since = utcnow() - timedelta(hours=1)
    by_outcome = session.execute(
        select(Message.outcome, Message.direction, func.count())
        .where(Message.received_at >= since)
        .group_by(Message.outcome, Message.direction)
    ).all()
    metric(
        "mkmg_messages_last_hour",
        "Messages received in the last hour by outcome",
        [(f'{{direction="{d}",outcome="{o or "none"}"}}', n) for o, d, n in sorted(by_outcome, key=str)],
    )
    held = session.execute(
        select(QuarantineItem.kind, func.count())
        .where(QuarantineItem.state == "held")
        .group_by(QuarantineItem.kind)
    ).all()
    metric(
        "mkmg_quarantine_held", "Items held in quarantine", [(f'{{kind="{k}"}}', n) for k, n in sorted(held)]
    )
    return "\n".join(lines) + "\n"


def write(text: str, path: Path = DEFAULT_PATH) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = path.with_suffix(".prom.new")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o644)
    tmp.replace(path)  # atomic: the collector never reads half a file
