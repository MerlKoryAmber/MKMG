"""When the letters about the quarantine go (ADR-0040): days of the week and times of the day.

The timer asks every five minutes. A time that passed while the gateway was off is made up for once; several
missed times give one letter. The file keeps the last time that was dealt with.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from gw.db.models import Setting
from gw.settings import SettingsService
from gw.settings.validators import WEEK_DAYS, items

KEYS = ("quarantine.daily_report", "quarantine.report_days", "quarantine.report_times", "rules.timezone")
MARK = "quarantine-report"


def last_time(now: datetime, days: list[str], times: list[str], tz: ZoneInfo) -> datetime | None:
    """The latest scheduled moment that is not in the future."""
    today, best = now.astimezone(tz).date(), None
    for back in range(8):  # the same day of the week, a week ago, is the furthest
        day = today - timedelta(days=back)
        if WEEK_DAYS[day.weekday()] not in days:
            continue
        for t in times:
            at = datetime(day.year, day.month, day.day, int(t[:2]), int(t[3:]), tzinfo=tz).astimezone(UTC)
            if at <= now and (best is None or at > best):
                best = at
    return best


def due(session: Session, data_dir: str, now: datetime) -> datetime | None:
    """The scheduled moment whose letters are still to be sent, else None."""
    s = SettingsService(session)
    if s.get("quarantine.daily_report") != "on":
        return None
    at = last_time(now, items(s.get("quarantine.report_days")), items(s.get("quarantine.report_times")),
                   ZoneInfo(s.get("rules.timezone")))
    if at is None:
        return None
    for key in KEYS:  # a changed schedule counts from the change on, not from a time that was past by then
        row = session.get(Setting, key)
        if row is not None:
            changed = row.updated_at if row.updated_at.tzinfo else row.updated_at.replace(tzinfo=UTC)
            if at < changed <= now:  # a change from the future: the clock was wrong then
                return None
    try:
        done = datetime.fromisoformat((Path(data_dir) / MARK).read_text(encoding="ascii").strip())
        if done.tzinfo is not None and at <= done <= now:  # a mark from the future: the clock was wrong then
            return None
    except (OSError, ValueError):
        pass  # never sent, or damaged
    return at


def finish(data_dir: str, at: datetime) -> None:
    path = Path(data_dir) / MARK
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(at.isoformat() + "\n", encoding="ascii")
    os.replace(tmp, path)
