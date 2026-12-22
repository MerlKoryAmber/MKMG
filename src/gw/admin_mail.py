"""Mail to the administrator (ADR-0027): the daily report and the result of a backup.

Nothing here touches the mail path: a report that cannot be built or sent is an error of its own service.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from html import escape
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from gw import __version__
from gw.db.engine import storable
from gw.db.models import utcnow
from gw.db.models_rejects import Reject
from gw.db.models_rules import QuarantineItem
from gw.i18n import tr
from gw.mail import ad, sa_rules
from gw.settings import SettingsService

SENDMAIL = "/usr/sbin/sendmail"
# jobs of the timers: "failed" shows only in the result of the last run
JOBS = ("mkmg-backup", "mkmg-freshclam", "mkmg-spamrules", "mkmg-quarantine", "mkmg-rejects", "mkmg-metrics")
DISKS = ("/", "/var/lib/mkmg", "/var/spool/postfix", "/var/lib/pgsql", "/var/log")


class NotSent(RuntimeError):
    """sendmail did not take the message."""


@dataclass
class Report:
    day: date
    problems: list[str] = field(default_factory=list)
    sections: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)


def _jobs(run: Callable[..., Any]) -> dict[str, tuple[str, datetime | None]]:
    """{unit: (result of the last run, when it ended)}; empty when systemd does not answer."""
    try:
        done = run(["/usr/bin/systemctl", "show", "--timestamp=unix", "-p", "Id,Result,ExecMainExitTimestamp",
                    *(f"{j}.service" for j in JOBS)], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    out = {}
    for block in (done.stdout or "").split("\n\n"):
        v = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        stamp = v.get("ExecMainExitTimestamp", "").lstrip("@")
        at = datetime.fromtimestamp(int(stamp), UTC) if stamp.isdecimal() and int(stamp) else None
        out[v.get("Id", "").removesuffix(".service")] = (v.get("Result", ""), at)
    return out


def _disks(paths: tuple[str, ...]) -> list[tuple[str, int, int]]:
    """(path, percent used, bytes free), one per file system."""
    seen, out = set(), []
    for p in paths:
        try:
            dev, u = os.stat(p).st_dev, shutil.disk_usage(p)
        except OSError:
            continue
        if dev not in seen and u.used + u.free:
            seen.add(dev)
            out.append((p, round(u.used * 100 / (u.used + u.free)), u.free))
    return out


def _host(lang: str, proc: Path = Path("/proc")) -> list[tuple[str, str]]:
    rows = [(tr("Version", lang), __version__)]
    try:
        up = int(float((proc / "uptime").read_text().split()[0]))
        clock = f"{up % 86400 // 3600:02d}:{up % 3600 // 60:02d}"
        rows.append((tr("Uptime", lang), f"{up // 86400} {tr('days', lang)} {clock}"))
        load = (proc / "loadavg").read_text().split()[:3]
        rows.append((tr("Load (1, 5, 15 minutes)", lang), " / ".join(load)))
        mem = {k: int(v.split()[0]) for k, v in (
            line.split(":", 1) for line in (proc / "meminfo").read_text().splitlines() if ":" in line)}
        used = 100 - round(mem["MemAvailable"] * 100 / mem["MemTotal"])
        rows.append((tr("Memory used", lang), f"{used}% / {mem['MemTotal'] / 1048576:.1f} GB"))
    except (OSError, ValueError, KeyError, IndexError):
        pass  # not Linux, or the file looks different: the rest of the report matters more
    return rows


def _day(now: datetime, tz: ZoneInfo) -> tuple[date, datetime, datetime]:
    """Yesterday in the console time zone."""
    day = now.astimezone(tz).date() - timedelta(days=1)
    start, end = (datetime(d.year, d.month, d.day, tzinfo=tz).astimezone(UTC)
                  for d in (day, day + timedelta(days=1)))
    return day, start, end - timedelta(microseconds=1)


def build(session: Session, run: Callable[..., Any] = subprocess.run, now: datetime | None = None,
          disks: Callable[[tuple[str, ...]], list[tuple[str, int, int]]] = _disks) -> Report:
    from gw.web import labels, reject_stats, stats, system  # the console and the report show the same numbers

    s = SettingsService(session)
    lang, tz, now = s.get("notify.language"), ZoneInfo(s.get("rules.timezone")), now or utcnow()

    def when(t: datetime | None) -> str:
        return "—" if t is None else f"{t.astimezone(tz):%d.%m.%Y %H:%M}"

    day, t0, t1 = _day(now, tz)
    out = Report(day)
    bad = out.problems.append

    for name, state in system.service_states(run):
        if state not in ("active", "off"):
            bad(tr("Service %(name)s: %(state)s", lang)
                % {"name": name, "state": labels.service(state, lang)})
    jobs = _jobs(run)
    for name, (result, at) in jobs.items():
        if result != "success":
            bad(tr("The last run of %(name)s failed (%(time)s)", lang) % {"name": name, "time": when(at)})

    queued, error = system.queue(run)
    counts = Counter(m.queue for m in queued)
    limit = s.get("queue.alert_deferred")
    if error:
        bad(tr("The mail queue cannot be read: %(error)s", lang) % {"error": error})
    if limit and counts["deferred"] > limit:
        bad(tr("Deferred messages: %(num)d, the limit is %(limit)d", lang)
            % {"num": counts["deferred"], "limit": limit})

    space = disks((*DISKS, s.get("backup.dir")))
    for path, used, _free in space:
        if used >= s.get("notify.disk_percent"):
            bad(tr("Disk %(path)s is %(num)d%% full", lang) % {"path": path, "num": used})

    names = {"stock": tr("SpamAssassin rules", lang), "kam": tr("KAM rules", lang)}
    for channel, st in sa_rules.read_state().items():
        if st.get("error") and channel in names and (channel != "kam" or s.get("kam.mode") != "off"):
            bad(tr("%(name)s are not updated: %(error)s", lang)
                % {"name": names[channel], "error": str(st["error"])[:300]})

    if s.get("ad.recipient_check") == "on":
        st = ad.state(session)
        last = st.last_ok_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=UTC)  # SQLite returns naive UTC
        if last is None or now - last > timedelta(hours=s.get("ad.max_list_age_hours")):
            bad(tr("The list of mailboxes from Active Directory is out of date: %(time)s", lang)
                % {"time": when(last)})
        elif st.last_error:
            bad(tr("The last download from Active Directory failed: %(error)s", lang)
                % {"error": st.last_error[:300]})

    t = stats.totals(session, t0, t1)
    refused = session.scalar(select(func.count()).select_from(Reject).where(
        Reject.at >= t0, Reject.at <= t1, Reject.service.in_(reject_stats.SERVICES["in"])))
    out.sections.append((tr("Mail of the day", lang), [
        (tr("Inbound", lang), str(t["in"])), (tr("Outbound", lang), str(t["out"])),
        (tr("Megabytes", lang), f"{t['bytes'] / 1048576:.1f}"),
        (tr("Refused on receipt", lang), str(refused or 0)),
        (tr("Spam", lang), str(t["spam"])), (tr("Viruses", lang), str(t["virus"])),
        (tr("Blocked (recipients)", lang), str(t["blocked"])),
        (tr("Quarantined (recipients)", lang), str(t["quarantined"]))]))
    held = dict(session.execute(select(QuarantineItem.kind, func.count())
                                .where(QuarantineItem.state == "held").group_by(QuarantineItem.kind)).all())
    out.sections.append((tr("Now", lang), [
        (tr("Postfix queue", lang), "—" if error else str(len(queued))),
        (tr("Deferred messages", lang), "—" if error else str(counts["deferred"])),
        (tr("Spam Quarantine", lang), str(held.get("spam", 0))),
        (tr("Virus Quarantine", lang), str(held.get("virus", 0))),
        (tr("Attachment Quarantine", lang), str(held.get("attachment", 0)))]))
    result, at = jobs.get("mkmg-backup", ("", None))
    backup = when(at) + ("" if result == "success" or at is None else f" ({tr('failed', lang)})")
    full = [(tr("Disk %(path)s", lang) % {"path": p}, f"{u}%, {f / 1073741824:.1f} GB {tr('free', lang)}")
            for p, u, f in space]
    out.sections.append((tr("Server", lang), [*_host(lang), *full, (tr("Last backup", lang), backup)]))
    return out


def compose(s: SettingsService, subject: str, problems: list[str],
            sections: list[tuple[str, list[tuple[str, str]]]], text: str = "") -> EmailMessage:
    lang, host = s.get("notify.language"), s.get("mail.hostname") or "localhost"
    attention = tr("Needs attention", lang)
    msg = EmailMessage()
    msg["From"] = s.get("notify.mail_from") or s.get("quarantine.report_from") or f"postmaster@{host}"
    msg["To"] = s.get("notify.admin_address")
    msg["Subject"] = " ".join(f"[{host}] {subject}".split())
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=host)
    msg["Auto-Submitted"] = "auto-generated"
    plain, page = [text] if text else [], [f"<pre>{escape(text)}</pre>"] if text else []
    if problems:
        plain += [f"{attention}:", *(f"  ! {p}" for p in problems), ""]
        rows_html = "".join(f"<li>{escape(p)}</li>" for p in problems)
        page.append(f"<h3>{escape(attention)}</h3><ul>{rows_html}</ul>")
    for title, rows in sections:
        width = max(len(k) for k, _v in rows)
        plain += [title, *(f"  {k:<{width}}  {v}" for k, v in rows), ""]
        page.append(f"<h3>{escape(title)}</h3><table cellpadding=\"3\">" + "".join(
            f"<tr><td>{escape(k)}</td><td><b>{escape(v)}</b></td></tr>" for k, v in rows) + "</table>")
    # storable: the text of an error may hold bytes that are not UTF-8, the mail must still go
    msg.set_content(storable("\n".join(plain).rstrip() + "\n"))
    msg.add_alternative(storable(f"<html><body>{''.join(page)}</body></html>"), subtype="html")
    return msg


def send(msg: EmailMessage, run: Callable[..., Any] = subprocess.run, sendmail: str = SENDMAIL) -> None:
    try:  # empty envelope sender: a report that cannot be delivered makes no mail loop
        done = run([sendmail, "-G", "-i", "-f", "", "--", str(msg["To"])], input=msg.as_bytes(),
                   capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NotSent(type(exc).__name__) from exc
    if done.returncode != 0:
        why = (done.stderr or b"").decode(errors="replace")[:300]
        raise NotSent(f"sendmail exit {done.returncode}: {why}")


def send_report(session: Session, run: Callable[..., Any] = subprocess.run, sendmail: str = SENDMAIL,
                now: datetime | None = None, disks=_disks,
                mailer: Callable[..., Any] | None = None) -> Report:
    s = SettingsService(session)
    lang = s.get("notify.language")
    r = build(session, run, now, disks)
    subject = tr("Daily report for %(day)s", lang) % {"day": f"{r.day:%d.%m.%Y}"}
    if r.problems:
        subject += f" — {tr('Needs attention', lang)}: {len(r.problems)}"
    send(compose(s, subject, r.problems, r.sections), mailer or run, sendmail)
    return r


def daily(session: Session, data_dir: str, run: Callable[..., Any] = subprocess.run, sendmail: str = SENDMAIL,
          now: datetime | None = None, disks=_disks) -> str:
    """Hourly timer: once a day, from the chosen hour on. A report that was not sent is tried next hour."""
    s, now = SettingsService(session), now or utcnow()
    if s.get("notify.daily_report") != "on":
        return "off"
    if not s.get("notify.admin_address"):
        return "no administrator address"
    local, mark = now.astimezone(ZoneInfo(s.get("rules.timezone"))), Path(data_dir) / "report-day"
    today = local.date().isoformat()
    if local.hour < s.get("notify.report_hour"):
        return "not yet"
    try:
        if mark.read_text(encoding="ascii").strip() == today:
            return "already sent today"
    except (OSError, ValueError):
        pass  # never sent, or damaged: send
    r = send_report(session, run, sendmail, now, disks)
    mark.write_text(today + "\n", encoding="ascii")
    return f"sent, problems {len(r.problems)}"


def backup_result(session: Session, ok: bool, text: str, run: Callable[..., Any] = subprocess.run,
                  sendmail: str = SENDMAIL) -> str:
    s = SettingsService(session)
    mode, lang = s.get("notify.backup"), s.get("notify.language")
    if mode == "never" or (mode == "error" and ok):
        return "not wanted"
    if not s.get("notify.admin_address"):
        return "no administrator address"
    subject = tr("Backup completed", lang) if ok else tr("Backup FAILED", lang)
    send(compose(s, subject, [], [], text.strip()[:4000] or "-"), run, sendmail)
    return "sent"
