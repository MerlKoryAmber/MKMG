"""Mail to the administrator (ADR-0027): the daily report and the result of a backup.

Nothing here touches the mail path: a report that cannot be built or sent is an error of its own service.
"""

from __future__ import annotations

import json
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

from gw import __version__, syslog_out
from gw.db.engine import storable
from gw.db.models import utcnow
from gw.db.models_rejects import Reject
from gw.db.models_rules import QuarantineItem
from gw.i18n import tr
from gw.mail import ad, sa_rules, sender_limit
from gw.rules import store
from gw.settings import SettingsService

SENDMAIL = "/usr/sbin/sendmail"
# jobs of the timers: "failed" shows only in the result of the last run
JOBS = ("mkmg-freshclam", "mkmg-spamrules", "mkmg-spamrules-recover", "mkmg-quarantine", "mkmg-qreport",
        "mkmg-rejects", "mkmg-metrics", "mkmg-senders", "mkmg-root")
BACKUP_FILE = "last-backup.json"
SKEW = timedelta(hours=1)  # a success later than now: the clock was wrong then
BACKUP_AGE = timedelta(hours=26)  # the backup runs every night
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
        if not v.get("Id"):
            continue
        out[v["Id"].removesuffix(".service")] = (v.get("Result", ""), at)
    return out


def _disks(paths: tuple[str, ...]) -> list[tuple[str, int, int]]:
    """(path, percent used, bytes free), one per file system; -1 percent: there, but cannot be read."""
    seen, out = set(), []
    for p in paths:
        try:
            dev, u = os.stat(p).st_dev, shutil.disk_usage(p)
        except FileNotFoundError:
            continue
        except OSError:
            out.append((p, -1, 0))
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


def _utc(t: datetime | None) -> datetime | None:
    return t.replace(tzinfo=UTC) if t is not None and t.tzinfo is None else t  # SQLite returns naive UTC


class _Builder:
    """Every part on its own: one that breaks is named under "needs attention", the others still go."""

    def __init__(self, session: Session, run: Callable[..., Any], now: datetime, day: date | None,
                 disks: Callable[[tuple[str, ...]], list[tuple[str, int, int]]], data_dir: str) -> None:
        self.session, self.run, self.now, self.disks, self.data_dir = session, run, now, disks, data_dir
        self.s = SettingsService(session)
        self.lang, self.tz = self.s.get("notify.language"), ZoneInfo(self.s.get("rules.timezone"))
        day = day or now.astimezone(self.tz).date() - timedelta(days=1)  # yesterday
        self.t0, end = (datetime(d.year, d.month, d.day, tzinfo=self.tz).astimezone(UTC)
                        for d in (day, day + timedelta(days=1)))
        self.t1 = end - timedelta(microseconds=1)
        self.out = Report(day)

    def bad(self, text: str) -> None:
        self.out.problems.append(text)

    def when(self, t: datetime | None) -> str:
        return "—" if t is None else f"{t.astimezone(self.tz):%d.%m.%Y %H:%M}"

    def build(self) -> Report:
        lang = self.lang
        parts = ((tr("Services", lang), self.services), (tr("Postfix queue", lang), self.queue),
                 (tr("Syslog/SIEM", lang), self.events),
                 (tr("Senders over the limit", lang), self.senders),
                 (tr("Rule updates", lang), self.updates), (tr("Mailbox list", lang), self.mailboxes),
                 (tr("Mail of the day", lang), self.mail), (tr("Quarantine", lang), self.quarantine),
                 (tr("Server", lang), self.server))
        for title, part in parts:
            try:
                part()
            except Exception as exc:  # noqa: BLE001 — said in the report
                self.session.rollback()
                self.bad(tr("Not checked: %(part)s (%(error)s)", lang)
                         % {"part": title, "error": type(exc).__name__})
        return self.out

    def services(self) -> None:
        from gw.web import labels, system

        for name, state in system.service_states(self.run):
            if state not in ("active", "off"):
                self.bad(tr("Service %(name)s: %(state)s", self.lang)
                         % {"name": name, "state": labels.service(state, self.lang)})
        jobs = _jobs(self.run)
        for name in JOBS:
            result, at = jobs.get(name, ("", None))
            if not result:
                self.bad(tr("The state of %(name)s cannot be read", self.lang) % {"name": name})
            elif result != "success":
                self.bad(tr("The last run of %(name)s failed (%(time)s)", self.lang)
                         % {"name": name, "time": self.when(at)})

    def queue(self) -> None:
        from gw.web import system

        queued, error = system.queue(self.run)
        deferred, limit = Counter(m.queue for m in queued)["deferred"], self.s.get("queue.alert_deferred")
        if error:
            self.bad(tr("The mail queue cannot be read: %(error)s", self.lang) % {"error": error})
        if limit and deferred > limit:
            self.bad(tr("Deferred messages: %(num)d, the limit is %(limit)d", self.lang)
                     % {"num": deferred, "limit": limit})
        self.out.sections.append((tr("Postfix queue", self.lang), [
            (tr("Messages", self.lang), "—" if error else str(len(queued))),
            (tr("Deferred messages", self.lang), "—" if error else str(deferred))]))

    def events(self) -> None:
        if self.s.get("syslog.enabled") != "on":
            return
        st = syslog_out.read_state(self.data_dir)
        if since := st.get("failing_since"):
            self.bad(tr("The syslog server has not taken events since %(time)s: %(error)s", self.lang)
                     % {"time": self.when(datetime.fromisoformat(since)),
                        "error": syslog_out.shown(str(st.get("error") or ""), self.lang)})
        if st.get("postfix_error"):
            self.bad(tr("The Postfix log is not sent to the syslog server: %(error)s", self.lang)
                     % {"error": st["postfix_error"]})
        if st.get("lost") and self.now - datetime.fromisoformat(st["lost_at"]) < timedelta(days=1):
            self.bad(tr("Events dropped before the syslog server took them: %(num)d", self.lang)
                     % {"num": int(st["lost"])})

    def senders(self) -> None:
        for r in sender_limit.rows(self.session):
            if r.action == sender_limit.BLOCK:
                self.bad(tr("Sender %(name)s is blocked since %(time)s", self.lang)
                         % {"name": r.sender, "time": self.when(_utc(r.since))})

    def updates(self) -> None:
        names = {"stock": tr("SpamAssassin rules", self.lang), "kam": tr("KAM rules", self.lang)}
        for channel, st in sa_rules.read_state().items():
            if st.get("error") and channel in names and (channel != "kam" or self.s.get("kam.mode") != "off"):
                self.bad(tr("%(name)s are not updated: %(error)s", self.lang)
                         % {"name": names[channel], "error": str(st["error"])[:300]})

    def mailboxes(self) -> None:
        if not store.by_ad_list(self.session):
            return
        st = ad.state(self.session)
        last = _utc(st.last_ok_at)
        if last is None or self.now - last > timedelta(hours=self.s.get("ad.max_list_age_hours")):
            self.bad(tr("The list of mailboxes from Active Directory is out of date: %(time)s", self.lang)
                     % {"time": self.when(last)})
        elif st.last_error:
            self.bad(tr("The last download from Active Directory failed: %(error)s", self.lang)
                     % {"error": st.last_error[:300]})

    def mail(self) -> None:
        from gw.web import reject_stats, stats  # the console and the report show the same numbers

        t, lang = stats.totals(self.session, self.t0, self.t1), self.lang
        refused = self.session.scalar(select(func.count()).select_from(Reject).where(
            Reject.at >= self.t0, Reject.at <= self.t1, Reject.service.in_(reject_stats.SERVICES["in"])))
        self.out.sections.append((tr("Mail of the day", lang), [
            (tr("Inbound", lang), str(t["in"])), (tr("Outbound", lang), str(t["out"])),
            (tr("Megabytes", lang), f"{t['bytes'] / 1048576:.1f}"),
            (tr("Refused on receipt", lang), str(refused or 0)),
            (tr("Spam", lang), str(t["spam"])), (tr("Viruses", lang), str(t["virus"])),
            (tr("Blocked (recipients)", lang), str(t["blocked"])),
            (tr("Quarantined (recipients)", lang), str(t["quarantined"]))]))

    def quarantine(self) -> None:
        held = dict(self.session.execute(select(QuarantineItem.kind, func.count()).where(
            QuarantineItem.state == "held").group_by(QuarantineItem.kind)).all())
        self.out.sections.append((tr("Quarantine", self.lang), [
            (tr("Messages", self.lang), str(held.get("spam", 0) + held.get("attachment", 0))),
            (tr("Viruses", self.lang), str(held.get("virus", 0)))]))

    def server(self) -> None:
        lang, rows = self.lang, _host(self.lang)
        self.out.sections.append((tr("Server", lang), rows))
        ok_at, failed_at = read_backup(self.data_dir)
        fresh = ok_at is not None and -SKEW <= self.now - ok_at <= BACKUP_AGE
        if self.s.get("backup.schedule") == "on" and not fresh:
            self.bad(tr("No successful backup for more than a day, the last one: %(time)s", lang)
                     % {"time": self.when(ok_at)})
        elif failed_at and (ok_at is None or failed_at > ok_at):
            self.bad(tr("The last backup failed (%(time)s)", lang) % {"time": self.when(failed_at)})
        rows.append((tr("Last successful backup", lang), self.when(ok_at)))
        for path, used, free in self.disks((*DISKS, self.s.get("backup.dir"))):
            if used < 0:
                self.bad(tr("Disk %(path)s cannot be read", lang) % {"path": path})
                continue
            if used >= self.s.get("notify.disk_percent"):
                self.bad(tr("Disk %(path)s is %(num)d%% full", lang) % {"path": path, "num": used})
            rows.append((tr("Disk %(path)s", lang) % {"path": path},
                         f"{used}%, {free / 1073741824:.1f} GB {tr('free', lang)}"))


def build(session: Session, data_dir: str, run: Callable[..., Any] = subprocess.run,
          now: datetime | None = None, disks=_disks, day: date | None = None) -> Report:
    return _Builder(session, run, now or utcnow(), day, disks, data_dir).build()


def _replace(path: Path, text: str) -> Path:
    """Text next to ``path``, ready to take its place: fails before anything is sent, not after."""
    tmp = path.with_name(path.name + ".new")
    tmp.unlink(missing_ok=True)
    tmp.write_text(text, encoding="ascii")
    return tmp


def read_backup(data_dir: str) -> tuple[datetime | None, datetime | None]:
    """When a backup last succeeded and last failed. systemd forgets the result of a job at a reboot."""
    try:
        d = json.loads((Path(data_dir) / BACKUP_FILE).read_text(encoding="ascii"))
        ok_at, failed_at = (datetime.fromisoformat(d[k]) if d.get(k) else None for k in ("ok", "failed"))
        return _utc(ok_at), _utc(failed_at)
    except (OSError, ValueError, TypeError, AttributeError):
        return None, None


def note_backup(data_dir: str, ok: bool, now: datetime | None = None) -> None:
    ok_at, failed_at = read_backup(data_dir)
    ok_at, failed_at = (now or utcnow(), failed_at) if ok else (ok_at, now or utcnow())
    path = Path(data_dir) / BACKUP_FILE
    os.replace(_replace(path, json.dumps({k: t.isoformat() for k, t in (("ok", ok_at), ("failed", failed_at))
                                          if t is not None})), path)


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


def send_report(session: Session, data_dir: str, run: Callable[..., Any] = subprocess.run,
                sendmail: str = SENDMAIL, now: datetime | None = None, disks=_disks,
                mailer: Callable[..., Any] | None = None, day: date | None = None) -> Report:
    r = build(session, data_dir, run, now, disks, day)
    s = SettingsService(session)
    lang = s.get("notify.language")
    subject = tr("Daily report for %(day)s", lang) % {"day": f"{r.day:%d.%m.%Y}"}
    if r.problems:
        subject += f" — {tr('Needs attention', lang)}: {len(r.problems)}"
    send(compose(s, subject, r.problems, r.sections), mailer or run, sendmail)
    return r


def daily(session: Session, data_dir: str, run: Callable[..., Any] = subprocess.run, sendmail: str = SENDMAIL,
          now: datetime | None = None, disks=_disks) -> str:
    """Hourly timer: once a day, from the chosen hour on. A report that was not sent is tried next hour, also
    after midnight. The file keeps the day of the last report sent."""
    s, now = SettingsService(session), now or utcnow()
    if s.get("notify.daily_report") != "on":
        return "off"
    if not s.get("notify.admin_address"):
        return "no administrator address"
    local, mark = now.astimezone(ZoneInfo(s.get("rules.timezone"))), Path(data_dir) / "report-day"
    try:
        last = date.fromisoformat(mark.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        last = None  # never sent, or damaged
    day = local.date() - timedelta(days=1)
    if local.hour < s.get("notify.report_hour"):
        day -= timedelta(days=1)  # today's is not due: only the one that could not be sent the day before
        if last != day - timedelta(days=1):
            return "not yet"
    elif last is not None and last >= day:
        return "already sent today"
    done = _replace(mark, day.isoformat() + "\n")
    r = send_report(session, data_dir, run, sendmail, now, disks, day=day)
    os.replace(done, mark)
    return f"sent for {day.isoformat()}, problems {len(r.problems)}"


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


def senders(session: Session, run: Callable[..., Any] = subprocess.run, sendmail: str = SENDMAIL,
            now: datetime | None = None) -> str:
    """Timer: a sender went over the limit of outgoing recipients (ADR-0046), one message for each case."""
    s, now = SettingsService(session), now or utcnow()
    sender_limit.purge(session, now)
    new = [r for r in sender_limit.rows(session) if r.notified_at is None]
    lang, tz = s.get("notify.language"), ZoneInfo(s.get("rules.timezone"))
    wanted = s.get("out.sender_limit_notice") == "on" and bool(s.get("notify.admin_address"))
    sent = 0
    for r in new:
        if wanted:
            blocked = r.action == sender_limit.BLOCK
            subject = tr("Sender %(name)s is blocked", lang) if blocked else tr(
                "Sender %(name)s is over the limit", lang)
            text = tr("%(name)s sent mail to more than %(num)d recipients in %(minutes)d minutes, at "
                      "%(time)s. If this is not a newsletter, the mailbox may be stolen: change its "
                      "password.", lang) % {
                "name": r.sender, "num": r.recipients, "minutes": r.minutes,
                "time": f"{_utc(r.since).astimezone(tz):%d.%m.%Y %H:%M}"}
            text += "\n\n" + (
                tr("All its outgoing mail is refused until you unblock it: Mail Proxy, Outgoing limits.",
                   lang)
                if blocked else tr("Its mail server is asked to try again, and does so until the time of "
                                      "its own queue is over.", lang))
            send(compose(s, subject % {"name": r.sender}, [], [], text), run, sendmail)
            sent += 1
        r.notified_at = now
        session.commit()  # each on its own: the next one may fail
    session.commit()
    return f"{sent} sent, {len(new)} new"
