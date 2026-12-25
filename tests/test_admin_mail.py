"""Mail to the administrator (ADR-0027): the daily report and the result of a backup."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import UTC, datetime, timedelta
from email import message_from_bytes, policy

import pytest
from sqlalchemy import select

from console_support import add_users, login, make_client
from gw import admin_mail, cli_ops
from gw.db.models import AdSyncState, Audit, Message, Recipient
from gw.db.models_rejects import Reject
from gw.db.models_rules import QuarantineItem, Rule
from gw.mail import sa_rules
from gw.settings import SettingsService
from gw.web import system
from rules_support import ad_rule

NOW = datetime(2026, 12, 22, 4, 5, tzinfo=UTC)  # 07:05 in Moscow
ADMIN = "claude-admin@example.local"


class Host:
    """systemctl, postqueue and sendmail of a healthy server; every part can be broken."""

    def __init__(self):
        self.states: dict[str, str] = {}
        self.results: dict[str, str] = {}
        self.deferred = 0
        self.queue_error = ""
        self.no_systemd = False
        self.hang = ""
        self.mail_code = 0
        self.mails: list[tuple[list[str], bytes]] = []

    def __call__(self, argv, input=None, **_kw):  # noqa: A002 — mirrors subprocess.run
        code, out, err = 0, "", ""
        if self.hang and self.hang in " ".join(argv):
            raise subprocess.TimeoutExpired(argv, 60)
        if argv[0].endswith("sendmail"):
            self.mails.append((list(argv), input))
            return subprocess.CompletedProcess(argv, self.mail_code, b"", b"claude-no")
        if "is-active" in argv:
            out = "\n".join(self.states.get(u, "active") for u in argv[2:])
        elif "show" in argv and self.no_systemd:
            code = 1
        elif "show" in argv:
            out = "\n\n".join(
                f"Id={u}\nResult={self.results.get(u.removesuffix('.service'), 'success')}\n"
                f"ExecMainExitTimestamp=@{int(NOW.timestamp()) - 3600}" for u in argv if u.endswith(".service"))
        elif argv[0].endswith("postqueue"):
            code, err = (1, self.queue_error) if self.queue_error else (0, "")
            out = "".join(json.dumps({"queue_name": "deferred", "queue_id": f"4ABCDEF{i:03d}",
                                      "arrival_time": 1766200000, "message_size": 1, "sender": "a@example.org",
                                      "recipients": []}) + "\n" for i in range(self.deferred))
        return subprocess.CompletedProcess(argv, code, out, err)

    def mail(self, i=-1):
        return message_from_bytes(self.mails[i][1], policy=policy.default)

    def text(self, i=-1):
        return self.mail(i).get_body(("plain",)).get_content()


@pytest.fixture()
def host(monkeypatch):
    monkeypatch.setattr(system.os.path, "exists", lambda _p: True)
    monkeypatch.setattr(sa_rules, "read_state", dict)
    return Host()


@pytest.fixture()
def s(session, tmp_path):
    s = SettingsService(session)
    s.set("notify.admin_address", ADMIN, "test")
    s.set("rules.timezone", "Europe/Moscow", "test")
    session.merge(AdSyncState(id=1, last_ok_at=NOW - timedelta(minutes=5), last_attempt_at=NOW))
    session.commit()
    admin_mail.note_backup(str(tmp_path), True, NOW - timedelta(hours=3))
    s.data_dir = str(tmp_path)
    return s


def disks(_paths):
    return [("/", 50, 10 << 30)]


def daily(s, host, tmp_path, now=NOW):
    return admin_mail.daily(s.session, str(tmp_path), host, "/x/sendmail", now, disks)


def problems(s, host, d=disks):
    return admin_mail.build(s.session, s.data_dir, host, NOW, d).problems


def add(session, gw_id, at, status="delivered"):
    session.add(Message(gw_id=gw_id, received_at=at, port=25, direction="in", env_from="a@example.org", size=1048576,
                        recipients=[Recipient(address="u@example.local", status=status)]))


def test_the_report_of_a_healthy_server(s, session, host, tmp_path):
    midnight = datetime(2026, 12, 20, 21, 0, tzinfo=UTC)  # 21 December, 00:00 in Moscow
    for i, at in enumerate((midnight - timedelta(seconds=1), midnight, midnight + timedelta(hours=23, minutes=59),
                            midnight + timedelta(days=1))):
        add(session, f"gw-{i}", at, "blocked" if i == 1 else "delivered")
    session.flush()
    session.add(QuarantineItem(gw_id="gw-1", recipient="u@example.local", kind="virus", path="x", state="held",
                               created_at=NOW, expires_at=NOW))
    session.add(Reject(at=midnight, service="in", client_ip="192.0.2.1", code="550 5.1.1",
                       reason="x", sender="", recipient="u@example.local"))
    session.commit()
    assert daily(s, host, tmp_path) == "sent for 2026-12-21, problems 0"
    argv, _raw = host.mails[0]
    assert argv == ["/x/sendmail", "-G", "-i", "-f", "", "--", ADMIN]
    m = host.mail()
    assert m["To"] == ADMIN and m["Auto-Submitted"] == "auto-generated"
    assert "Daily report for 21.12.2026" in m["Subject"] and "attention" not in m["Subject"]
    text = re.sub(" +", " ", host.text())
    for line in ("Inbound 2", "Outbound 0", "Megabytes 2.0", "Refused on receipt 1", "Blocked (recipients) 1",
                 "Viruses 1", "Messages 0", "Disk / 50%, 10.0 GB free",
                 "Last successful backup 22.12.2026 04:05"):
        assert f" {line}\n" in text, line
    assert "Needs attention" not in text
    assert "<b>50%, 10.0 GB free</b>" in m.get_body(("html",)).get_content()


def test_what_needs_attention_comes_first(s, host, tmp_path):
    host.states["postfix"] = "failed"
    host.results["mkmg-freshclam"] = "exit-code"
    host.deferred = 101
    assert daily(s, host, tmp_path) == "sent for 2026-12-21, problems 3"
    assert host.mail()["Subject"].endswith("Needs attention: 3")
    text = host.text()
    assert text.startswith("Needs attention:\n  ! Service postfix: failed\n")
    assert "The last run of mkmg-freshclam failed (22.12.2026 06:05)" in text
    assert "Deferred messages: 101, the limit is 100" in text


def test_the_limits(s, host):
    host.deferred = 100
    assert problems(s, host, lambda _p: [("/", 89, 1)]) == []
    assert problems(s, host, lambda _p: [("/", 90, 1)]) == ["Disk / is 90% full"]
    s.set("notify.disk_percent", 95, "test")
    assert problems(s, host, lambda _p: [("/", 90, 1)]) == []
    host.deferred = 101
    assert len(problems(s, host)) == 1
    s.set("queue.alert_deferred", 0, "test")  # no warning wanted
    assert problems(s, host) == []


def test_the_queue_that_cannot_be_read(s, host, tmp_path):
    host.queue_error = "claude-<b>broken"
    assert problems(s, host) == ["The mail queue cannot be read: claude-<b>broken"]
    daily(s, host, tmp_path)
    assert re.search(r"Messages +—", host.text())
    assert "<li>The mail queue cannot be read: claude-&lt;b&gt;broken</li>" in (
        host.mail().get_body(("html",)).get_content())


def test_spam_rules_that_are_not_updated(s, host, monkeypatch):
    monkeypatch.setattr(sa_rules, "read_state", lambda: {"stock": {"error": "x1"}, "kam": {"error": "x2"}})
    s.set("kam.mode", "off", "test")
    assert problems(s, host) == ["SpamAssassin rules are not updated: x1"]
    s.set("kam.mode", "shadow", "test")
    assert problems(s, host)[1:] == ["KAM rules are not updated: x2"]


def test_the_list_of_mailboxes(s, session, host):
    assert problems(s, host) == []  # no rule needs the list
    ad_rule(session)
    st = session.get(AdSyncState, 1)
    st.last_error = "claude-bind"
    session.commit()
    assert problems(s, host) == ["The last download from Active Directory failed: claude-bind"]
    st.last_ok_at = NOW - timedelta(hours=s.get("ad.max_list_age_hours"), minutes=1)
    session.commit()
    assert len(problems(s, host)) == 1 and "out of date" in problems(s, host)[0]
    st.last_ok_at = None
    session.commit()
    assert "out of date: —" in problems(s, host)[0]
    session.scalars(select(Rule)).one().enabled = False
    session.commit()
    assert problems(s, host) == []


def test_once_a_day_from_the_chosen_hour(s, host, tmp_path):
    s.set("notify.report_hour", 9, "test")
    assert daily(s, host, tmp_path) == "not yet"
    assert daily(s, host, tmp_path, NOW + timedelta(hours=2)).startswith("sent")
    assert daily(s, host, tmp_path, NOW + timedelta(hours=3)) == "already sent today"
    assert daily(s, host, tmp_path, NOW + timedelta(hours=25)) == "not yet"
    assert daily(s, host, tmp_path, NOW + timedelta(hours=26)).startswith("sent")
    assert len(host.mails) == 2


def test_a_report_that_was_not_sent_is_tried_again(s, host, tmp_path):
    host.mail_code = 75
    with pytest.raises(admin_mail.NotSent, match="75: claude-no"):
        daily(s, host, tmp_path)
    host.mail_code = 0
    assert daily(s, host, tmp_path, NOW + timedelta(hours=1)).startswith("sent")


def test_a_late_report_is_tried_after_midnight_for_its_own_day(s, host, tmp_path):
    s.set("notify.report_hour", 23, "test")
    evening = NOW.replace(hour=20)  # 23:05 in Moscow
    assert daily(s, host, tmp_path, evening - timedelta(days=1)).startswith("sent for 2026-12-20")
    host.mail_code = 75
    with pytest.raises(admin_mail.NotSent):
        daily(s, host, tmp_path, evening)
    host.mail_code = 0
    assert daily(s, host, tmp_path, evening + timedelta(hours=1)).startswith("sent for 2026-12-21")
    assert "Daily report for 21.12.2026" in host.mail()["Subject"]
    assert daily(s, host, tmp_path, evening + timedelta(hours=2)) == "not yet"
    assert daily(s, host, tmp_path, evening + timedelta(days=1)).startswith("sent for 2026-12-22")
    # long off: nothing before the chosen hour
    assert daily(s, host, tmp_path, evening + timedelta(days=5, hours=1)) == "not yet"


def test_nothing_is_sent_when_the_day_cannot_be_kept(s, host, tmp_path, monkeypatch):
    def full(*_a, **_k):
        raise OSError("claude-disk-full")

    monkeypatch.setattr(admin_mail.Path, "write_text", full)
    with pytest.raises(OSError, match="claude-disk-full"):
        daily(s, host, tmp_path)
    assert not host.mails  # else a mail every hour


def test_a_part_that_breaks_does_not_take_the_report_with_it(s, host, tmp_path, monkeypatch):
    host.hang = "postqueue"
    assert "timed out" in problems(s, host)[0]
    host.hang = "is-active"
    assert "Service postfix: unknown" in problems(s, host)
    host.hang = "systemctl show"
    assert problems(s, host) == [f"The state of {j} cannot be read" for j in admin_mail.JOBS]
    host.hang, host.no_systemd = "", True
    assert problems(s, host) == [f"The state of {j} cannot be read" for j in admin_mail.JOBS]
    host.no_systemd = False

    def broken(*_a):
        raise ValueError("x")

    monkeypatch.setattr("gw.web.stats.totals", broken)
    assert daily(s, host, tmp_path).endswith("problems 1")
    text = host.text()
    assert "Not checked: Mail of the day (ValueError)" in text and "Messages" in text and "Server" in text


def test_the_backup_that_did_not_run(s, host, tmp_path):
    data = str(tmp_path)
    admin_mail.note_backup(data, False, NOW - timedelta(hours=1))
    assert problems(s, host) == ["The last backup failed (22.12.2026 06:05)"]
    admin_mail.note_backup(data, True, NOW - timedelta(hours=26))
    assert problems(s, host) == ["The last backup failed (22.12.2026 06:05)"]
    admin_mail.note_backup(data, True, NOW - timedelta(hours=26, minutes=1))
    assert problems(s, host) == ["No successful backup for more than a day, the last one: 21.12.2026 05:04"]
    admin_mail.note_backup(data, True, NOW + timedelta(days=400))  # the clock was wrong once
    assert problems(s, host)[0].startswith("No successful backup for more than a day")
    (tmp_path / admin_mail.BACKUP_FILE).write_text("[]")
    assert problems(s, host)[0].endswith("the last one: —")
    s.set("backup.schedule", "off", "test")
    assert problems(s, host) == []


def test_a_disk_that_cannot_be_read(s, host, monkeypatch, tmp_path):
    assert problems(s, host, lambda _p: [("/mnt/claude", -1, 0)]) == ["Disk /mnt/claude cannot be read"]
    assert admin_mail._disks((str(tmp_path / "none"),)) == []

    def denied(_p):
        raise PermissionError

    monkeypatch.setattr(admin_mail.shutil, "disk_usage", denied)
    assert admin_mail._disks((str(tmp_path),)) == [(str(tmp_path), -1, 0)]


def test_the_result_of_a_backup_is_kept_without_the_database(monkeypatch, tmp_path):
    import io

    from gw import cli_report

    def down(_cfg):
        raise RuntimeError("claude-db-down")

    monkeypatch.setattr(cli_report, "_session", down)
    monkeypatch.setattr("sys.stdin", io.StringIO("x"))
    with pytest.raises(RuntimeError):
        cli_report.cmd_backup(argparse.Namespace(data_dir=str(tmp_path)), argparse.Namespace(result="error"))
    assert admin_mail.read_backup(str(tmp_path))[1] is not None


def test_not_wanted_or_nowhere_to_send(s, host, tmp_path):
    s.set("notify.daily_report", "off", "test")
    assert daily(s, host, tmp_path) == "off"
    s.set("notify.daily_report", "on", "test")
    s.set("notify.admin_address", "", "test")
    assert daily(s, host, tmp_path) == "no administrator address"
    s.set("notify.backup", "always", "test")
    assert admin_mail.backup_result(s.session, False, "x", host) == "no administrator address"
    assert not host.mails


@pytest.mark.parametrize(("mode", "ok", "sent"), [
    ("always", True, 1), ("always", False, 1), ("error", True, 0), ("error", False, 1), ("never", False, 0)])
def test_mail_about_a_backup(s, host, mode, ok, sent):
    s.set("notify.backup", mode, "test")
    admin_mail.backup_result(s.session, ok, "claude <b>disk</b> full", host)
    assert len(host.mails) == sent
    if sent:
        assert ("Backup completed" if ok else "Backup FAILED") in host.mail()["Subject"]
        assert "claude <b>disk</b> full" in host.text()
        assert "&lt;b&gt;disk" in host.mail().get_body(("html",)).get_content()


def test_sender_and_language(s, host):
    s.set("notify.backup", "always", "test")
    s.set("quarantine.report_from", "q@example.local", "test")
    admin_mail.backup_result(s.session, True, "x", host)
    assert host.mail()["From"] == "q@example.local"
    s.set("notify.mail_from", "gw@example.local", "test")
    s.set("notify.language", "ru", "test")
    admin_mail.backup_result(s.session, True, "x", host)
    assert host.mail()["From"] == "gw@example.local" and "Резервная копия создана" in host.mail()["Subject"]


def test_text_from_outside_cannot_add_a_header(s, host):
    s.set("notify.backup", "always", "test")
    admin_mail.send(admin_mail.compose(s, "a\r\nBcc: x@example.org", [], [], "\ud800"), host)
    assert host.mail()["Bcc"] is None


def test_the_root_job_tells_the_administrator_and_keeps_its_own_result(monkeypatch, capsys, tmp_path):
    from gw import backup_root

    calls = []

    def run(argv, input=None, **_kw):  # noqa: A002
        calls.append((argv[-1], input))
        raise OSError("claude-runuser")

    def broken(*_a):
        raise RuntimeError("claude-disk-full")

    path = tmp_path / "p"
    path.write_bytes(b"x")
    cfg = argparse.Namespace(data_dir=str(tmp_path), ad_secret_file="")
    monkeypatch.setattr("gw.cli_mail._is_root", lambda: True)
    monkeypatch.setattr(cli_ops.subprocess, "run", run)
    args = argparse.Namespace(dir="x", keep_days=1, scheduled=False)
    monkeypatch.setattr(backup_root.Backups, "make", broken)
    assert cli_ops.cmd_backup_run(cfg, args) == 1
    assert calls == [("error", b"claude-disk-full")]
    monkeypatch.setattr(backup_root.Backups, "make", lambda *_a: (path, []))
    assert cli_ops.cmd_backup_run(cfg, args) == 0  # the mail failed, the backup did not
    assert calls[1][0] == "ok" and "backup OK" in capsys.readouterr().out
    monkeypatch.setattr(backup_root.Service, "setting", broken)  # the database is down
    assert cli_ops.cmd_backup_run(cfg, argparse.Namespace(dir=None, keep_days=None, scheduled=True)) == 1
    assert calls[2][0] == "error"


@pytest.fixture()
def client(engine, session, vault, tmp_path):
    add_users(session)
    c, host = make_client(engine, vault, tmp_path)
    c.host = host
    return c


def test_the_button(client, session):
    def press():
        token = re.search(r'name="csrf" value="([^"]+)"', client.get("/config?tab=options").text).group(1)
        return client.post("/config/report/send", data={"csrf": token}, follow_redirects=False)

    login(client, "claude-admin")
    assert "Send the daily report now" in client.get("/config?tab=options").text
    r = press()
    assert r.status_code == 400 and "Set the administrator address first." in r.text
    SettingsService(session).set("notify.admin_address", ADMIN, "test")
    SettingsService(session).set("notify.daily_report", "off", "test")  # by hand it goes all the same
    r = press()
    assert r.status_code == 303 and r.headers["location"].endswith("ok=report")
    assert client.host.sent[0][0][-1] == ADMIN
    assert session.query(Audit).filter_by(action="report.send").one().object == ADMIN
    login(client, "claude-audit")
    assert "Send the daily report now" not in client.get("/config?tab=options").text
    assert press().status_code == 403
    assert len(client.host.sent) == 1


def test_the_button_says_why_the_mail_was_not_taken(engine, session, vault, tmp_path):
    add_users(session)
    SettingsService(session).set("notify.admin_address", ADMIN, "test")
    c, _host = make_client(engine, vault, tmp_path,
                           sendmail_run=lambda a, **_k: subprocess.CompletedProcess(a, 75, b"", b"<claude>"))
    login(c, "claude-admin")
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/config?tab=options").text).group(1)
    r = c.post("/config/report/send", data={"csrf": token})
    assert r.status_code == 400 and "sendmail exit 75: &lt;claude&gt;" in r.text
    assert not session.query(Audit).filter_by(action="report.send").count()
