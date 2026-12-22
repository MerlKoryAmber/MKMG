"""Stage 8 (ADR-0016): MIME limits, the filter watchdog, Postfix limits, backup, metrics, secret files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from gw import backup, metrics
from gw.db.models import Message
from gw.mail import checks, postfix, scanners
from gw.mail import filter as mfilter
from gw.settings import SettingsService
from rules_support import env


def _nested(depth: int) -> bytes:
    head = b"Subject: claude nested\nMIME-Version: 1.0\n"
    body = b"hello\n"
    msg = b"Content-Type: text/plain\n\n" + body
    for i in range(depth):
        b = f"b{i}".encode()
        msg = (
            b"Content-Type: multipart/mixed; boundary="
            + b
            + b"\n\n--"
            + b
            + b"\n"
            + msg
            + b"\n--"
            + b
            + b"--\n"
        )
    return head + msg


def _parts(n: int) -> bytes:
    parts = b"".join(b"--B\nContent-Type: text/plain\n\npart\n" for _ in range(n))
    return (
        b"Subject: s\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n" + parts + b"--B--\n"
    )


def test_mime_limits_mark_scanner_bombs_broken():
    assert scanners.mime(_nested(5), max_depth=20).result == "ok"
    deep = scanners.mime(_nested(25), max_depth=20)
    assert deep.result == "broken" and deep.detail.startswith("TooDeep")
    assert scanners.mime(_parts(40), max_parts=50).result == "ok"
    many = scanners.mime(_parts(60), max_parts=50)
    assert many.result == "broken" and many.detail.startswith("TooManyParts")


def test_mime_limits_come_from_settings(session):
    s = SettingsService(session)
    s.set("mime.max_parts", 20, "test")
    s.set("mime.max_depth", 4, "test")
    cfg = checks.CheckConfig.load(session)
    assert (cfg.mime_max_parts, cfg.mime_max_depth) == (20, 4)
    assert (
        checks.run_checks(
            _parts(30),
            "in",
            None,
            cfg,
            checks.Services(
                clamav=lambda r, t: scanners.Result("antivirus", "clean"),
                spamassassin=lambda r, t, m: scanners.Result("spam", "scored", 0.0),
            ),
        )[0].result
        == "broken"
    )


def test_hung_run_defers_and_never_loses_the_message(starter, factory, monkeypatch, vault):
    def hang(raw, timeout):
        raise mfilter.FilterTimeout("filter time limit reached")  # what SIGALRM raises in the real run

    sm_calls = []
    monkeypatch.setattr(mfilter.subprocess, "run", lambda *a, **k: sm_calls.append(a))
    lines = []
    rc = mfilter.run(
        factory,
        env("u@example.local"),
        b"Subject: claude hung\n\nhi\n",
        emit=lines.append,
        services=checks.Services(clamav=hang, spamassassin=lambda r, t, m: None),
        vault=lambda: vault,
    )
    assert rc == mfilter.EX_TEMPFAIL and not sm_calls
    assert "FilterTimeout" in lines[-1]
    with factory() as s:
        assert s.scalars(select(Message.outcome)).one() == "deferred"


@pytest.mark.skipif(not hasattr(__import__("signal"), "SIGALRM"), reason="SIGALRM is POSIX only")
def test_watchdog_alarm_interrupts_a_hung_scanner(starter, factory, monkeypatch, vault):
    import time

    def slow(raw, timeout):
        time.sleep(5)

    monkeypatch.setattr(mfilter.subprocess, "run", lambda *a, **k: None)
    rc = mfilter.run(
        factory,
        env("u@example.local"),
        b"Subject: s\n\nhi\n",
        emit=lambda _: None,
        services=checks.Services(clamav=slow, spamassassin=lambda r, t, m: None),
        vault=lambda: vault,
        limit=1,
    )
    assert rc == mfilter.EX_TEMPFAIL


def test_postfix_gets_the_time_limit_and_process_count(session):
    s = SettingsService(session)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("filter.time_limit_seconds", 200, "test")
    s.set("filter.processes", 7, "test")
    files = postfix.render(postfix.MailSettings.from_service(s), "gw.example.local")
    assert (
        "mkmg-in_time_limit = 380s" in files["main.cf"] and "mkmg-out_time_limit = 380s" in files["main.cf"]
    )
    filters = [
        line for line in files["master.cf"].splitlines() if line.startswith(("mkmg-in ", "mkmg-out ")) and "pipe" in line
    ]
    assert len(filters) == 2 and all(line.split()[6] == "7" for line in filters)


# --- backup ---------------------------------------------------------------------------------------------------
class FakePg:
    def __init__(self, fail_dump=False, list_out=b"; TABLE DATA public messages\n"):
        self.fail_dump, self.list_out, self.calls = fail_dump, list_out, []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if "pg_dump" in cmd:
            if self.fail_dump:
                return subprocess.CompletedProcess(cmd, 1, stderr=b"connection refused")
            kw["stdout"].write(b"PGDMP-claude")
            return subprocess.CompletedProcess(cmd, 0, stderr=b"")
        return subprocess.CompletedProcess(cmd, 0, stdout=self.list_out)


@pytest.fixture()
def data(tmp_path):
    d = tmp_path / "data"
    (d / "quarantine").mkdir(parents=True)
    (d / "quarantine" / "a.enc").write_bytes(b"x" * 10)
    (d / "metrics").mkdir()
    (d / "metrics" / "mkmg.prom").write_text("skip me")
    e = tmp_path / "etc"
    e.mkdir()
    (e / "mail.key").write_bytes(b"k")
    return {"data.tar.gz": str(d), "etc.tar.gz": str(e)}


def test_backup_writes_checks_and_prunes(tmp_path, data):
    root = tmp_path / "bk"
    now = datetime(2026, 12, 20, 3, 30, tzinfo=UTC)
    old = root / "mkmg-20261201-033000"
    old.mkdir(parents=True)
    keep = root / "mkmg-20261215-033000"
    keep.mkdir()
    (root / "notes").mkdir()  # not ours: never touched
    res = backup.run_backup(root, 14, FakePg(), now=now, sources=data)
    assert res.path.name == "mkmg-20261220-033000" and res.removed == ["mkmg-20261201-033000"]
    assert keep.exists() and (root / "notes").exists() and not old.exists()
    manifest = json.loads((res.path / "MANIFEST.json").read_text())
    assert manifest["files"]["data.tar.gz"]["entries"] == 1  # metrics skipped
    assert manifest["files"]["etc.tar.gz"]["entries"] == 1
    backup.check(res.path, FakePg())
    (res.path / "etc.tar.gz").write_bytes(b"tampered")
    with pytest.raises(RuntimeError, match="sha256"):
        backup.check(res.path, FakePg())


def test_failed_backup_keeps_the_old_ones_and_leaves_no_partial(tmp_path, data):
    root = tmp_path / "bk"
    old = root / "mkmg-20261101-033000"
    old.mkdir(parents=True)
    now = datetime(2026, 12, 20, tzinfo=UTC)
    with pytest.raises(RuntimeError, match="pg_dump"):
        backup.run_backup(root, 1, FakePg(fail_dump=True), now=now, sources=data)
    assert old.exists() and [p.name for p in root.iterdir()] == [old.name]
    with pytest.raises(RuntimeError, match="table data"):
        backup.run_backup(root, 1, FakePg(list_out=b""), now=now, sources=data)
    assert old.exists() and [p.name for p in root.iterdir()] == [old.name]


# --- metrics --------------------------------------------------------------------------------------------------
def _postqueue(items):
    out = b"".join(json.dumps(i).encode() + b"\n" for i in items)
    return lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=out)


def test_metrics_counts_queue_and_alerts(session):
    now = datetime.now(UTC).timestamp()
    items = [{"queue_name": "deferred", "arrival_time": now - 600}] * 3 + [
        {"queue_name": "active", "arrival_time": now}
    ]
    session.add(Message(gw_id="gw-claude-m1", port=25, direction="in", size=1, outcome="delivered"))
    session.commit()
    text = metrics.collect(session, alert_deferred=2, run=_postqueue(items))
    assert 'mkmg_postfix_queue_messages{queue="deferred"} 3' in text
    assert 'mkmg_postfix_queue_messages{queue="active"} 1' in text
    lines = text.splitlines()
    assert "mkmg_queue_alert 1" in lines and "mkmg_postfix_queue_up 1" in lines
    assert 'mkmg_messages_last_hour{direction="in",outcome="delivered"} 1' in text
    age = int(
        next(line for line in text.splitlines() if line.startswith("mkmg_postfix_deferred_oldest")).split()[1]
    )
    assert 590 <= age <= 700
    assert "mkmg_queue_alert 0" in metrics.collect(session, alert_deferred=0, run=_postqueue(items)).splitlines()


def test_metrics_survive_postqueue_failure(session, tmp_path):
    text = metrics.collect(
        session, 100, run=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout=b"")
    )
    assert "mkmg_postfix_queue_up 0" in text.splitlines()
    path = tmp_path / "m" / "mkmg.prom"
    metrics.write(text, path)
    assert path.read_text() == text and not path.with_suffix(".prom.new").exists()


# --- secrets --------------------------------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="owners and modes are POSIX")
def test_doctor_reports_loose_modes(tmp_path):
    import grp
    import pwd

    from gw import doctor

    me, group = pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name
    key = tmp_path / "x.key"
    key.write_text("k")
    os.chmod(key, 0o640)
    rule = doctor.Rule(str(key), me, group, 0o640)
    assert doctor.check((rule,), ()) == []
    os.chmod(key, 0o644)
    assert doctor.check((rule,), ()) == [f"{key}: mode 644, at most 640"]
    assert (
        doctor.check((doctor.Rule(str(tmp_path / "*.key"), "root", group, 0o640),), ())[0].endswith(
            f"expected root:{group}"
        )
        or me == "root"
    )


def test_old_backup_names_only(tmp_path):
    root = tmp_path
    (root / "mkmg-2026").mkdir()
    (root / "mkmg-20200101-000000").mkdir()
    removed = backup.prune(root, 1, datetime(2026, 12, 20, tzinfo=UTC) + timedelta(0), Path("/none"))
    assert removed == ["mkmg-20200101-000000"] and (root / "mkmg-2026").exists()


def test_dashboard_warns_on_deferred_queue(engine, starter, vault, tmp_path, monkeypatch):
    import console_support
    from console_support import add_users, login, make_client

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    page = client.get("/dashboard").text
    assert "Слишком много отложенных писем" not in page and "отложено: 1" in page  # default threshold 100
    SettingsService(starter).set("queue.alert_deferred", 0, "test")
    assert "Слишком много отложенных писем" not in client.get("/dashboard").text  # 0: no warning
    SettingsService(starter).set("queue.alert_deferred", 1, "test")
    assert "Слишком много отложенных писем" not in client.get("/dashboard").text  # 1 is not more than 1
    two = console_support.QUEUE_JSON + console_support.QUEUE_JSON.replace("4ABCDEF123", "5ABCDEF124")
    monkeypatch.setattr(console_support, "QUEUE_JSON", two)
    page = client.get("/dashboard").text
    assert "Слишком много отложенных писем" in page and "отложено: 2" in page


def test_parser_recursion_is_broken_mime_not_a_retry_loop(monkeypatch):
    def deep(*_a, **_k):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(scanners.email, "message_from_bytes", deep)
    r = scanners.mime(b"Subject: s\n\nx\n")
    assert r.result == "broken" and r.detail.startswith("TooDeep")


def test_missing_source_fails_backup_and_keeps_old(tmp_path, data):
    root = tmp_path / "bk"
    old = root / "mkmg-20201101-033000"
    old.mkdir(parents=True)
    gone = {**data, "data.tar.gz": str(tmp_path / "no-such-folder")}
    with pytest.raises(RuntimeError, match="missing"):
        backup.run_backup(root, 1, FakePg(), now=datetime(2026, 12, 20, tzinfo=UTC), sources=gone)
    assert [p.name for p in root.iterdir()] == [old.name]


def test_alarm_inside_a_hand_over_waits_until_it_is_recorded():
    from gw.mail import watchdog

    watchdog.reset()
    done = []
    with pytest.raises(watchdog.FilterTimeout), watchdog.critical():
        watchdog.on_alarm(14, None)  # the alarm fires while sendmail runs
        done.append("sent")
        done.append("recorded")
    assert done == ["sent", "recorded"]
    with pytest.raises(watchdog.FilterTimeout):
        watchdog.on_alarm(14, None)  # outside a hand-over it stops the run at once
    watchdog.reset()


@pytest.mark.parametrize("where", ["defer record", "defer line", "success line"])
def test_alarm_near_the_end_never_leaves_the_run(where, starter, factory, monkeypatch, vault):
    """Any exit code Postfix does not know is a bounce: the sender would get the message back."""
    monkeypatch.setattr(mfilter.subprocess, "run",
                        lambda *a, **k: type("R", (), {"returncode": 0, "stderr": b""})())

    def ring(*_a, **_k):
        raise mfilter.FilterTimeout("filter time limit reached")

    def down(raw, timeout):
        raise scanners.CheckUnavailable("clamd down")

    if where == "defer record":
        monkeypatch.setattr(mfilter, "set_outcome", ring)
    rc = mfilter.run(
        factory, env("u@example.local"), b"Subject: claude alarm\n\nhi\n",
        emit=(lambda _: None) if where == "defer record" else ring,
        services=checks.Services(clamav=(lambda r, t: scanners.Result("antivirus", "clean"))
                                 if where == "success line" else down,
                                 spamassassin=lambda r, t, m: scanners.Result("spam", "scored", 0.0)),
        vault=lambda: vault)
    assert rc == (mfilter.EX_OK if where == "success line" else mfilter.EX_TEMPFAIL)


CLEAN = checks.Services(clamav=lambda r, t: scanners.Result("antivirus", "clean"),
                        spamassassin=lambda r, t, m: scanners.Result("spam", "scored", 0.0))


def _deliver(factory, monkeypatch, vault, **kw):
    sent = []

    def sendmail(*a, **k):
        sent.append(a)
        return type("R", (), {"returncode": 0, "stderr": b""})()

    monkeypatch.setattr(mfilter.subprocess, "run", sendmail)
    rc = mfilter.run(
        factory, env("u@example.local"), b"Subject: claude exit\n\nhi\n",
        services=CLEAN, vault=lambda: vault, **{"emit": lambda _: None, **kw})
    return rc, len(sent)


class Copies:
    """A sendmail that counts copies per address; ``fail`` makes the next hand-over fail."""

    def __init__(self, monkeypatch):
        self.got, self.fail, self.before = {}, False, None
        monkeypatch.setattr(mfilter.subprocess, "run", self)

    def __call__(self, cmd, **_):
        hook, self.before = self.before, None
        if hook:
            hook()
        if self.fail:
            return type("R", (), {"returncode": 75, "stderr": b"claude"})()
        for a in cmd[cmd.index("--") + 1:]:
            self.got[a] = self.got.get(a, 0) + 1
        return type("R", (), {"returncode": 0, "stderr": b""})()


PART_A = tuple(f"a{i}@example.local" for i in range(100))
PART_B = tuple(f"b{i}@example.local" for i in range(50))


def _part(factory, rcpts, raw=b"Subject: claude many\n\nhi\n", **kw):
    e = {"direction": "in", "queue_id": "ABC123DEF", "client_ip": "192.0.2.7", "sender": "a@example.org", **kw}
    return mfilter.run(factory, mfilter.Envelope(recipients=rcpts, **e), raw, emit=lambda _: None,
                       services=CLEAN)


def test_parts_of_one_message_each_reach_their_recipients(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, PART_A) == 75
    out.fail = False
    assert _part(factory, PART_B) == 0 and _part(factory, PART_A) == 0
    assert out.got == dict.fromkeys(PART_A + PART_B, 1)


def test_parts_of_one_message_at_the_same_time(factory, monkeypatch):
    out = Copies(monkeypatch)
    codes = []
    out.before = lambda: codes.append(_part(factory, PART_B))  # part B runs while part A is in sendmail
    codes.append(_part(factory, PART_A))
    assert codes == [0, 0] and out.got == dict.fromkeys(PART_A + PART_B, 1)


def test_another_split_on_the_retry_sends_no_second_copy(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, PART_A) == 75
    with factory() as s:  # half of part A was finished before the failure
        for r in s.scalars(select(Message)).one().recipients[:50]:
            r.status = "delivered"
            out.got[r.address] = 1
        s.commit()
    out.fail = False
    assert _part(factory, PART_A + PART_B) == 0
    assert out.got == dict.fromkeys(PART_A + PART_B, 1)


@pytest.mark.parametrize("other", [{"sender": "other@example.org"}, {"direction": "out"},
                                   {"raw": b"Subject: another message\n\nlonger body\n"}])
def test_a_reused_queue_id_is_not_taken_for_a_retry(factory, monkeypatch, other):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, PART_B) == 75
    with factory() as s:  # finished for everybody, only the message row was left open
        for r in s.scalars(select(Message)).one().recipients:
            r.status = "delivered"
        s.commit()
    out.fail = False
    assert _part(factory, PART_B, **other) == 0
    assert out.got == dict.fromkeys(PART_B, 1)


@pytest.mark.parametrize(("lifetime", "age", "copies"), [(5, 6, 0), (30, 29, 0), (5, 8, 1)])
def test_a_late_retry_is_known_as_long_as_the_queue_keeps_it(factory, monkeypatch, lifetime, age, copies):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, PART_B) == 75
    with factory() as s:
        SettingsService(s).set("queue.lifetime_days", lifetime, "test")
        msg = s.scalars(select(Message)).one()
        msg.received_at -= timedelta(days=age)
        for r in msg.recipients:
            r.status = "delivered"
        s.commit()
    out.fail = False
    assert _part(factory, PART_B) == 0
    assert out.got == ({a: copies for a in PART_B} if copies else {})


def _close(factory, *addresses, status="delivered"):
    """These recipients were finished before the last attempt failed (its row is the newest one)."""
    with factory() as s:
        msg = s.scalars(select(Message).order_by(Message.received_at.desc())).first()
        for r in msg.recipients:
            if r.address in addresses:
                r.status = status
        s.commit()


A, B, C = "a@example.local", "b@example.local", "c@example.local"


@pytest.mark.parametrize("sender", ["a@example.org", ""])
def test_the_split_changes_there_and_back(factory, monkeypatch, sender):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, (A, B, C), sender=sender) == 75
    _close(factory, C)
    assert _part(factory, (A, B), sender=sender) == 75
    _close(factory, A, status="quarantined")
    out.fail = False
    assert _part(factory, (C, B, A, B), sender=sender) == 0  # any order, an address twice
    assert out.got == {B: 1}
    with factory() as s:
        assert len(s.scalars(select(Message)).all()) == 2
        first = s.scalars(select(Message).order_by(Message.received_at)).first()
        assert {r.address: r.status for r in first.recipients} == {A: "quarantined", B: "delivered", C: "delivered"}


def test_a_retry_in_smaller_parts(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, (A, B)) == 75
    out.fail = False
    assert _part(factory, (A,)) == 0 and _part(factory, (B,)) == 0
    assert out.got == {A: 1, B: 1}


def test_finished_recipients_of_every_earlier_split_count(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, (A,)) == 75
    _close(factory, A)
    assert _part(factory, (B,)) == 75
    _close(factory, B, status="blocked")
    out.fail = False
    assert _part(factory, (A, B, C, C)) == 0
    assert out.got == {C: 1}
    with factory() as s:
        last = s.scalars(select(Message).order_by(Message.received_at.desc())).first()
        assert sorted((r.address, r.status) for r in last.recipients) == [
            (A, "delivered"), (B, "blocked"), (C, "delivered")]


def test_a_killed_run_is_continued(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, (A, B)) == 75
    _close(factory, A)
    with factory() as s:
        s.scalars(select(Message)).one().outcome = "filtering"  # killed: nobody wrote the outcome
        s.commit()
    out.fail = False
    assert _part(factory, (A, B)) == 0 and out.got == {B: 1}


def test_a_like_message_in_another_queue_file_is_another_message(factory, monkeypatch):
    out = Copies(monkeypatch)
    out.fail = True
    assert _part(factory, (A,)) == 75
    _close(factory, A)
    out.fail = False
    assert _part(factory, (A,), queue_id="FED321CBA") == 0 and out.got == {A: 1}


def test_a_message_taken_over_smtp_is_one_filter_run(session):
    main = postfix.render(postfix.MailSettings.from_service(SettingsService(session)), "gw.example.local")["main.cf"]
    limits = {ln.split(" = ")[0]: ln.split(" = ")[1] for ln in main.splitlines() if "recipient_limit = " in ln}
    assert limits["smtpd_recipient_limit"] == limits["mkmg-in_destination_recipient_limit"] \
        == limits["mkmg-out_destination_recipient_limit"] == "1000"


def test_a_failing_journal_changes_nothing(starter, factory, monkeypatch, vault):
    def broken(_text):
        raise OSError("no syslog")

    assert _deliver(factory, monkeypatch, vault, emit=broken) == (mfilter.EX_OK, 1)
    with factory() as s:
        assert s.scalars(select(Message.outcome)).one() == "delivered"
    monkeypatch.setattr(mfilter.checks, "run_checks", broken)
    assert _deliver(factory, monkeypatch, vault, emit=broken) == (mfilter.EX_TEMPFAIL, 0)


class FakeSyslog(types.ModuleType):
    """As strict as the real one: no NUL, only text that can be UTF-8."""

    LOG_PID = LOG_MAIL = LOG_INFO = 0

    def __init__(self):
        super().__init__("syslog")
        self.lines = []

    def openlog(self, *_a):
        pass

    def syslog(self, *a):
        a[-1].encode("utf-8")
        if "\0" in a[-1]:
            raise ValueError("embedded null character")
        self.lines.append(a[-1])


@pytest.fixture()
def journal(monkeypatch):
    fake = FakeSyslog()
    monkeypatch.setitem(sys.modules, "syslog", fake)
    return fake


def test_journal_takes_any_address(journal):
    mfilter._syslog("from=<\udcffa\0b@example.org> почта")
    assert journal.lines == ["from=<\\udcffa\\0b@example.org> почта"]


def test_a_failure_after_the_outcome_is_recorded_is_no_retry(starter, factory, monkeypatch, vault):
    class Closing:
        def __init__(self):
            self.cm = factory()

        def __enter__(self):
            return self.cm.__enter__()

        def __exit__(self, *exc):
            self.cm.__exit__(*exc)
            raise OSError("connection lost on close")

    assert _deliver(Closing, monkeypatch, vault) == (mfilter.EX_OK, 1)


@pytest.mark.parametrize("argv", [
    ["filter"], ["filter", "--no-such"], ["filter", "--direction", "in", "--queue-id", "Q", "-f", "-a@example.org", "--", "u"],
    ["learn", "--no-such"], ["filter", "--help"],
])
def test_a_command_run_by_postfix_only_ever_defers(argv, capsys, journal):
    from gw import cli

    assert cli.main(argv) == 75 and journal.lines == [f"command={argv[0]} result=defer reason=bad arguments"]


def test_a_broken_bootstrap_file_defers(monkeypatch, capsys, journal):
    from gw import cli

    monkeypatch.setenv("MKMG_WEB_PORT", "claude-bad")
    args = ["filter", "--direction", "in", "--queue-id", "Q", "--sender=-a@example.org", "--", "u@example.local"]
    assert cli.main(args) == 75 and cli.main(["learn"]) == 75
    assert len(journal.lines) == 2 and all("MKMG_WEB_PORT must be an integer" in x for x in journal.lines)
    assert cli.build_parser().parse_args(args).sender == "-a@example.org"
    assert cli.main(["settings", "list"]) == 2  # other commands still say what is wrong


def test_every_pipe_keeps_the_message_when_the_command_fails(session):
    ms = postfix.MailSettings.from_service(SettingsService(session))
    master = postfix.render(ms, "gw.example.local")["master.cf"]
    services = [s for s in master.replace("\n  ", " ").splitlines() if " pipe " in s]
    assert sorted(s.split()[0] for s in services) == ["mkmg-in", "mkmg-learn", "mkmg-out"]
    assert all("-o soft_bounce=yes" in s for s in services)
    assert sum("--sender=${sender} -- ${recipient}" in s for s in services) == 2


def test_alarm_is_off_once_the_outcome_is_recorded(starter, factory, monkeypatch, vault):
    """Otherwise a delivered message could be reported as deferred and come again."""
    order = []
    monkeypatch.setattr(mfilter.subprocess, "run",
                        lambda *a, **k: type("R", (), {"returncode": 0, "stderr": b""})())
    monkeypatch.setattr(mfilter.watchdog, "disarm", lambda: order.append("off"))
    record = mfilter.set_outcome
    monkeypatch.setattr(mfilter, "set_outcome", lambda *a: (order.append("outcome"), record(*a)))
    rc = mfilter.run(
        factory, env("u@example.local"), b"Subject: claude alarm\n\nhi\n", emit=lambda _: order.append("log"),
        services=checks.Services(clamav=lambda r, t: scanners.Result("antivirus", "clean"),
                                 spamassassin=lambda r, t, m: scanners.Result("spam", "scored", 0.0)),
        vault=lambda: vault)
    assert rc == 0 and order[:3] == ["off", "outcome", "log"]
