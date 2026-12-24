"""Letters about the quarantine on a schedule (ADR-0040)."""

import argparse
import email
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from email import policy
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import sqlalchemy as sa

from console_support import add_users, csrf, login, make_client
from gw import cli_rules
from gw.db.models import Setting
from gw.db.models_rules import QuarantineItem
from gw.quarantine import links, report, schedule
from gw.quarantine import store as qstore
from gw.settings import SettingsService
from gw.settings.registry import SettingError
from gw.settings.validators import WEEK_DAYS

MSK = ZoneInfo("Europe/Moscow")
BASE = "https://gw.example.local"
PAGE = "/config/spam?tab=quarantine"
RAW = b"Subject: x\n\nbody\n"


def msk(day, hh, mm=0):
    """December 2026: the 21st is a Monday."""
    return datetime(2026, 12, day, hh, mm, tzinfo=MSK).astimezone(UTC)


class Sendmail:
    def __init__(self):
        self.sent, self.refuse = [], set()

    def __call__(self, argv, input=b"", **_k):  # noqa: A002 - as subprocess.run
        ok = argv[-1] not in self.refuse
        if ok:
            msg = email.message_from_bytes(input, policy=policy.default)
            parts = [msg.get_body((k,)).get_content() for k in ("plain", "html")]
            self.sent.append((argv[-1], "\n".join(parts)))
        return argparse.Namespace(returncode=0 if ok else 75)

    def to(self):
        return [rcpt for rcpt, _body in self.sent]


@pytest.fixture()
def post():
    return Sendmail()


def put(session, vault, at, n=1, rcpt="u@example.local", kind="spam", subject="Sale"):
    return qstore.put(session, vault, f"gw-{n}", RAW, [(rcpt, kind)], "news@shop.example", subject, 6.0,
                      now=at)[0].id


def configure(session, days="mon tue wed thu fri", times="09:00 13:00 17:00", changed=None, **more):
    s = SettingsService(session)
    values = {"mail.relay_domains": "example.local", "ad.recipient_check": "off",
              "quarantine.report_days": days, "quarantine.report_times": times,
              **{f"quarantine.{k}": v for k, v in more.items()}}
    for k, v in values.items():
        s.set(k, v, "test")
    for row in session.scalars(sa.select(Setting)):
        row.updated_at = changed or msk(1, 0)
    session.commit()


@pytest.fixture()
def tick(factory, vault, tmp_path, monkeypatch, post):
    """One run of the timer at a given moment, through the command itself."""
    from gw.db import models

    monkeypatch.setattr(cli_rules, "_session", lambda _cfg: factory())
    monkeypatch.setattr(cli_rules, "_vault", lambda _cfg: vault)
    real = report.send_reports
    monkeypatch.setattr(report, "send_reports", lambda s, key, **k: real(s, key, run=post, **k))
    cfg = argparse.Namespace(data_dir=str(tmp_path))

    def run(now):
        monkeypatch.setattr(models, "utcnow", lambda: now)
        before = len(post.sent)
        code = cli_rules.cmd_q_report(cfg, None)
        return code, post.to()[before:]
    return run


# --- the clock -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("now, expected", [
    (msk(21, 9), msk(21, 9)),            # to the second
    (msk(21, 8, 59), msk(18, 17)),       # Monday morning: Friday evening was the last one
    (msk(21, 12, 59), msk(21, 9)),
    (msk(21, 23), msk(21, 17)),
    (msk(20, 12), msk(18, 17)),          # Sunday
])
def test_the_last_time_of_the_schedule(now, expected):
    assert schedule.last_time(now, list(WEEK_DAYS[:5]), ["17:00", "09:00", "13:00"], MSK) == expected


def test_one_day_a_week_and_no_days():
    assert schedule.last_time(msk(21, 6), ["mon"], ["07:00"], MSK) == msk(14, 7)
    assert schedule.last_time(msk(21, 6), [], ["07:00"], MSK) is None


def test_the_day_is_that_of_the_time_zone_and_the_clock_change_loses_nothing():
    # 00:30 on Tuesday in Moscow is still Monday in UTC
    assert schedule.last_time(msk(22, 1), ["tue"], ["00:30"], MSK) == msk(22, 0, 30)
    berlin = ZoneInfo("Europe/Berlin")  # 28.03.2027: 02:30 does not exist
    got = schedule.last_time(datetime(2027, 3, 28, 6, tzinfo=UTC), ["sun"], ["02:30"], berlin)
    assert got == datetime(2027, 3, 28, 1, 30, tzinfo=UTC)


def test_a_time_that_comes_twice_in_autumn_is_one_time():
    berlin = ZoneInfo("Europe/Berlin")  # 31.10.2027: 02:30 is at 00:30 and at 01:30 UTC
    got = {schedule.last_time(datetime(2027, 10, 31, h, 45, tzinfo=UTC), ["sun"], ["02:30"], berlin)
           for h in (0, 1, 5)}
    assert got == {datetime(2027, 10, 31, 0, 30, tzinfo=UTC)}


# --- sending -------------------------------------------------------------------------------------------------
def test_letters_go_at_their_time_and_once(session, vault, tick, post):
    configure(session)
    put(session, vault, msk(21, 8), 1)
    assert tick(msk(21, 8, 55)) == (0, [])  # Friday 17:00 is past, the message is newer
    assert tick(msk(21, 9)) == (0, ["u@example.local"])
    put(session, vault, msk(21, 9, 2), 2)
    for minute in (5, 10, 55):
        assert tick(msk(21, 9, minute)) == (0, [])  # it waits for 13:00
    assert tick(msk(21, 13)) == (0, ["u@example.local"])
    assert tick(msk(21, 17)) == (0, [])  # nothing new, no letter
    assert "Sale" in post.sent[0][1]


def test_missed_times_give_one_letter(session, vault, tick):
    configure(session)
    for n, at in enumerate((msk(21, 8), msk(21, 10), msk(21, 14), msk(21, 18))):
        put(session, vault, at, n, subject=f"No{n}")
    assert tick(msk(21, 19)) == (0, ["u@example.local"])
    assert tick(msk(21, 19, 5)) == (0, [])
    assert tick(msk(22, 9)) == (0, ["u@example.local"])  # that of 18:00


def test_a_day_off_and_the_switch(session, vault, tick):
    configure(session)
    put(session, vault, msk(18, 18), 1)  # Friday after the last time
    assert tick(msk(19, 9)) == (0, []) and tick(msk(20, 13)) == (0, [])
    configure(session, daily_report="off")
    assert tick(msk(21, 9)) == (0, [])
    configure(session, daily_report="on", changed=msk(21, 10))
    assert tick(msk(21, 10, 5)) == (0, [])  # switched on after 09:00: from 13:00 on
    assert tick(msk(21, 13)) == (0, ["u@example.local"])


def test_a_refused_letter_is_tried_again_and_the_others_get_no_second(session, vault, tick, post):
    configure(session, report_content="unread")
    put(session, vault, msk(21, 8), 1, "a@example.local")
    put(session, vault, msk(21, 8), 2, "b@example.local")
    post.refuse = {"b@example.local"}
    assert tick(msk(21, 9)) == (1, ["a@example.local"])
    post.refuse = set()
    assert tick(msk(21, 9, 5)) == (0, ["b@example.local"])
    assert tick(msk(21, 9, 10)) == (0, [])
    assert tick(msk(21, 13)) == (0, ["a@example.local", "b@example.local"])


@pytest.mark.parametrize("mark", ["", "garbage", "2026-12-21T09:00:00", "2030-01-01T00:00:00+00:00"])
def test_a_damaged_mark_stops_nothing(session, vault, tick, tmp_path, mark):
    configure(session)
    (tmp_path / schedule.MARK).write_text(mark)
    put(session, vault, msk(21, 8), 1)
    assert tick(msk(21, 9)) == (0, ["u@example.local"])
    assert tick(msk(21, 9, 5)) == (0, [])


def test_a_database_that_takes_no_changes_sends_no_letters(session, vault, tick, factory):
    """Otherwise the same letter would go every five minutes."""
    configure(session)
    put(session, vault, msk(21, 8), 1)

    def refuse(_mapper, _conn, _item):
        raise OSError("read-only")

    sa.event.listen(QuarantineItem, "before_update", refuse)
    try:
        assert tick(msk(21, 9)) == (1, []) and tick(msk(21, 9, 5)) == (1, [])
    finally:
        sa.event.remove(QuarantineItem, "before_update", refuse)
    assert tick(msk(21, 9, 10)) == (0, ["u@example.local"])


def test_what_was_handled_during_the_run_is_not_named(session, factory, vault):
    configure(session)
    put(session, vault, msk(21, 8), 1, "a@example.local")
    b = put(session, vault, msk(21, 8), 2, "b@example.local")
    got = []

    def slow(argv, **_k):
        got.append(argv[-1])
        session.execute(sa.update(QuarantineItem).where(QuarantineItem.id == b).values(state="released"))
        return argparse.Namespace(returncode=0)

    assert report.send_reports(session, vault.key, run=slow, now=msk(21, 9)) == 1 and got == ["a@example.local"]


def test_a_change_from_a_wrong_clock_does_not_stop_the_letters(session, vault, tick):
    configure(session, changed=datetime(2030, 1, 1, tzinfo=UTC))
    put(session, vault, msk(21, 8), 1)
    assert tick(msk(21, 9)) == (0, ["u@example.local"])


# --- what is in the letter -----------------------------------------------------------------------------------
@pytest.mark.parametrize("content, again", [("new", []), ("unread", ["u@example.local"])])
def test_new_only_or_all_unread(session, vault, tick, content, again):
    configure(session, report_content=content)
    put(session, vault, msk(21, 8), 1)
    assert tick(msk(21, 9))[1] == ["u@example.local"]
    assert tick(msk(21, 13))[1] == again


@pytest.mark.parametrize("content", ["new", "unread"])
def test_spam_and_attachments_but_no_virus_in_one_letter(session, vault, tick, post, content):
    configure(session, report_content=content)
    put(session, vault, msk(21, 8), 1, subject="Sale")
    put(session, vault, msk(21, 8), 2, kind="attachment", subject="Invoice")
    put(session, vault, msk(21, 8), 3, kind="virus", subject="Trojan")
    assert tick(msk(21, 9)) == (0, ["u@example.local"])
    body = post.sent[0][1]
    assert "Sale" in body and "Invoice" in body and "Trojan" not in body
    assert body.count("held because of its attachment") == 2 and "score 6.0" in body  # text and HTML


@pytest.mark.parametrize("state", ["released", "deleted", "expired"])
def test_a_handled_message_is_not_named(session, vault, tick, state):
    configure(session, report_content="unread")
    item = put(session, vault, msk(21, 8), 1)
    session.get(QuarantineItem, item).state = state
    session.commit()
    assert tick(msk(21, 9)) == (0, [])


@pytest.mark.parametrize("content", ["new", "unread"])
def test_only_the_owner_makes_a_message_read(engine, session, factory, vault, tmp_path, post, content,
                                             monkeypatch):
    add_users(session)
    configure(session, report_content=content, public_url=BASE)
    item = put(session, vault, datetime.now(UTC) - timedelta(minutes=5), 1)

    def marks():
        with factory() as s:
            i = s.get(QuarantineItem, item)
            return i.seen_at is not None, i.owner_seen_at is not None

    admin, _host = make_client(engine, vault, tmp_path)
    login(admin, "claude-admin")
    assert admin.get(f"/quarantines/spam/{item}").status_code == 200
    assert marks() == (True, False)  # an administrator looked: its owner must still hear of it
    with factory() as s:
        assert report.send_reports(s, vault.key, run=post) == 1
    one = links.item_urls(SettingsService(session), vault.key, session.get(QuarantineItem, item))["release"]
    assert admin.get(one.removeprefix(BASE)).status_code == 200
    assert marks() == (True, False)  # a link that is only opened may be a scanner
    with factory() as s:  # as if it had never been reported
        s.get(QuarantineItem, item).reported_at = None
        s.commit()
    owner, _host = make_client(engine, vault, tmp_path)
    url = links.portal_url(SettingsService(session), vault.key, "u@example.local").removeprefix(BASE)
    owner.post(url, follow_redirects=False)
    assert owner.get("/portal/q").status_code == 200 and marks() == (True, False)  # the list is not reading
    with monkeypatch.context() as m:  # a file that cannot be read now: the owner has seen nothing
        m.setattr(qstore, "original", lambda *_a, **_k: 1 / 0)
        assert owner.get(f"/portal/q/{item}").status_code == 200 and marks() == (True, False)
    assert owner.get(f"/portal/q/{item}").status_code == 200 and marks() == (True, True)
    with factory() as s:
        assert report.send_reports(s, vault.key, run=post) == 0


# --- the settings --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("key, bad", [
    ("quarantine.report_days", ""), ("quarantine.report_days", "mon funday"),
    ("quarantine.report_times", ""), ("quarantine.report_times", "7:00"), ("quarantine.report_times", "24:00"),
    ("quarantine.report_times", "09:60"), ("quarantine.report_times", "٠٩:٠٠"),
    ("quarantine.report_times", " ".join(f"{h:02}:{m}" for h in range(13) for m in ("00", "30"))),
])
def test_a_schedule_that_never_fires_is_refused(session, key, bad):
    with pytest.raises(SettingError):
        SettingsService(session).set(key, bad, "test")


@pytest.fixture()
def client(engine, session, vault, tmp_path):
    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    return c


def save(client, key, values):
    return client.post(PAGE, data={"csrf": csrf(client, PAGE), "__key": key, f"{key}[]": values},
                       follow_redirects=False)


def stored(factory, key):
    with factory() as s:
        return SettingsService(s).get(key)


def test_the_schedule_is_set_in_the_console(client, factory):
    page = client.get(PAGE).text
    assert "Every day" in page and page.count('type="checkbox" name="quarantine.report_days[]"') == 7
    assert 'type="time" name="quarantine.report_times[]" value="07:00"' in page
    assert save(client, "quarantine.report_days", ["mon", "fri"]).status_code == 303
    assert save(client, "quarantine.report_times", ["09:00", "", "17:30"]).status_code == 303
    assert stored(factory, "quarantine.report_days") == "mon fri"
    assert stored(factory, "quarantine.report_times") == "09:00 17:30"
    assert "Mon, Fri" in client.get(PAGE).text


@pytest.mark.parametrize("key", ["quarantine.report_days", "quarantine.report_times"])
def test_an_empty_schedule_is_refused_with_the_window_open(client, factory, key):
    before = stored(factory, key)
    r = client.post(PAGE, data={"csrf": csrf(client, PAGE), "__key": key}, follow_redirects=False)
    assert r.status_code == 400 and 'class="err"' in r.text and stored(factory, key) == before


# --- migration and units -------------------------------------------------------------------------------------
def test_migration_0014(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    path = Path(report.__file__).parents[1] / "migrations" / "versions" / "0014_quarantine_owner_seen.py"
    spec = importlib.util.spec_from_file_location("m0014", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE quarantine_items (id INTEGER PRIMARY KEY, kind TEXT, reported_at)"))
        conn.execute(sa.text("INSERT INTO quarantine_items (kind) VALUES ('spam'), ('attachment'), ('virus')"))
        with Operations.context(MigrationContext.configure(conn)):
            m.upgrade()
            rows = conn.execute(sa.text(
                "SELECT kind, reported_at IS NOT NULL, owner_seen_at FROM quarantine_items ORDER BY id")).all()
            assert rows == [("spam", 0, None), ("attachment", 1, None), ("virus", 0, None)]
            m.downgrade()
        assert "owner_seen_at" not in [c["name"] for c in sa.inspect(conn).get_columns("quarantine_items")]


def test_the_timer_is_installed_watched_and_removed():
    from gw import admin_mail
    from gw.web import system

    root = Path(__file__).parents[1]
    install = (root / "scripts/install.sh").read_text(encoding="utf-8")
    remove = (root / "scripts/uninstall.sh").read_text(encoding="utf-8")
    assert "enable --now mkmg-quarantine.timer mkmg-qreport.timer" in install
    assert "/etc/systemd/system/mkmg-qreport.timer" in remove and " mkmg-qreport " in remove
    assert "mkmg-qreport" in admin_mail.JOBS and "mkmg-qreport.timer" in system.STATUS_UNITS
    assert "quarantine report" in (root / "deploy/systemd/mkmg-qreport.service").read_text(encoding="utf-8")


def test_a_letter_template_written_before_still_fits(session, vault, tick, post):
    configure(session)
    old = "{% for m in messages %}<p>{{ m.subject }} {{ m.score }}</p>{% endfor %}"
    SettingsService(session).set("letters.report_html_en", old, "test")
    assert json.loads(session.get(Setting, "letters.report_html_en").value) == old
    put(session, vault, msk(21, 8), 1, kind="attachment", subject="Invoice")
    tick(msk(21, 9))
    assert "Invoice 6.0" in post.sent[0][1]
