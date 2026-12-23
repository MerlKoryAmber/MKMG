"""Records of messages and actions are deleted past their time, never while the mail is in use (ADR-0026)."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.orm import sessionmaker

from console_support import add_users, login, make_client
from gw.db.models import Message, Recipient, Verdict, utcnow
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog, QuarantineItem, RuleHit
from gw.mail import retention
from gw.settings import SettingsService

NOW = utcnow()


@pytest.fixture()
def db(engine):
    """SQLite with foreign keys on, as PostgreSQL always has them."""
    event.listen(engine, "connect", lambda c, _r: c.execute("pragma foreign_keys=on"))
    engine.dispose()
    with sessionmaker(bind=engine, expire_on_commit=False)() as s:
        yield s


def add(session, gw_id, days, state=None, changed=None, outcome="delivered"):
    at = NOW - timedelta(days=days)
    session.add(Message(gw_id=gw_id, received_at=at, port=25, direction="in", env_from="a@example.org", size=10,
                        outcome=outcome, recipients=[Recipient(address="u@example.local", status="delivered")]))
    session.flush()
    session.add(Verdict(gw_id=gw_id, source="spam", result="scored", score=6.0, at=at))
    session.add(RuleHit(gw_id=gw_id, recipient="u@example.local", rule_name="r", rule_version=1, action="x", at=at))
    if state:
        session.add(QuarantineItem(gw_id=gw_id, recipient="u@example.local", kind="spam", path="x", created_at=at,
                                   expires_at=NOW, state=state,
                                   changed_at=None if changed is None else NOW - timedelta(days=changed)))
    session.commit()


def act(session, gw_id, days, action="release"):
    session.add(ActionLog(at=NOW - timedelta(days=days), actor="web:claude-test", action=action, gw_id=gw_id,
                          recipient="u@example.local", detail="spam; item 1"))
    session.commit()


def left(session):
    session.expire_all()
    return set(session.scalars(select(Message.gw_id)))


def rows(session, table):
    return session.scalar(select(func.count()).select_from(table))


def test_old_records_go_with_everything_that_belongs_to_them(db):
    add(db, "gw-new", 89, "deleted", 80)
    add(db, "gw-old", 91, "deleted", 80)
    assert retention.count(db, retention.MESSAGES, now=NOW) == 1
    assert retention.purge(db, NOW) == {retention.MESSAGES: 1, retention.ACTIONS: 0}
    assert left(db) == {"gw-new"}
    assert [rows(db, t) for t in (Recipient, Verdict, RuleHit, QuarantineItem)] == [1, 1, 1, 1]
    assert retention.purge(db, NOW) == {retention.MESSAGES: 0, retention.ACTIONS: 0}


def test_a_message_in_the_quarantine_keeps_its_record(db):
    add(db, "gw-held", 1000, "held")
    db.add(QuarantineItem(gw_id="gw-held", recipient="v@example.local", kind="spam", path="x", created_at=NOW,
                          expires_at=NOW, state="deleted", changed_at=NOW))
    db.commit()
    retention.purge(db, NOW)
    assert left(db) == {"gw-held"} and rows(db, QuarantineItem) == 2


def test_a_message_released_lately_may_still_be_in_the_queue(db):
    add(db, "gw-6", 100, "released", 6)  # queue lifetime 5 days + 2
    add(db, "gw-8", 100, "released", 8)
    retention.purge(db, NOW)
    assert left(db) == {"gw-6"}


def test_never_younger_than_two_queue_lifetimes(db):
    s = SettingsService(db)
    s.set("tracking.message_days", 7, "test")
    for days in (8, 11, 13):
        add(db, f"gw-{days}", days, outcome="deferred")
    assert retention.count(db, retention.MESSAGES, now=NOW) == 1
    retention.purge(db, NOW)
    assert left(db) == {"gw-8", "gw-11"}
    s.set("queue.lifetime_days", 60, "test")
    add(db, "gw-121", 121)
    add(db, "gw-123", 123)
    retention.purge(db, NOW)
    assert left(db) == {"gw-8", "gw-11", "gw-121"}


def test_a_message_on_hold_in_the_queue_keeps_its_record(db):
    add(db, "gw-hold", 1000)
    db.scalars(select(Recipient)).one().status = "held"
    db.commit()
    retention.purge(db, NOW)
    assert left(db) == {"gw-hold"}


def test_actions_stay_while_a_retry_may_need_them(db):
    """mail.side finds in them that a notice was sent: without it a retry would send a second one."""
    s = SettingsService(db)
    s.set("queue.lifetime_days", 30, "test")
    s.set("tracking.action_days", 7, "test")
    act(db, "gw-61", 61, "bcc")
    act(db, "gw-63", 63, "bcc")
    retention.purge(db, NOW)
    assert db.scalars(select(ActionLog.gw_id)).all() == ["gw-61"]


def test_every_batch_is_a_transaction_of_its_own(db, monkeypatch):
    monkeypatch.setattr(retention, "BATCH", 3)
    for i in range(7):
        add(db, f"gw-{i}", 100)
    real, calls = db.execute, []

    def execute(q, *a, **k):
        if q.is_delete:
            calls.append(q)
            if len(calls) == 3:
                raise RuntimeError("claude-test")
        return real(q, *a, **k)

    monkeypatch.setattr(db, "execute", execute)
    with pytest.raises(RuntimeError):
        retention.purge(db, NOW)
    db.rollback()
    assert len(left(db)) == 1  # two batches are done


def test_a_message_that_came_into_use_after_the_choice_stays(db, monkeypatch):
    add(db, "gw-1", 100, "deleted", 90)
    real = db.execute

    def execute(q, *a, **k):
        if q.is_delete:  # chosen, not deleted yet: now it is held
            db.scalars(select(QuarantineItem)).one().state = "held"
            db.flush()
        return real(q, *a, **k)

    monkeypatch.setattr(db, "execute", execute)
    assert retention.purge(db, NOW)[retention.MESSAGES] == 0  # and the loop ends
    assert left(db) == {"gw-1"}


def test_nothing_deleted_in_a_batch_ends_the_loop(db, monkeypatch):
    add(db, "gw-1", 100)
    real, calls = db.execute, []

    def execute(q, *a, **k):
        if not q.is_delete:
            return real(q, *a, **k)
        calls.append(q)
        assert len(calls) < 3, "endless loop"
        return type("R", (), {"rowcount": 0})()

    monkeypatch.setattr(db, "execute", execute)
    assert retention.purge(db, NOW)[retention.MESSAGES] == 0


def test_forgotten_labels_do_not_come_back(db):
    from gw.db.models import Audit
    from gw.model import labels

    for i, days in enumerate((3, 1, 3)):
        add(db, f"gw-{i}", 5, "deleted", days)
        act(db, f"gw-{i}", days, "delete")
    db.add(ActionLog(at=NOW - timedelta(days=3), actor="portal:u@example.local", action="delete", gw_id="gw-0",
                     detail="spam; item 9"))
    db.add(Audit(at=NOW - timedelta(days=2), actor="web:claude-test", action="model.forget", object="console"))
    db.commit()
    labels.collect(db)
    assert {(x.gw_id, x.source) for x in db.scalars(select(Label))} == {("gw-0", "portal"), ("gw-1", "console")}


def test_many_records_in_batches(db, monkeypatch):
    monkeypatch.setattr(retention, "BATCH", 3)
    for i in range(7):
        add(db, f"gw-{i}", 100)
        act(db, "gw-gone", 400)
    assert retention.purge(db, NOW) == {retention.MESSAGES: 7, retention.ACTIONS: 7}


def test_actions_have_their_own_term(db):
    add(db, "gw-1", 200)
    act(db, "gw-1", 200)
    act(db, "gw-0", 366)
    assert retention.purge(db, NOW) == {retention.MESSAGES: 1, retention.ACTIONS: 1}
    assert db.scalars(select(ActionLog.gw_id)).all() == ["gw-1"]


def test_the_model_keeps_what_people_taught_it(db):
    add(db, "gw-1", 100, "deleted", 95)
    act(db, "gw-1", 95, "delete")
    retention.purge(db, NOW)
    assert left(db) == set()
    assert [(x.gw_id, x.label) for x in db.scalars(select(Label))] == [("gw-1", "spam")]


def test_nothing_is_deleted_when_the_labels_cannot_be_kept(db, monkeypatch):
    from gw.model import labels

    def fail(_s):
        raise RuntimeError("claude-test")

    add(db, "gw-1", 100)
    monkeypatch.setattr(labels, "collect", fail)
    with pytest.raises(RuntimeError):
        retention.purge(db, NOW)
    assert left(db) == {"gw-1"}


def test_the_labels_of_very_many_messages(session):
    from gw.model import labels

    session.add_all(ActionLog(actor="web:x", action="delete", gw_id=f"gw-{i}", detail="spam; item 1")
                    for i in range(2500))
    session.add_all(Label(gw_id=f"gw-{i}", label="ham", source="console", received_at=NOW, at=NOW, features="{}",
                          features_version=1) for i in range(2500))
    session.commit()
    assert labels.collect(session).changed == 2500


@pytest.mark.parametrize("broken", [False, True])
def test_the_daily_job_deletes_and_reports_a_failure(monkeypatch, session, factory, broken, capsys):
    from gw import cli_rules
    from gw.quarantine import report

    def fail(*_a, **_k):
        raise RuntimeError("claude-test")

    add(session, "gw-old", 100)
    monkeypatch.setattr(cli_rules, "_session", lambda _cfg: factory())
    monkeypatch.setattr(cli_rules, "_vault", lambda _cfg: type("V", (), {"key": b"k" * 32})())
    monkeypatch.setattr(report, "send_daily", lambda *_a, **_k: 0)
    if broken:
        monkeypatch.setattr(retention, "purge", fail)
    assert cli_rules.cmd_q_daily(None, None) == int(broken)
    out = capsys.readouterr().out
    assert "expired 0" in out  # the rest of the job ran
    assert ("records: not deleted: RuntimeError" if broken else "records deleted: messages 1, actions 0") in out


@pytest.fixture()
def client(engine, session, vault, tmp_path):
    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    return c


def save(client, key, value, tab="", **more):
    url = f"/config/{tab}?tab=options" if tab else "/config?tab=options"
    page = client.get(url).text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    return client.post(url, data={"csrf": csrf, key: value, **more}, follow_redirects=False)


@pytest.mark.parametrize("key", [retention.MESSAGES, retention.ACTIONS])
def test_a_shorter_term_is_asked_about(client, session, key):
    s = SettingsService(session)
    default = s.get(key)
    for _ in range(3):
        add(session, f"gw-{_}", 60)
        act(session, f"gw-{_}", 60)
    r = save(client, key, "30")
    assert r.status_code == 200 and "maintenance: 3." in r.text and 'name="confirmed" value="30"' in r.text
    session.expire_all()
    assert s.get(key) == default
    assert save(client, key, "30", confirmed="40").status_code == 200  # confirmed something else
    assert save(client, key, "30", confirmed="30").status_code == 303
    session.expire_all()
    assert s.get(key) == 30
    assert len(left(session)) == 3  # the page itself deletes nothing


@pytest.mark.parametrize("typed", ["+30", "3_0", " 30 "])
def test_the_question_cannot_be_typed_around(client, session, typed):
    add(session, "gw-1", 60)
    assert save(client, retention.MESSAGES, typed).status_code == 200
    session.expire_all()
    assert SettingsService(session).get(retention.MESSAGES) == 90


def test_a_shorter_queue_lifetime_is_asked_about_too(client, session):
    s = SettingsService(session)
    s.set(retention.MESSAGES, 7, "test")
    s.set("queue.lifetime_days", 30, "test")
    add(session, "gw-1", 40)
    r = save(client, "queue.lifetime_days", "5", tab="mailproxy")
    assert r.status_code == 200 and "maintenance: 1." in r.text
    assert save(client, "queue.lifetime_days", "20", tab="mailproxy").status_code == 303  # two of 20 cover it


def test_a_shorter_queue_lifetime_deletes_actions_too(client, session):
    s = SettingsService(session)
    s.set(retention.ACTIONS, 7, "test")
    s.set("queue.lifetime_days", 30, "test")
    act(session, "gw-1", 40)
    r = save(client, "queue.lifetime_days", "5", tab="mailproxy")
    assert r.status_code == 200 and "Records of actions to be deleted at the next daily maintenance: 1." in r.text
    assert "Records of messages to be deleted" not in r.text
    assert save(client, "queue.lifetime_days", "5", tab="mailproxy", confirmed="5").status_code == 303


def test_nothing_to_ask(client, session):
    add(session, "gw-1", 60)
    add(session, "gw-very-old", 500)
    key = retention.MESSAGES
    assert save(client, key, "499", confirmed="").status_code == 303  # longer, though an old one will go
    session.query(Message).filter_by(gw_id="gw-very-old").delete()
    session.commit()
    assert save(client, key, "90").status_code == 303
    assert save(client, key, "61").status_code == 303  # shorter, but nothing is that old
    assert save(client, key, "400").status_code == 303  # longer
    assert save(client, key, "3").status_code == 400  # below the range: an error, not a question
    assert save(client, key, "x").status_code == 400


def test_the_statistics_say_when_the_period_is_longer_than_the_term(client, session):
    note = "Records of messages are kept for"
    assert note not in client.get("/stats?days=90").text
    SettingsService(session).set(retention.MESSAGES, 10, "test")  # in force: 12, two queue lifetimes and 2 days
    for url in ("/stats?days=30", "/stats/sender?days=30", "/config/spam?tab=kam&days=30",
                "/config/spam?tab=model&days=30"):
        assert note + " 12 days" in client.get(url).text, url
        assert note not in client.get(url.replace("30", "7")).text, url


def test_the_audit_page_links_only_to_messages_that_are_there(client, session):
    add(session, "gw-here", 1)
    act(session, "gw-here", 1)
    act(session, "gw-gone", 1)
    page = client.get("/audit").text
    assert 'href="/tracking/gw-here"' in page and 'href="/tracking/gw-gone"' not in page and "gw-gone" in page
