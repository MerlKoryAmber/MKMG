"""ADR-0025: the subject of a message in the Tracking Center."""

from __future__ import annotations

import base64
import html
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import OperationalError

from console_support import add_users, login, make_client
from gw.db.engine import make_engine, storable
from gw.db.models import Message, Recipient
from gw.db.models_rejects import Reject
from gw.db.models_rules import QuarantineItem
from gw.mail import subject, watchdog
from gw.settings import SettingsService
from rules_support import EICAR, env, run

NOW = datetime.now(UTC)


def raw(value: bytes) -> bytes:
    return b"From: a@example.org\r\nSubject: " + value + b"\r\n\r\nSubject: not this\r\n"


def word(value: str, charset: str) -> bytes:
    return b"=?" + charset.encode() + b"?B?" + base64.b64encode(value.encode(charset)) + b"?="


@pytest.mark.parametrize(("data", "kept"), [
    (raw(b"Invoice 42"), "Invoice 42"),
    (raw(word("Счёт на оплату", "utf-8")), "Счёт на оплату"),
    (raw(word("Счёт на оплату", "koi8-r")), "Счёт на оплату"),
    (raw(word("Счёт ", "utf-8") + b"\r\n " + word("на оплату", "utf-8")), "Счёт на оплату"),
    (raw("Счёт без кодировки".encode()), "Счёт без кодировки"),
    (raw(b"two\r\n  lines\tand  spaces"), "two lines and spaces"),
    (raw(b"=?utf-8?B?AEEAQg==?="), "A B"),  # NUL inside: PostgreSQL would refuse the row
    (raw(b"x" * 9000), "x" * 500),
    (raw("и\u0306од".encode()), "йод"),
    (raw(b""), ""),
    (b"From: a@example.org\r\n\r\nSubject: in the body\r\n", ""),
    (b"Subject: first\nSubject: second\n\nx", "first"),
    (b"", ""),
])
def test_the_subject_is_read_as_the_reader_sees_it(data, kept):
    assert subject.read(data) == kept


@pytest.mark.parametrize("value", [b"\xff\xfe\x00", b"=?x-none?Q?=FF?=", b"=?utf-8?B?!!!?=", b"=?utf-8?Q?=ED=A0=80?="])
def test_a_broken_subject_is_text_the_database_takes(value):
    got = subject.read(raw(value))
    got.encode("utf-8")
    assert "\0" not in got and len(got) <= 500


def test_a_huge_header_is_cut_before_it_is_parsed():
    assert len(subject.clean_raw("x" * 100_000)) == subject.MAX_RAW


def like_postgres(engine):
    """PostgreSQL refuses a NUL in text; SQLite takes it."""
    def refuse(_c, _cur, _sql, params, _ctx, _many):
        rows = params if params and not isinstance(params, dict) and isinstance(params[0], (dict, tuple)) else [params]
        for row in rows:
            if any(isinstance(v, str) and "\0" in v for v in (row.values() if isinstance(row, dict) else row)):
                raise ValueError("PostgreSQL text fields cannot contain NUL (0x00) bytes")
    event.listen(engine, "before_cursor_execute", refuse)


NUL = (b"Subject: =?utf-8?B?AEEAQg==?=\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n"
       b"Content-Disposition: attachment; filename*=utf-8''a%00b.exe\r\n\r\n" + EICAR + b"\r\n")


def test_a_nul_in_the_subject_does_not_keep_the_message_out_of_the_quarantine(
        engine, factory, session, monkeypatch, vault, starter):
    like_postgres(engine)  # without the guard of make_engine: the subject is clean by itself
    rc, sm = run(factory, monkeypatch, vault, raw(b"=?utf-8?B?AEEAQg==?="), env(), av="virus")
    assert rc == 0 and not sm.calls
    assert session.scalars(select(QuarantineItem.subject)).all() == ["A B"] == kept(session)


def test_no_text_of_a_stranger_is_refused_by_the_database(tmp_path, monkeypatch, vault):
    from gw.db import make_session_factory
    from gw.db.models import Base
    from gw.rules import store

    engine = make_engine(f"sqlite:///{tmp_path / 'nul.db'}")
    like_postgres(engine)  # after the guard: sees what the database would get
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    with factory() as s:
        store.import_rules(s, store.starter_text(), "test", apply=True)
    rc, _sm = run(factory, monkeypatch, vault, NUL, env(), av="virus")
    with factory() as s:
        assert rc == 0 and s.scalars(select(QuarantineItem.state)).all() == ["held"]
    engine.dispose()


@pytest.mark.parametrize("bad", ["sender", "all", "first", "last"])
def test_an_address_the_database_cannot_keep_is_deferred_never_altered(tmp_path, monkeypatch, vault, bad):
    """Kept as "iv?@…" and read back, two recipients became one wrong address and the run said "delivered"."""
    import gc

    from gw.db import make_session_factory
    from gw.db.models import Base
    from gw.mail import checks
    from gw.mail import filter as mfilter

    engine = make_engine(f"sqlite:///{tmp_path / 'a.db'}")
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    real = checks.run_checks
    monkeypatch.setattr(checks, "run_checks", lambda *a, **k: (gc.collect(), real(*a, **k))[1])
    raw_ = ("iv\udcff@example.org", "iv\udcfe@example.org")
    e = {"sender": env(sender=raw_[0]), "all": env(*raw_), "first": env(raw_[0], "u@example.org"),
         "last": env("u@example.org", raw_[0])}[bad]
    lines = []
    rc = mfilter.run(factory, e, raw(b"x"), sendmail="/nowhere", emit=lines.append, vault=lambda: vault)
    assert rc == 75 and "address is not UTF-8" in lines[0]
    rc, sm = run(factory, monkeypatch, vault, raw(b"x"), env("иван@example.org", "u@example.org"))
    assert rc == 0 and sm.rcpts() == [["иван@example.org", "u@example.org"]]
    engine.dispose()


def test_storable_changes_only_what_the_database_refuses():
    assert [storable(v) for v in ("a\0b", "\ud800x", "Счёт", "", 5, None, b"\0")] == [
        "ab", "?x", "Счёт", "", 5, None, b"\0"]


def test_rows_of_every_shape_are_made_storable(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'r.db'}")
    like_postgres(engine)
    with engine.begin() as conn:
        conn.execute(text("create table t (v text)"))
        conn.execute(text("insert into t values (:v)"), {"v": "a\0"})
        conn.execute(text("insert into t values (:v)"), [{"v": "b\0"}, {"v": "c\0"}])
        conn.exec_driver_sql("insert into t values (?)", ("d\0",))
        assert conn.execute(text("select v from t order by v")).scalars().all() == ["a", "b", "c", "d"]
    engine.dispose()


def test_an_error_of_the_database_does_not_quote_the_values(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'e.db'}")
    with engine.connect() as conn, pytest.raises(OperationalError) as e:
        conn.execute(text("select * from nowhere where subject = :s"), {"s": "claude-secret"})
    assert "claude-secret" not in str(e.value)
    engine.dispose()


def test_the_time_limit_works_while_the_subject_is_read(factory, session, monkeypatch, vault, starter):
    def late(_raw):
        raise watchdog.FilterTimeout

    monkeypatch.setattr(subject, "read", late)
    rc, sm = run(factory, monkeypatch, vault, raw(b"Invoice"), env())
    assert rc == 75 and not sm.calls


def test_a_failure_leaves_the_session_usable(session, monkeypatch):
    """PostgreSQL refuses every statement after a failed one until the rollback; SQLite does not."""
    done = []
    monkeypatch.setattr(subject, "read", lambda _raw: 1 / 0)
    monkeypatch.setattr(session, "rollback", lambda: done.append(1))
    subject.keep(session, "gw-a", b"")
    assert done == [1]


def kept(session):
    session.expire_all()
    return session.scalars(select(Message.subject)).all()


def test_the_filter_keeps_the_subject_as_received(factory, session, monkeypatch, vault, starter):
    rc, sm = run(factory, monkeypatch, vault, raw(b"Invoice"), env())
    assert rc == 0 and len(sm.calls) == 1 and kept(session) == ["Invoice"]


def test_off_keeps_nothing(factory, session, monkeypatch, vault, starter):
    SettingsService(session).set("tracking.subject", "off", "test")
    rc, sm = run(factory, monkeypatch, vault, raw(b"Invoice"), env())
    assert rc == 0 and len(sm.calls) == 1 and kept(session) == [None]


@pytest.mark.parametrize("where", ["read", "database"])
def test_a_failure_with_the_subject_never_delays_the_message(factory, session, monkeypatch, vault, starter, where):
    if where == "read":
        monkeypatch.setattr(subject, "read", lambda _raw: 1 / 0)
    else:
        session.execute(text("create trigger t before update of subject on messages "
                             "begin select raise(abort, 'claude-test'); end"))
        session.commit()
    rc, sm = run(factory, monkeypatch, vault, raw(b"Invoice"), env())
    assert rc == 0 and len(sm.calls) == 1 and kept(session) == [None]
    assert session.scalars(select(Recipient.status)).all() == ["delivered"]


def test_the_journal_has_no_subject(factory, monkeypatch, vault, starter):
    from gw.mail import filter as mfilter
    from rules_support import Sendmail, services

    lines = []
    monkeypatch.setattr(mfilter.subprocess, "run", Sendmail())
    assert mfilter.run(factory, env(), raw(b"claude-secret"), emit=lines.append, services=services(),
                       vault=lambda: vault) == 0
    assert lines and "claude-secret" not in " ".join(lines)


def message(session, gw_id, subj, days=0, state=None):
    at = NOW - timedelta(days=days)
    session.add(Message(gw_id=gw_id, received_at=at, port=25, direction="in", env_from="a@example.org",
                        subject=subj, recipients=[Recipient(address="u@example.local", status="delivered")]))
    session.flush()
    if state:
        session.add(QuarantineItem(gw_id=gw_id, recipient="u@example.local", kind="spam", path="x", subject=subj,
                                   created_at=at, expires_at=NOW + timedelta(days=90), state=state))
    session.commit()


def state_of(session):
    session.expire_all()
    return (dict(session.execute(select(Message.gw_id, Message.subject)).all()),
            dict(session.execute(select(QuarantineItem.gw_id, QuarantineItem.subject)).all()))


def test_purge_erases_only_what_is_past_its_time(session):
    SettingsService(session).set("tracking.subject_days", 10, "test")
    message(session, "gw-new", "new", 9, "released")
    message(session, "gw-old", "old", 11, "released")
    message(session, "gw-held", "held", 11, "held")
    assert subject.purge(session, NOW) == 3  # two messages, one item
    assert state_of(session) == ({"gw-new": "new", "gw-old": None, "gw-held": None},
                                 {"gw-new": "new", "gw-old": "", "gw-held": "held"})
    assert subject.purge(session, NOW) == 0


def test_purge_erases_everything_when_keeping_is_off(session):
    message(session, "gw-new", "new", 0, "deleted")
    message(session, "gw-held", "held", 0, "held")
    SettingsService(session).set("tracking.subject", "off", "test")
    subject.purge(session, NOW + timedelta(seconds=1))
    assert state_of(session) == ({"gw-new": None, "gw-held": None}, {"gw-new": "", "gw-held": "held"})


@pytest.mark.parametrize("broken", ["subject", "report"])
def test_the_daily_job_erases_and_reports_a_failure(monkeypatch, session, factory, broken, capsys):
    from gw import cli_rules
    from gw.quarantine import report

    def fail(*_a, **_k):
        raise RuntimeError("claude-test")

    message(session, "gw-old", "old", 31)
    monkeypatch.setattr(cli_rules, "_session", lambda _cfg: factory())
    monkeypatch.setattr(cli_rules, "_vault", lambda _cfg: type("V", (), {"key": b"k" * 32})())
    monkeypatch.setattr(report, "send_daily", fail if broken == "report" else lambda *_a: 0)
    if broken == "subject":
        monkeypatch.setattr(subject, "purge", fail)
        assert cli_rules.cmd_q_daily(None, None) == 1
        assert "expired 0" in capsys.readouterr().out  # the rest of the job still ran
    else:
        with pytest.raises(RuntimeError):
            cli_rules.cmd_q_daily(None, None)
        assert kept(session) == [None]


@pytest.fixture()
def client(engine, session, vault, tmp_path):
    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-audit")
    return c


def test_tracking_shows_and_finds_the_subject(client, session):
    message(session, "gw-a", "Invoice <b>42</b> 100% off")
    message(session, "gw-b", "Lunch")
    message(session, "gw-c", None)
    message(session, "gw-d", "")
    session.add(Reject(at=NOW, service="in", client_ip="192.0.2.1", sender="a@example.org",
                       recipient="refused@example.local", code="550 5.1.1", reason="x"))
    session.commit()
    page = client.get("/tracking").text
    assert "Invoice &lt;b&gt;42&lt;/b&gt; 100% off" in page and "Lunch" in page
    assert page.count("(no subject)") == 1 and "refused@example.local" in page

    def found(q):
        p = client.get("/tracking", params={"subject": q}).text
        return {g for g in ("gw-a", "gw-b", "gw-c", "gw-d") if f'href="/tracking/{g}"' in p}, p

    got, page = found("  iNVOICE   <B>42 ")
    assert got == {"gw-a"} and "refused@example.local" not in page and "30 days" in page
    assert found("100%")[0] == {"gw-a"} and found("L%h")[0] == set() and found("L_nch")[0] == set()
    assert found("\0")[0] == {"gw-a", "gw-b", "gw-c", "gw-d"}
    assert "subject=Lunch" in html.unescape(found("Lunch")[1])  # an opened row keeps the search
    assert "Lunch" in client.get("/tracking/gw-b").text
    assert "not kept" in client.get("/tracking/gw-c").text


def test_tracking_says_when_subjects_are_not_kept(client, session):
    SettingsService(session).set("tracking.subject", "off", "test")
    assert "Subjects are not kept" in client.get("/tracking", params={"subject": "x"}).text


def test_a_percent_or_underscore_in_an_address_is_not_a_wildcard(client, session):
    message(session, "gw-a", "x")
    assert "gw-a" in client.get("/tracking", params={"sender": "a@exam"}).text
    assert 'href="/tracking/gw-a"' not in client.get("/tracking", params={"sender": "a_exam"}).text


def test_a_role_without_tracking_sees_no_subject(client, session):
    message(session, "gw-a", "claude-secret")
    login(client, "claude-qmanager")
    for path in ("/tracking", "/tracking/gw-a"):
        r = client.get(path)
        assert r.status_code == 403 and "claude-secret" not in r.text


def test_an_erased_subject_of_a_released_item_is_a_dash(client, session):
    message(session, "gw-a", "", 0, "released")
    page = client.get("/quarantines/spam", params={"state": "released"}).text
    assert ">—</a>" in page and "(no subject)" not in page
    item = session.scalars(select(QuarantineItem.id)).one()
    card = client.get(f"/quarantines/spam/{item}")
    assert card.status_code == 200 and "(no subject)" not in card.text


def test_the_search_finds_a_letter_written_in_two_signs(client, session):
    message(session, "gw-a", "йод")
    assert 'href="/tracking/gw-a"' in client.get("/tracking", params={"subject": "и\u0306од"}).text


def test_the_schema_is_upgraded_before_the_release_is_switched():
    text_ = (Path(__file__).parents[1] / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert text_.index("mkmg' db upgrade") < text_.index('ln -sfn "$REL" "$PREFIX/current"')


def test_migration_0010_adds_and_removes_the_column(tmp_path):
    import importlib.util

    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    path = Path(subject.__file__).parents[1] / "migrations" / "versions" / "0010_subject.py"
    spec = importlib.util.spec_from_file_location("m0010", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    eng = create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with eng.begin() as conn:
        conn.execute(text("create table messages (gw_id text primary key)"))
        conn.execute(text("insert into messages values ('gw-old')"))
        with Operations.context(MigrationContext.configure(conn)):
            mod.upgrade()
            assert conn.execute(text("select gw_id, subject from messages")).all() == [("gw-old", None)]
            mod.downgrade()
            assert conn.execute(text("select * from messages")).all() == [("gw-old",)]
    eng.dispose()
