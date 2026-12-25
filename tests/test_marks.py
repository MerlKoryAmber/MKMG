"""ADR-0033: "Not spam" / "Spam" in the Tracking Center — only the model learns from it."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError

from console_support import add_users, csrf, login, make_client
from gw.db.models import Audit, Message, Verdict
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.model import labels
from gw.settings import SettingsService

NOW = datetime.now(UTC)


def message(session, gw_id="gw-1", *verdicts, sender="ann@example.org"):
    session.add(Message(gw_id=gw_id, direction="in", port=25, env_from=sender, size=1000, received_at=NOW))
    session.flush()
    for source, result, score in verdicts or (("spam", "scored", 2.0), ("spf", "pass", None),
                                              ("antivirus", "clean", None)):
        session.add(Verdict(gw_id=gw_id, source=source, result=result, score=score))
    session.commit()


def taught(session):
    session.expire_all()
    return {lb.gw_id: (lb.label, lb.source) for lb in session.scalars(select(Label))}


def test_mark_is_a_label_at_once_and_the_timer_keeps_it(session):
    message(session)
    assert labels.mark(session, "gw-1", "label.ham", "web:claude-admin")
    assert taught(session) == {"gw-1": ("ham", "console")}
    labels.collect(session)
    assert taught(session) == {"gw-1": ("ham", "console")}
    labels.mark(session, "gw-1", "label.spam", "web:claude-admin")
    assert taught(session) == {"gw-1": ("spam", "console")}
    labels.mark(session, "gw-1", "label.clear", "web:claude-admin")
    labels.collect(session)
    assert taught(session) == {}
    assert [a.action for a in session.scalars(select(ActionLog))] == ["label.ham", "label.spam", "label.clear"]


def test_the_latest_word_of_a_person_wins(session):
    message(session)
    labels.mark(session, "gw-1", "label.spam", "web:a")
    session.add(ActionLog(actor="link:u@example.local", action="release", gw_id="gw-1", detail="spam; item 1"))
    session.commit()
    labels.collect(session)
    assert taught(session) == {"gw-1": ("ham", "link")}
    labels.mark(session, "gw-1", "label.clear", "web:a")
    labels.collect(session)
    assert taught(session) == {}


@pytest.mark.parametrize("action", ["label.spam", "label.clear"])
def test_the_list_of_senders_never_overrules_a_person(session, action):
    SettingsService(session).set("learn.senders", "example.org", "test")
    message(session)
    labels.collect(session)
    assert taught(session) == {"gw-1": ("ham", "senders")}
    labels.mark(session, "gw-1", action, "web:a")
    labels.collect(session)
    assert taught(session) == ({"gw-1": ("spam", "console")} if action == "label.spam" else {})


def test_forgotten_marks_do_not_come_back(session):
    message(session)
    labels.mark(session, "gw-1", "label.spam", "web:a")
    session.delete(session.scalars(select(Label)).one())
    session.add(Audit(actor="a", action="model.forget", object="console", at=NOW + timedelta(hours=1)))
    session.commit()
    labels.collect(session)
    assert taught(session) == {}


def test_nothing_to_learn_from(session):
    message(session, "gw-virus", ("antivirus", "virus", None), ("spam", "scored", 9.0))
    session.add(Message(gw_id="gw-bare", direction="in", port=25))
    session.commit()
    for gw_id in ("gw-virus", "gw-bare", "gw-none"):
        assert not labels.mark(session, gw_id, "label.spam", "web:a")
    assert taught(session) == {} and session.scalars(select(ActionLog)).all() == []


def test_the_timer_was_faster(session, monkeypatch):
    message(session)
    real, calls = labels._apply, []

    def late(s, latest, out):
        calls.append(1)
        real(s, latest, out)
        if len(calls) == 1:  # the same row from another connection, with another label
            s.add(Label(gw_id="gw-1", label="spam", source="link", received_at=NOW, features="{}",
                        features_version=1))
            with pytest.raises(IntegrityError):
                s.flush()
            s.rollback()
            s.add(Label(gw_id="gw-1", label="spam", source="link", received_at=NOW, features="{}",
                        features_version=1))
            s.commit()
            raise IntegrityError("insert", {}, Exception("unique"))

    monkeypatch.setattr(labels, "_apply", late)
    assert labels.mark(session, "gw-1", "label.ham", "web:a")
    assert taught(session) == {"gw-1": ("ham", "console")} and len(calls) == 2


@pytest.mark.parametrize("error", [IntegrityError("x", {}, Exception()), StaleDataError("x")])
def test_the_timer_tries_again(session, monkeypatch, error):
    message(session)
    labels.mark(session, "gw-1", "label.spam", "web:a")
    real, calls = labels._apply, []

    def busy(*args):
        calls.append(1)
        if len(calls) == 1:
            raise error
        real(*args)

    monkeypatch.setattr(labels, "_apply", busy)
    labels.collect(session)
    assert len(calls) == 2 and taught(session) == {"gw-1": ("spam", "console")}


def test_a_removed_mark_outlives_the_term_of_the_actions(session):
    from gw.mail import retention

    s = SettingsService(session)
    s.set("learn.senders", "example.org", "test")
    message(session)
    labels.mark(session, "gw-1", "label.spam", "web:a")
    labels.mark(session, "gw-1", "label.clear", "web:a")
    session.add(ActionLog(actor="web:a", action="label.clear", gw_id="gw-gone"))
    session.commit()
    later = NOW + timedelta(days=retention.effective_days(session, retention.ACTIONS) + 1)
    s.set("tracking.message_days", 3650, "test")
    assert retention.purge(session, later)[retention.ACTIONS] == 2
    assert [(a.action, a.gw_id) for a in session.scalars(select(ActionLog))] == [("label.clear", "gw-1")]
    labels.collect(session)
    assert taught(session) == {}


@pytest.mark.parametrize("last", ["mark", "release"])
def test_the_term_of_the_actions_takes_no_later_mark_away(session, last):
    from gw.mail import retention

    s = SettingsService(session)
    message(session)
    labels.mark(session, "gw-1", "label.spam", "web:a")
    labels.mark(session, "gw-1", "label.clear", "web:a")
    if last == "mark":
        labels.mark(session, "gw-1", "label.ham", "web:a")
    else:
        session.add(ActionLog(actor="web:a", action="release", gw_id="gw-1", detail="spam; item 1"))
        session.commit()
    later = NOW + timedelta(days=retention.effective_days(session, retention.ACTIONS) + 1)
    s.set("tracking.message_days", 3650, "test")
    retention.purge(session, later)
    assert session.scalars(select(ActionLog)).all() == []
    labels.collect(session)
    assert taught(session) == {"gw-1": ("ham", "console")}


def test_forgetting_a_removal_does_not_bring_back_what_was_before(session):
    message(session)
    session.add(ActionLog(actor="link:u@example.local", action="release", gw_id="gw-1", detail="spam; item 1"))
    session.commit()
    labels.collect(session)
    labels.mark(session, "gw-1", "label.clear", "web:a")
    session.add(Audit(actor="a", action="model.forget", object="console", at=NOW + timedelta(hours=1)))
    session.commit()
    labels.collect(session)
    assert taught(session) == {}


def test_console(engine, starter, vault, tmp_path):
    add_users(starter)
    message(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/tracking/gw-1").text
    assert "Mark for the model" in page and "This is spam" in page and "Remove the mark" not in page
    assert 'action="/tracking/gw-1/mark"' in client.get("/tracking/gw-1/log").text
    token = csrf(client, "/tracking/gw-1")

    def post(**data):
        return client.post("/tracking/gw-1/mark", data={"csrf": token, **data}, follow_redirects=False)

    assert post(mark="ham", view="card").headers["location"] == "/tracking/gw-1?ok=marked"
    page = client.get("/tracking/gw-1").text
    assert "Remove the mark" in page and "Marked as not spam" in page and "label.ham" not in page
    assert post(mark="spam", view="row").headers["location"] == "/tracking/gw-1/log"
    assert taught(starter) == {"gw-1": ("spam", "console")}
    assert post(mark="release", view="card").headers["location"] == "/tracking/gw-1?ok=not_marked"
    assert post(mark="clear", view="card").headers["location"] == "/tracking/gw-1?ok=unmarked"
    assert taught(starter) == {}
    assert client.post("/tracking/gw-1/mark", data={"mark": "ham"}, follow_redirects=False).status_code != 303
    assert client.post("/tracking/nope/mark", data={"csrf": token, "mark": "ham"}).status_code == 404
    assert taught(starter) == {}


def test_only_those_who_work_with_the_quarantine(engine, starter, vault, tmp_path):
    add_users(starter)
    message(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-audit")
    assert "gw-1" in client.get("/tracking/gw-1").text
    assert "/mark" not in client.get("/tracking/gw-1").text and "/mark" not in client.get("/tracking/gw-1/log").text
    r = client.post("/tracking/gw-1/mark", data={"csrf": "x", "mark": "ham"}, follow_redirects=False)
    assert r.status_code == 403 and "Remove the mark" not in r.text and taught(starter) == {}
