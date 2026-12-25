"""A session ends after a set time even while it is used."""

from datetime import timedelta

import pytest

from console_support import add_users, login, make_client
from gw.db.models import utcnow
from gw.db.models_console import WebSession
from gw.settings import SettingsService
from gw.web import auth

STEP = timedelta(minutes=30)


@pytest.fixture()
def token(session):
    add_users(session)
    return auth.new_session(session, "console", "claude-admin", "admin", "en")


def used_until(session, token, start, end):
    """Opens a page every half an hour; the time of the first refusal."""
    now = start
    while now <= end:
        if auth.find_session(session, token, now) is None:
            return now - start
        now += STEP
    return None


@pytest.mark.parametrize("hours", [12, 1, 48])
def test_a_used_session_ends(session, token, hours):
    SettingsService(session).set("web.session_max_hours", hours, "test")
    start = session.query(WebSession).one().created_at.replace(tzinfo=utcnow().tzinfo)
    assert used_until(session, token, start, start + timedelta(hours=hours)) is None
    ended = used_until(session, token, start, start + timedelta(hours=hours + 1))
    assert ended == timedelta(hours=hours) + STEP
    assert session.query(WebSession).count() == 0


def test_an_unused_session_still_ends_earlier(session, token):
    assert auth.find_session(session, token, utcnow() + timedelta(minutes=61)) is None


def test_old_sessions_are_cleared(session, token):
    row = session.query(WebSession).one()
    row.last_seen_at = utcnow() + timedelta(hours=12)
    session.commit()
    assert auth.purge_sessions(session, utcnow() + timedelta(hours=11, minutes=59)) == 0
    assert auth.purge_sessions(session, utcnow() + timedelta(hours=12, minutes=1)) == 1


def test_the_page_asks_to_sign_in_again(engine, starter, vault, tmp_path):
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    page = client.get("/config?tab=options").text
    assert "Предельный срок сеанса" in page and "12 ч" in page
    row = starter.query(WebSession).one()
    row.created_at = utcnow() - timedelta(hours=12, minutes=1)
    starter.commit()
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_a_sign_in_clears_what_has_ended(session, token):
    session.query(WebSession).one().created_at = utcnow() - timedelta(hours=13)
    session.commit()
    auth.new_session(session, "console", "claude-admin", "admin", "en")
    assert session.query(WebSession).count() == 1


@pytest.mark.parametrize(("referer", "target"), [
    ("http://testserver/config?tab=options", "/config"), ("http://other.example/config", ""), ("", ""), ("http://[", "")])
def test_a_form_after_the_end_leads_back_to_its_page(engine, starter, vault, tmp_path, referer, target):
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    host = client.base_url.netloc.decode()
    r = client.post("/config/report/send", headers={"referer": referer.replace("testserver", host)}, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, f"/login?next={target}")
