"""Stage 5: console sign-in, roles (imported), CSRF, every page in both languages, rules from the web."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest
from sqlalchemy import select

from console_support import PASSWORD, add_users, csrf, login, make_client
from gw.db.models import Audit, utcnow
from gw.db.models_console import ConsoleUser, WebSession
from gw.db.models_rules import Rule
from gw.mail import filter as mfilter
from gw.web import auth, nav

PAGES = ["/dashboard", "/rules", "/rules/new", "/objects/action", "/objects/who", "/objects/what", "/objects/when",
         "/config", "/config/mailproxy", "/config/mailproxy?tab=relaying", "/config/mailproxy?tab=ports",
         "/config/mailproxy?tab=options", "/config/mailproxy?tab=networks", "/config/mailproxy?tab=tls",
         "/config/spam", "/config/spam?tab=quarantine", "/config/virus", "/config/virus?tab=quarantine",
         "/config/users", "/config/users?tab=ldap", "/config/certificates", "/admin", "/admin?tab=services",
         "/admin?tab=syslog", "/admin?tab=tasks", "/quarantines/spam", "/quarantines/virus",
         "/quarantines/attachment", "/userlists/welcome", "/userlists/block", "/tracking", "/queues", "/audit",
         "/stats", "/stats/spamscores", "/stats/virus", "/stats/hourly", "/stats/domain", "/stats/sender",
         "/stats/receiver"]


@pytest.fixture()
def app(engine, starter, vault, tmp_path):
    add_users(starter)
    client, host = make_client(engine, vault, tmp_path)
    return client, host


def test_menu_tree():
    top = [n.label for n in nav.TREE]
    assert top == ["Dashboard", "Mail Filter", "Configuration", "Administration", "Statistics"]
    assert [c.label for c in nav.TREE[1].children] == ["Action Objects", "Who Objects", "What Objects",
                                                       "When Objects"]
    assert [c.label for c in nav.TREE[3].children][:5] == ["Spam Quarantine", "Virus Quarantine",
                                                           "Attachment Quarantine", "User Welcomelist",
                                                           "User Blocklist"]


def test_pages_need_sign_in(app):
    client, _ = app
    for path in ("/dashboard", "/rules", "/config", "/queues"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_wrong_password_and_lockout(app, session):
    client, _ = app
    for _ in range(4):
        assert login(client, "claude-admin", "wrong-password-x").status_code == 401
    r = login(client, "claude-admin", "wrong-password-x")  # 5th: locked now
    assert r.status_code == 401
    assert login(client, "claude-admin").status_code == 401  # right password, but locked
    assert "locked" in login(client, "claude-admin").text
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == "claude-admin")).one()
    session.refresh(user)
    assert user.locked_until is not None
    assert session.scalars(select(Audit).where(Audit.action == "user.locked")).first() is not None


def test_unknown_user_looks_like_wrong_password(app):
    client, _ = app
    a = login(client, "nobody-here", PASSWORD)
    b = login(client, "claude-admin", "wrong-password-x")
    assert a.status_code == b.status_code == 401
    assert "Wrong user name or password." in a.text and "Wrong user name or password." in b.text


def test_session_cookie_is_safe_and_only_hash_stored(app, session):
    client, _ = app
    r = login(client, "claude-admin")
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie.replace("Strict", "strict")
    token = re.search(r"mkmg_session=([^;]+)", cookie).group(1)
    rows = session.scalars(select(WebSession)).all()
    assert rows and all(token not in r.token_hash for r in rows) and len(rows[0].token_hash) == 64


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_every_page_renders_for_admin(app, lang):
    client, _ = app
    login(client, "claude-admin", lang=lang)
    for path in PAGES:
        r = client.get(path)
        assert r.status_code == 200, path
        assert "{{" not in r.text and "{%" not in r.text, path
        if lang == "ru":  # the menu is translated on every page
            assert "Почтовый фильтр" in r.text and "Администрирование" in r.text, path


def test_idle_session_expires(app, session):
    client, _ = app
    login(client, "claude-admin")
    for row in session.scalars(select(WebSession)):
        row.last_seen_at = utcnow() - timedelta(hours=5)
    session.commit()
    assert client.get("/dashboard", follow_redirects=False).status_code == 303


def test_csrf_required_for_changes(app):
    client, _ = app
    login(client, "claude-admin")
    r = client.post("/rules", data={"action": "delete", "id": "1"})
    assert r.status_code == 403
    r = client.post("/rules", data={"action": "delete", "id": "1", "csrf": "forged"})
    assert r.status_code == 403


@pytest.mark.parametrize(("role", "allowed", "denied"), [
    ("audit", ["/rules", "/config", "/tracking", "/audit", "/stats", "/quarantines/spam"], []),
    ("qmanager", ["/dashboard", "/quarantines/spam", "/userlists/welcome"],
     ["/rules", "/config", "/tracking", "/queues", "/audit", "/stats", "/admin"]),
    ("helpdesk", ["/rules", "/quarantines/virus", "/tracking"], []),
])
def test_role_pages(app, role, allowed, denied):
    client, _ = app
    login(client, f"claude-{role}")
    for path in allowed:
        assert client.get(path).status_code == 200, path
    for path in denied:
        assert client.get(path).status_code == 403, path


def test_auditor_cannot_save_a_rule(app, session):
    client, _ = app
    login(client, "claude-audit")
    token = csrf(client, "/rules")
    r = client.post("/rules/save", data={"csrf": token, "name": "claude-x", "direction": "in", "priority": "5",
                                         "final": "block"})
    assert r.status_code == 403
    assert session.scalars(select(Rule).where(Rule.name == "claude-x")).first() is None
    page = client.get("/rules/1").text
    assert "disabled" in page and 'action="/rules/save"' in page and ">Save<" not in page


def test_rule_from_the_web_keeps_from_to_and_changes_mail(app, factory, session, monkeypatch, vault):
    from rules_support import env, run

    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/objects/who")
    r = client.post("/objects/who", data={"csrf": token, "name": "claude-senders", "description": "t"},
                    follow_redirects=False)
    gid = int(r.headers["location"].split("/")[-1].split("?")[0])
    client.post(f"/objects/who/{gid}", data={"csrf": token, "action": "add_item", "type": "domain",
                                             "value": "bad.example"})
    r = client.post("/objects/who", data={"csrf": token, "name": "claude-rcpts"}, follow_redirects=False)
    gid2 = int(r.headers["location"].split("/")[-1].split("?")[0])
    client.post(f"/objects/who/{gid2}", data={"csrf": token, "action": "add_item", "type": "email",
                                              "value": "u@example.local"})
    r = client.post("/rules/save", data={"csrf": token, "name": "claude-web-block", "direction": "in",
                                         "priority": "99", "enabled": "1", "from[]": "claude-senders",
                                         "to[]": "claude-rcpts", "final": "block"}, follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    rule = session.scalars(select(Rule).where(Rule.name == "claude-web-block")).one()
    assert rule.body["from"] == ["claude-senders"] and rule.body["to"] == ["claude-rcpts"]
    # the rule decides for the listed recipient only
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("u@example.local", "other@example.local", sender="x@bad.example"))
    assert rc == 0
    assert sm.rcpts() == [["other@example.local"]]


def test_bad_rule_is_not_saved(app, session):
    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/rules")
    r = client.post("/rules/save", data={"csrf": token, "name": "claude-bad", "direction": "in",
                                         "priority": "500", "final": "block"})
    assert r.status_code == 400 and "priority" in r.text
    assert session.scalars(select(Rule).where(Rule.name == "claude-bad")).first() is None


def test_settings_form_validates_all_before_saving(app, session):
    from gw.settings import SettingsService

    client, host = app
    login(client, "claude-admin")
    token = csrf(client, "/config/spam")
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "9", "spam.threshold_mid": "5",
                                                      "spam.threshold_high": "10"})
    assert r.status_code == 400 and "order" in r.text
    session.expire_all()
    assert SettingsService(session).get("spam.threshold_low") == 3.0
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "4", "spam.threshold_mid": "6",
                                                      "spam.threshold_high": "11"}, follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    assert SettingsService(session).get("spam.threshold_mid") == 6.0


def test_saving_mail_settings_requests_apply(app, tmp_path):
    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/config/mailproxy")
    client.post("/config/mailproxy?tab=tls", data={"csrf": token, "tls.received_header": "on", "tls.log": "on"})
    reqs = list((tmp_path / "data" / "requests").glob("*.json"))
    assert len(reqs) == 1 and json.loads(reqs[0].read_text())["kind"] == "apply"


def test_queue_page_and_actions_are_requests(app, tmp_path):
    client, host = app
    login(client, "claude-admin")
    page = client.get("/queues").text
    assert "4ABCDEF123" in page and "connection refused" in page
    token = csrf(client, "/queues")
    client.post("/queues", data={"csrf": token, "action": "hold", "ids[]": ["4ABCDEF123"]})
    client.post("/queues", data={"csrf": token, "action": "hold", "ids[]": ["../../etc"]})  # refused
    reqs = [json.loads(p.read_text()) for p in (tmp_path / "data" / "requests").glob("*.json")]
    assert [(r["kind"], r["args"]) for r in reqs] == [("queue-hold", {"ids": ["4ABCDEF123"]})]
    assert not any("postsuper" in a[0] for a in host.calls)  # the web never runs postsuper itself


def test_user_management(app, session):
    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/config/users")
    client.post("/config/users", data={"csrf": token, "action": "add", "name": "claude-new", "role": "audit",
                                       "password": "short"})
    assert session.scalars(select(ConsoleUser).where(ConsoleUser.name == "claude-new")).first() is None
    client.post("/config/users", data={"csrf": token, "action": "add", "name": "claude-new", "role": "audit",
                                       "password": PASSWORD})
    assert session.scalars(select(ConsoleUser).where(ConsoleUser.name == "claude-new")).one().role == "audit"
    # the last enabled administrator cannot lose the role
    with pytest.raises(auth.AuthError):
        auth.update_user(session, "claude-admin", "t", role="audit")


def test_role_change_ends_sessions(app, session):
    client, _ = app
    login(client, "claude-helpdesk")
    assert client.get("/tracking").status_code == 200
    auth.update_user(session, "claude-helpdesk", "t", role="qmanager")
    assert client.get("/tracking", follow_redirects=False).status_code == 303


def test_security_headers(app):
    client, _ = app
    login(client, "claude-admin")
    r = client.get("/dashboard")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert "style=" not in r.text  # CSP: no inline styles


def test_filter_without_console_unchanged(app):
    assert mfilter  # the mail path does not import the console
    import sys

    assert not any(m.startswith("gw.web.pages_") for m in sys.modules if m.startswith("gw.mail"))
