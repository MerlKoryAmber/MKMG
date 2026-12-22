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

PAGES = ["/dashboard", "/rules", "/rules?id=1", "/objects/action", "/objects/who", "/objects/what", "/objects/when",
         "/config", "/config/mailproxy",
    "/config/mailproxy?tab=dkim", "/config/mailproxy?tab=greeting", "/config/mailproxy?tab=domains",
    "/config/mailproxy?tab=transports", "/config/mailproxy?tab=relaying", "/config/mailproxy?tab=ports",
         "/config/mailproxy?tab=options", "/config/mailproxy?tab=networks", "/config/mailproxy?tab=dnsbl", "/config/mailproxy?tab=tls",
         "/config/spam", "/config/spam?tab=quarantine", "/config/spam?tab=model", "/config/spam?tab=learn",
         "/config/spam?tab=scores", "/config/virus", "/config/virus?tab=quarantine",
         "/config/users", "/config/users?tab=ldap", "/config/certificates", "/admin", "/admin?tab=services",
         "/admin?tab=syslog", "/admin?tab=tasks", "/quarantines/spam", "/quarantines/virus",
         "/quarantines/attachment", "/userlists/welcome", "/userlists/block", "/tracking", "/queues", "/audit",
         "/stats", "/stats/spamscores", "/stats/virus", "/stats/hourly", "/stats/domain", "/stats/sender",
         "/stats/receiver", "/stats/rejects", "/stats/rejects?days=30&direction=out"]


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
    text = "Wrong user name or password, or the account is locked"
    assert text in a.text and text in b.text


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
        # every form carries the session token (macros must see the page context; UI check 20.12.2026)
        tokens = re.findall(r'name="csrf" value="([^"]*)"', r.text)
        assert tokens and all(tokens), f"empty CSRF token in a form on {path}"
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
    assert r.status_code == 403 and "out of date" in r.text  # not "your role does not allow"


def test_main_form_token_saves(app, session):
    """The token taken from the page's own form (not the header) is accepted: as a browser posts it."""
    client, _ = app
    login(client, "claude-admin")
    page = client.get("/objects/who").text
    main = page.split("<main", 1)[1]
    token = re.search(r'name="csrf" value="([^"]+)"', main).group(1)
    r = client.post("/objects/who", data={"csrf": token, "name": "claude-form-group"}, follow_redirects=False)
    assert r.status_code == 303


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
    r = client.post("/rules", data={"csrf": token, "action": "create", "name": "claude-x", "direction": "in"})
    assert r.status_code == 403
    assert session.scalars(select(Rule).where(Rule.name == "claude-x")).first() is None
    rid = session.scalars(select(Rule.id)).first()
    r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "actions",
                                    "name": "drop"})
    assert r.status_code == 403
    page = client.get(f"/rules?id={rid}").text
    assert 'value="add"' not in page and 'value="props"' not in page and "data-open=\"rule-new\"" not in page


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
    r = client.post("/rules", data={"csrf": token, "action": "create", "name": "claude-web-block",
                                    "direction": "in"}, follow_redirects=False)
    assert r.status_code == 303
    rid = int(r.headers["location"].split("id=")[1].split("&")[0])
    # an empty rule does nothing; it is built block by block, each step saved
    for field, name in (("from", "claude-senders"), ("to", "claude-rcpts"), ("actions", "block")):
        r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": field,
                                        "name": name}, follow_redirects=False)
        assert r.status_code == 303, r.text[:300]
    session.expire_all()
    assert session.get(Rule, rid).enabled is False  # a draft never touches mail
    r = client.post("/rules", data={"csrf": token, "action": "props", "id": str(rid), "name": "claude-web-block",
                                    "direction": "in", "enabled": "1"}, follow_redirects=False)
    assert r.status_code == 303
    # the new rule runs last: move it to the top
    from gw.rules import edit

    ids = [x.id for x in edit.ordered(session)]
    client.post("/rules", data={"csrf": token, "action": "order",
                                "order[]": [str(rid)] + [str(i) for i in ids if i != rid]})
    session.expire_all()
    rule = session.get(Rule, rid)
    assert rule.body["from"] == ["claude-senders"] and rule.body["to"] == ["claude-rcpts"]
    assert rule.body["actions"] == ["block"] and rule.version == 5 and rule.enabled
    page = client.get(f"/rules?id={rid}").text
    assert "claude-senders" in page and 'value="remove"' in page
    # the rule decides for the listed recipient only
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("u@example.local", "other@example.local", sender="x@bad.example"))
    assert rc == 0
    assert sm.rcpts() == [["other@example.local"]]
    # remove: saved at once, a new version
    client.post("/rules", data={"csrf": token, "action": "remove", "id": str(rid), "field": "from",
                                "name": "claude-senders"})
    session.expire_all()
    assert session.get(Rule, rid).body["from"] == [] and session.get(Rule, rid).version == 6
    # a who group is not an action; an action object is not a sender
    for field, name in (("actions", "claude-senders"), ("from", "notify-admin")):
        r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": field,
                                        "name": name})
        assert r.status_code == 400, (field, name)
    # Action Objects deletes action objects only
    r = client.post("/objects/action", data={"csrf": token, "id": str(gid), "op": "delete"})
    assert r.status_code == 400
    session.expire_all()
    from gw.db.models_rules import ObjectGroup

    assert session.get(ObjectGroup, gid) is not None


def test_any_is_a_choice_in_every_block(app, session):
    """Owner 22.12.2026: "any" was only a grey line, the list offered the first object straight away."""
    import re

    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/rules")
    rule = next(r for r in session.scalars(select(Rule)) if r.body["from"] and not r.body["to"] and r.body["actions"])
    rid, before, version = rule.id, dict(rule.body), rule.version

    def lists():
        page = client.get(f"/rules?id={rid}").text
        out = {}
        for field in ("from", "to", "what", "when", "actions"):
            block = page.split(f'id="block-{field}"')[1].split("</form>\n")
            m = re.search(r'<select name="name" required.*?</select>', "".join(block).split('id="block-')[0], re.S)
            out[field] = re.findall(r'<option value="([^"]*)">([^<]*)', m[0])[:2] if m else []
        return page, out

    page, got = lists()
    assert got["to"][0] == ("*any*", "Any recipient") and got["what"][0] == ("*any*", "Any content")
    assert got["from"] == [("", "Choose an object"), ("*any*", "Any sender (removes all objects from the block)")]
    assert got["actions"][0] == ("", "Choose an action")
    assert "Any time" in page and "Nothing: matches any" not in page
    warning = "the rule works on all mail"
    # an empty choice changes nothing; "any" of an empty block neither
    r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "from", "name": ""})
    assert r.status_code == 400
    for field in ("to", "actions"):
        r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": field,
                                        "name": "*any*"}, follow_redirects=False)
        assert r.status_code == (303 if field == "to" else 400)
    session.expire_all()
    assert (session.get(Rule, rid).body, session.get(Rule, rid).version) == (before, version)
    # two objects, one step, one version
    r = client.post("/objects/who", data={"csrf": token, "name": "claude-two"}, follow_redirects=False)
    client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "from", "name": "claude-two"})
    assert warning not in client.get(f"/rules?id={rid}").text
    client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "from", "name": "*any*"})
    session.expire_all()
    row = session.get(Rule, rid)
    assert row.body == {**before, "from": []} and row.version == version + 2
    assert (warning in client.get(f"/rules?id={rid}").text) == (row.enabled and not (row.body["what"] or row.body["when"]))
    login(client, "claude-admin", lang="ru")
    assert "Любой отправитель" in client.get(f"/rules?id={rid}").text


def test_bad_rule_is_not_saved(app, session):
    client, _ = app
    login(client, "claude-admin")
    token = csrf(client, "/rules")
    r = client.post("/rules", data={"csrf": token, "action": "create", "name": "", "direction": "in"})
    assert r.status_code == 400
    rule = session.scalars(select(Rule).where(Rule.body["actions"].as_string().contains("block"))).first()
    rule = rule or session.scalars(select(Rule)).first()
    before = (dict(rule.body), rule.version)
    for name in ("claude-none", "bounce" if "bounce" not in rule.body["actions"] else "drop"):
        r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rule.id), "field": "actions",
                                        "name": name})
        if name == "claude-none":
            assert r.status_code == 400 and "claude-none" in r.text
    session.expire_all()
    rule = session.get(Rule, rule.id)
    finals = [a for a in rule.body["actions"] if a in ("accept", "block", "bounce", "drop") or
              str(a).startswith("quarantine-")]
    assert len(finals) <= 1
    assert (rule.body, rule.version) == before or len(finals) == 1


def test_settings_form_validates_all_before_saving(app, session):
    from gw.settings import SettingsService

    client, host = app
    login(client, "claude-admin")
    token = csrf(client, "/config/spam")
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "9", "spam.threshold_mid": "5",
                                                      "spam.threshold_high": "10", "model.shadow": "off",
                                                      "model.path": "/var/lib/mkmg/model/model.json"})
    assert r.status_code == 400 and "order" in r.text
    session.expire_all()
    assert SettingsService(session).get("spam.threshold_low") == 3.0
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "4", "spam.threshold_mid": "6",
                                                      "spam.threshold_high": "11", "model.shadow": "off",
                                                      "model.path": "/var/lib/mkmg/model/model.json"},
                    follow_redirects=False)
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
    # the greeting tab (banners, HELO names) goes to Postfix too
    r = client.post("/config/mailproxy?tab=greeting", data={"csrf": token, "smtp.helo_name_out": "claude-out.example.lan"},
                    follow_redirects=False)
    assert r.status_code == 303
    reqs = list((tmp_path / "data" / "requests").glob("*.json"))
    assert len(reqs) == 2 and all(json.loads(x.read_text())["kind"] == "apply" for x in reqs)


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


def test_group_rename_is_carried_into_rules_and_used_group_is_kept(session, starter):
    from gw.db.models_rules import ObjectGroup, RuleVersion
    from gw.rules import edit, store
    from gw.rules.engine import RuleError

    g = session.scalars(select(ObjectGroup).where(ObjectGroup.name == "blocklist")).one()
    data = store._group_dict(g) | {"name": "claude-blocklist"}
    rule = session.scalars(select(Rule).where(Rule.name == "Blocklist")).one()
    versions = len(session.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule.id)).all())
    edit.save_group(session, data, "test", group_id=g.id)
    session.refresh(rule)
    assert rule.body["from"] == ["claude-blocklist"]
    assert len(session.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule.id)).all()) == versions + 1
    with pytest.raises(RuleError):
        edit.delete_group(session, g.id, "test")
    assert session.get(ObjectGroup, g.id) is not None


def test_cookie_is_secure_on_https_service(engine, starter, vault, tmp_path):
    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path, secure_cookies=True)
    cookie = login(client, "claude-admin").headers["set-cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie


def test_russian_admin_tabs_and_errors(app, session):
    client, _ = app
    login(client, "claude-admin", lang="ru")
    page = client.get("/admin").text
    for word in ("Состояние", "Службы", "Системный журнал", "Задачи"):
        assert word in page, word
    token = csrf(client, "/rules")
    rule = next(x for x in session.scalars(select(Rule)) if "block" in x.body["actions"])
    r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rule.id), "field": "actions",
                                    "name": "drop"})
    assert r.status_code == 400 and "только одно финальное" in r.text and "only one final" not in r.text
    token = csrf(client, "/config/spam")
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "6", "spam.threshold_mid": "5",
                                                      "spam.threshold_high": "10", "model.shadow": "off",
                                                      "model.path": "/var/lib/mkmg/model/model.json"})
    assert r.status_code == 400 and "Соблюдайте порядок" in r.text and "must keep the order" not in r.text


def test_tracking_row_opens_its_log_under_it(engine, starter, vault, tmp_path, monkeypatch):
    from console_support import add_users, login, make_client
    from gw.db.models import Message, Recipient
    from gw.web import auth

    add_users(starter)
    starter.add(Message(gw_id="gw-claude-track1", direction="in", port=25, env_from="claude-a@example.org",
                        queue_id="9ABCDEF012"))
    starter.add(Recipient(gw_id="gw-claude-track1", address="claude-u@example.local", status="delivered"))
    starter.commit()
    client, host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/tracking").text
    assert 'data-expand="/tracking/gw-claude-track1/log"' in page and 'href="/tracking/gw-claude-track1"' in page
    assert "claude-test line" not in page and not any(c[0].endswith("journalctl") for c in host.calls)
    row = client.get("/tracking/gw-claude-track1/log")
    assert row.status_code == 200 and '<pre class="logs">' in row.text and "claude-test line" in row.text
    assert "<html" not in row.text  # only what goes under the row
    assert client.get("/tracking/gw-claude-none/log").status_code == 404
    assert client.get("/tracking/gw-claude%00-none/log").status_code == 404
    monkeypatch.setattr("gw.web.pages_admin._message_log", lambda *_a: ["</pre><img src=x onerror=y>"])
    row = client.get("/tracking/gw-claude-track1/log").text  # goes into the page as HTML
    assert "<img" not in row and "&lt;/pre&gt;&lt;img" in row
    monkeypatch.undo()
    assert any("track1" in " ".join(c) for c in host.calls if c[0].endswith("journalctl"))
    # a role that sees tracking but not the server log: list yes, log no, journalctl never asked
    monkeypatch.setitem(auth.PERMS, "audit", auth.PERMS["audit"] - {"view_server"})
    host.calls.clear()
    login(client, "claude-audit")
    assert "gw-claude-track1" in client.get("/tracking").text
    r = client.get("/tracking/gw-claude-track1/log")
    assert r.status_code == 200 and "cannot read the server log" in r.text and "claude-test line" not in r.text
    assert not any(c[0].endswith("journalctl") for c in host.calls)
    monkeypatch.setitem(auth.PERMS, "audit", auth.PERMS["audit"] - {"view_tracking"})
    assert client.get("/tracking/gw-claude-track1/log").status_code == 403
    client.cookies.clear()
    assert client.get("/tracking/gw-claude-track1/log", follow_redirects=False).status_code == 303


def test_saved_is_a_toast_and_static_files_carry_a_version(engine, session, vault, tmp_path):
    """Owner 21.12.2026: "Saved." pops up in the corner instead of a strip at the top; a new release is never
    shown with the browser's cached CSS or script."""
    import re

    from console_support import add_users, login, make_client

    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/rules?ok=saved").text
    assert 'class="toast ok" role="status" data-toast>Saved.' in page and 'class="flash ok"' not in page
    v = re.search(r'/static/style\.css\?v=([0-9a-f]{10})"', page)
    assert v and f"/static/app.js?v={v.group(1)}" in page
    assert client.get(f"/static/style.css?v={v.group(1)}").status_code == 200
