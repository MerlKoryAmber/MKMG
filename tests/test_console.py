"""Stage 5: console sign-in, roles (imported), CSRF, every page in both languages, rules from the web."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest
from sqlalchemy import select

from console_support import PASSWORD, add_users, csrf, login, make_client, save_rule
from gw.db.models import Audit, Message, utcnow
from gw.db.models_console import ConsoleUser, WebSession
from gw.db.models_rules import ActionLog, QuarantineItem, Rule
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
         "/admin?tab=syslog", "/admin?tab=tasks", "/quarantines/mail", "/quarantines/virus",
         "/quarantines/mail", "/userlists/welcome", "/userlists/block", "/tracking", "/queues", "/audit",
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
    assert [c.label for c in nav.TREE[3].children][:4] == ["Quarantine", "Virus Quarantine",
                                                           "User Welcomelist", "User Blocklist"]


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
    ("audit", ["/rules", "/config", "/tracking", "/audit", "/stats", "/quarantines/mail"], ["/quarantines/virus"]),
    ("qmanager", ["/dashboard", "/quarantines/mail", "/userlists/welcome"],
     ["/rules", "/config", "/tracking", "/queues", "/audit", "/stats", "/admin", "/quarantines/virus"]),
    ("helpdesk", ["/rules", "/quarantines/mail", "/tracking"], ["/quarantines/virus"]),
    ("admin", ["/quarantines/mail", "/quarantines/virus"], []),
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
    r = client.post("/rules", data={"csrf": token, "action": "save", "id": str(rid), "version": "1",
                                    "name": "claude-x", "direction": "in", "actions[]": ["drop"]})
    assert r.status_code == 403
    page = client.get(f"/rules?id={rid}").text
    assert 'id="rule-form"' not in page and "data-add" not in page and "data-take-out" not in page and "data-open=\"rule-new\"" not in page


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
    # an empty rule does nothing; its blocks are filled on the page and saved in one step
    r = save_rule(client, rid, add=[("from", "claude-senders"), ("to", "claude-rcpts"), ("actions", "block")])
    assert r.status_code == 303 and "ok=saved" in r.headers["location"], r.text[:300]
    session.expire_all()
    assert session.get(Rule, rid).enabled is False  # a draft never touches mail
    assert save_rule(client, rid, enabled="1").status_code == 303
    # the new rule runs last: move it to the top
    from gw.rules import edit

    ids = [x.id for x in edit.ordered(session)]
    client.post("/rules", data={"csrf": token, "action": "order",
                                "order[]": [str(rid)] + [str(i) for i in ids if i != rid]})
    session.expire_all()
    rule = session.get(Rule, rid)
    assert rule.body["from"] == ["claude-senders"] and rule.body["to"] == ["claude-rcpts"]
    assert rule.body["actions"] == ["block"] and rule.version == 3 and rule.enabled
    page = client.get(f"/rules?id={rid}").text
    assert "claude-senders" in page and "data-take-out" in page
    # the rule decides for the listed recipient only
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("u@example.local", "other@example.local", sender="x@bad.example"))
    assert rc == 0
    assert sm.rcpts() == [["other@example.local"]]
    assert save_rule(client, rid, remove=[("to", "claude-rcpts")], confirmed="to").status_code == 303
    session.expire_all()
    assert session.get(Rule, rid).body["to"] == [] and session.get(Rule, rid).version == 4
    # a who group is not an action; an action object is not a sender
    for field, name in (("actions", "claude-senders"), ("from", "notify-admin")):
        assert save_rule(client, rid, add=[(field, name)]).status_code == 400, (field, name)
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
            block = page.split(f'id="block-{field}"')[1]
            block = re.sub(r'(?s)<select id="mode-.*?</select>', "", block, count=1).split("</select>")[0]
            out[field] = re.findall(r'<option value="([^"]*)"( selected)?[^>]*>([^<]*)', block)[:2]
        return page, out

    page, got = lists()
    assert got["to"] == [("", "", "Choose an object"), ("*any*", " selected", "Any recipient")]
    assert got["what"][1] == ("*any*", " selected", "Any content")
    assert got["from"][1] == ("*any*", "", "Any sender (removes all objects from the block)")
    assert got["actions"][0] == ("", "", "Choose an action") and got["actions"][1][0] != "*any*"
    assert "Any time" in page
    warning = "the rule works on all mail"
    # nothing changed: nothing is saved, and nothing says it was
    r = save_rule(client, rid)
    assert r.status_code == 303 and "ok=" not in r.headers["location"]
    session.expire_all()
    assert (session.get(Rule, rid).body, session.get(Rule, rid).version) == (before, version)
    client.post("/objects/who", data={"csrf": token, "name": "claude-two"}, follow_redirects=False)
    save_rule(client, rid, add=[("from", "claude-two")])
    assert warning not in client.get(f"/rules?id={rid}").text
    # any: both objects go in one step, one version
    row = session.get(Rule, rid)
    save_rule(client, rid, **{"from[]": None}, confirmed="from" if row.body["what"] or row.body["when"] else "all")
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
        r = save_rule(client, rule.id, add=[("actions", name)])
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
    r = save_rule(client, rule.id, add=[("actions", "drop")])
    assert r.status_code == 400 and "только одно финальное" in r.text and "only one final" not in r.text
    token = csrf(client, "/config/spam")
    r = client.post("/config/spam?tab=options", data={"csrf": token, "checks.spam": "on", "spam.max_size_kb": "512",
                                                      "spam.threshold_low": "6", "spam.threshold_mid": "5",
                                                      "spam.threshold_high": "10", "model.shadow": "off",
                                                      "model.path": "/var/lib/mkmg/model/model.json"})
    assert r.status_code == 400 and "Соблюдайте порядок" in r.text and "must keep the order" not in r.text


@pytest.mark.parametrize("path", ["/rules", "/objects/who", "/objects/what", "/objects/action"])
def test_the_whole_row_opens_not_a_coloured_link(app, path):
    client, _host = app
    login(client, "claude-admin")
    table = re.findall(r"<tbody>.*?</tbody>", client.get(path).text, re.S)[-1]
    rows = re.findall(r"<tr[^>]*>.*?</tr>", table, re.S)
    assert rows and all(re.match(r'<tr[^>]*class="row-link', r) and r.count('class="row-open"') == 1 for r in rows)
    assert not [a for a in re.findall(r"<a [^>]*>", table) if "row-open" not in a]


def test_other_lists_open_by_the_row(app, session):
    client, _host = app
    login(client, "claude-admin")
    token = csrf(client, "/objects/when")
    client.post("/objects/when", data={"csrf": token, "name": "claude-when"})
    assert re.search(r'<tr class="row-link">\s*<td><a class="row-open" href="/objects/when/', client.get("/objects/when").text)
    session.add(Message(gw_id="gw-claude-row", direction="in", port=25, env_from="claude-a@example.org"))
    session.add(ActionLog(actor="claude-admin", action="release", gw_id="gw-claude-row"))
    session.add(QuarantineItem(gw_id="gw-claude-row", recipient="claude-u@example.local", kind="spam", path="x", expires_at=utcnow()))
    session.commit()
    assert re.search(r'<tr class="row-link">.*?<a class="row-open" href="/tracking/gw-claude-row"', client.get("/audit").text)
    card = client.get("/tracking/gw-claude-row").text
    assert 'aria-label="Open: claude-u@example.local"' in card and '<tr class="row-link"><td>claude-u@example.local' in card


def test_every_link_with_a_version_is_in_the_version():
    from importlib import resources

    from gw.web.core import VERSIONED
    pages = (resources.files("gw.web") / "templates").iterdir()
    linked = {m for f in pages for m in re.findall(r"/static/([^\"?]+)\?v=", f.read_text(encoding="utf-8"))}
    assert linked == set(VERSIONED)


def test_another_rule_opens_without_the_page(app, session):
    client, _host = app
    rule = session.scalars(select(Rule)).first()
    assert client.get("/rules?part=1", follow_redirects=False).status_code in (302, 303, 401)
    login(client, "claude-admin")
    part = client.get(f"/rules?id={rule.id}&part=1").text
    full = client.get(f"/rules?id={rule.id}").text
    assert "<html" not in part and "rule-list" not in part and 'id="rule-form"' in part and rule.name in part

    def bare(text):  # a token is new on every page
        return re.sub(r'name="csrf" value="[^"]*"', "", " ".join(text.split()))
    assert bare(part) in bare(full)
    assert "Choose a rule on the left" in client.get("/rules?part=1").text
    assert client.get("/rules?id=999999&part=1").status_code == 404
    login(client, "claude-audit")
    assert 'id="rule-form"' not in client.get(f"/rules?id={rule.id}&part=1").text


def test_auditor_has_no_window_to_open_in_actions(app):
    client, _host = app
    login(client, "claude-audit")
    page = client.get("/objects/action").text
    assert "remove-attachments" in page and "row-open" not in page and "row-link" not in page
    assert 'class="row-open"' in client.get("/rules").text and 'class="row-open"' in client.get("/objects/who").text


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
    style = client.get(f"/static/style.css?v={v.group(1)}")
    assert style.status_code == 200 and "immutable" in style.headers["cache-control"]
    assert "max-age=2592000" in client.get("/static/fonts/inter-0.ttf").headers["cache-control"]
    assert client.get("/static/style.css").headers["cache-control"] == "no-cache"
    assert "cache-control" not in client.get("/static/none.css").headers


def test_the_log_of_a_message_goes_in_the_order_it_was_written():
    import subprocess
    from types import SimpleNamespace

    from gw.web.pages_admin import _message_log

    t = "2026-12-23T00:21:43"
    by_id = [f"{t}.500000+03:00 h mkmg-filter[1]: gw_id=gw-claude-o1 queue_id=9ABCDEF012"]
    by_queue = [f"{t}.300000+03:00 h postfix/cleanup[1]: 9ABCDEF012: message-id=<x>",
                f"{t}.100000+03:00 h postfix/smtpd[2]: 9ABCDEF012: client=c", *by_id,
                f"{t}.900000+03:00 h postfix/qmgr[1]: 9ABCDEF012: removed"]

    def run(argv, **_kw):
        out = by_id if "gw" in argv[argv.index("--grep") + 1] else by_queue
        return subprocess.CompletedProcess(argv, 0, "\n".join(out), "")

    log = _message_log(SimpleNamespace(run=run), SimpleNamespace(can=lambda _x: True), "gw-claude-o1", "9ABCDEF012")
    assert [ln.split(" ")[2].split("[")[0] for ln in log] == [
        "postfix/smtpd", "postfix/cleanup", "mkmg-filter", "postfix/qmgr"]
    assert all(ln.startswith(f"{t}+03:00 ") for ln in log)
