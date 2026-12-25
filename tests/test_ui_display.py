"""What a person sees on the pages: words instead of stored values, a page instead of JSON, nothing glued."""

from __future__ import annotations

import json

import pytest
import yaml

import gw
from console_support import add_users, csrf, login, make_client
from gw.db.models import Audit
from gw.db.models_console import ConsoleUser
from gw.db.models_rules import ObjectGroup
from gw.rules import store
from gw.web import labels
from gw.web.starter_texts import DESCRIPTIONS

HTML = {"accept": "text/html,application/xhtml+xml"}


@pytest.fixture()
def client(engine, starter, vault, tmp_path):
    add_users(starter)
    starter.commit()
    c, _host = make_client(engine, vault, tmp_path)
    assert login(c, "claude-admin", lang="ru").status_code == 303
    return c


def test_an_unknown_address_opens_a_page_not_json(client):
    r = client.get("/no-such-page", headers=HTML)
    assert r.status_code == 404 and "Страница не найдена" in r.text and "sidebar-nav" in r.text
    assert client.get("/no-such-page", headers={"accept": "application/json"}).json() == {"detail": "Not Found"}
    client.cookies.clear()
    r = client.get("/no-such-page", headers=HTML)  # nobody signed in: no menu, still a page
    assert r.status_code == 404 and "<html" in r.text and "/audit" not in r.text
    assert gw.__version__ not in r.text.split("<body")[1]
    r = client.post("/tracking", headers=HTML)
    assert r.status_code == 405 and r.headers["allow"] == "GET"
    assert client.get("/static/none.css", headers=HTML).json() == {"detail": "Not Found"}


def test_an_unknown_message_says_so(client):
    r = client.get("/tracking/gw-claude-none", headers=HTML, follow_redirects=False)
    assert r.status_code == 404 and "Письмо не найдено" in r.text and 'href="/tracking"' in r.text


@pytest.mark.parametrize(("key", "stored", "shown"), [
    ("checks.spam", "on", "Включено"),
    ("mail.relay_domains", "a.example b.example", "a.example, b.example"),
    ("mail.inbound_next_hop", "[mail.example.local]:25", "mail.example.local:25"),
    ("tls.domains", "partner.example=verify/encrypt",
     "partner.example: Шифрование и проверка сертификата / Шифрование"),
    ("mail.transports", "a.example=[10.0.0.5]:2525", "a.example → 10.0.0.5:2525"),
    ("mail.transports", "a.example=mx.example", "a.example → mx.example:25 (поиск MX)"),
    ("dnsbl.sites", "zen.spamhaus.org=127.0.0.[2..11]*3", "zen.spamhaus.org (127.0.0.[2..11], вес 3)"),
    ("mail.relay_domains.comments", json.dumps({"a.example": "branch"}), "a.example: branch"),
    ("mail.relay_domains", "", "не задан"),
])
def test_the_audit_shows_a_setting_as_its_page_does(key, stored, shown):
    from gw.settings.registry import REGISTRY

    if key not in REGISTRY:
        pytest.fail(f"no setting {key}")
    (was, _), (now, _) = labels.audit_pair("setting.set", None, json.dumps(stored), "ru", key)
    assert (was, now.lower()) == ("", shown.lower())


def test_the_audit_survives_what_it_cannot_read():
    assert labels.setting_value("mail.relay_domains", "{broken", "ru")[0] == "{broken"
    assert labels.setting_value("removed.setting", '"x"', "ru")[0] == '"x"'
    short, full = labels.setting_value("mail.relay_domains",
                                       json.dumps(" ".join(f"d{i}.example" for i in range(40))), "ru")
    assert len(short) < 130 and "d39.example" in full


def test_a_changed_setting_has_no_quotes_or_codes_in_the_audit_page(client):
    r = client.post("/config/mailproxy?tab=tls", data={"csrf": csrf(client), "tls.log": "on"},
                    follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/audit").text
    row = page.split("<tbody>")[1].split("</tr>")[0]
    assert "Включено" in row and "&#34;" not in row and ">on<" not in row
    # the groups of the starter set: objects in words
    assert "Проверка SPF не пройдена" in page and "type=spf" not in page and "Вид: what" not in page


def test_every_description_of_the_starter_set_is_translated(client, session):
    groups = yaml.safe_load(store.starter_text())["groups"]
    assert {g["description"] for g in groups if g.get("description")} == DESCRIPTIONS
    page = client.get("/objects/what").text
    assert "ClamAV нашёл вирус." in page and "ClamAV found" not in page
    g = session.query(ObjectGroup).filter_by(name="virus").one()
    url = f"/objects/what/{g.id}"
    assert 'value="ClamAV нашёл вирус."' in client.get(url).text

    def save(text):
        r = client.post(url, data={"csrf": csrf(client), "action": "save", "name": "virus", "mode": "any",
                                   "description": text}, follow_redirects=False)
        assert r.status_code == 303
        session.expire_all()
        return session.get(ObjectGroup, g.id).description

    assert save("ClamAV нашёл вирус.") == "ClamAV found a virus."  # nothing typed: nothing changed
    client.post("/lang", data={"csrf": csrf(client), "lang": "en"})  # in another tab, the form is still Russian
    assert save("ClamAV нашёл вирус.") == "ClamAV found a virus."
    assert save("Свое описание") == "Свое описание"


def group(kind, items):
    return json.dumps({"name": "g", "kind": kind, "items": items, "description": "", "mode": "any"})


@pytest.mark.parametrize(("kind", "was", "now", "words"), [
    ("action", ("notify", {"to": "__ADMIN__"}), ("notify", {"to": "__SENDER__"}), ("администратор", "отправител")),
    ("action", ("header", {"field": "X-A", "value": "1"}), ("header", {"field": "X-A", "value": "2"}), ("1", "2")),
    ("action", ("bcc", {"to": "a@x.example", "original": False}), ("bcc", {"to": "b@x.example", "original": False}),
     ("a@x.example", "b@x.example")),
    ("action", ("disclaimer", {"text": "x" * 200 + "old", "separator": True}),
     ("disclaimer", {"text": "x" * 200 + "new", "separator": True}), ("old", "new")),
    ("what", ("header", {"field": "X-A", "regex": "one"}), ("header", {"field": "X-A", "regex": "two"}),
     ("one", "two")),
    ("when", ("timeframe", {"days": [9]}), ("timeframe", {"days": [1], "start": "00:00", "end": "24:00"}), ("9", "00:00")),
])
def test_the_audit_never_hides_what_changed_in_an_object(kind, was, now, words):
    pair = labels.audit_pair("group.set", *(group(kind, [{"type": t, "value": v}]) for t, v in (was, now)), "ru")
    for shown, word in zip(pair, words, strict=True):
        assert word in " ".join(shown).lower()


@pytest.mark.parametrize("raw", ["[1]", "{", "null", '"x"', "7", '{"modes": {"from": ["x"]}}', "{}"])
@pytest.mark.parametrize("action", ["login.failed", "login.api.failed", "terminal.close", "api.key.add", "group.set",
                                    "rule.set", "setting.set", "user.set"])
def test_no_damaged_line_closes_the_audit(client, session, action, raw):
    session.add(Audit(actor="claude-x", action=action, object="mail.transports", old_value=raw, new_value=raw))
    session.commit()
    assert client.get("/audit").status_code == 200


def test_an_auditor_sees_accounts_without_windows(client):
    client.cookies.clear()
    login(client, "claude-audit", lang="ru")
    page = client.get("/config/users").text
    assert "claude-admin" in page and "data-open=" not in page and "data-dialog=" not in page


def test_the_window_of_an_account_saves_every_field(client, session):
    page = client.get("/config/users").text
    window = page.split('data-dialog="user-claude-audit"')[1].split("</form>")[0]
    for name in ("csrf", "action", "name", "role", "enabled", "comment", "password", "second_factor", "mfa_login"):
        assert f'name="{name}"' in window
    r = client.post("/config/users", follow_redirects=False, data={
        "csrf": csrf(client), "action": "update", "name": "claude-audit", "role": "helpdesk", "enabled": "1",
        "comment": "claude-note", "password": "", "mfa_login": "claude-other"})
    assert r.status_code == 303
    session.expire_all()
    u = session.query(ConsoleUser).filter_by(name="claude-audit").one()
    assert (u.role, u.enabled, u.comment, u.mfa_login) == ("helpdesk", True, "claude-note", "claude-other")


def test_an_account_is_edited_in_a_window_not_in_its_cell(client):
    page = client.get("/config/users").text
    for role in ("admin", "audit"):
        assert page.count(f'data-open="user-claude-{role}"') == 2  # the row and its button
        assert page.count(f'data-dialog="user-claude-{role}"') == 1
    table = page.split("<tbody>")[1].split("</tbody>")[0]
    assert "<select" not in table and "<input type=\"text\"" not in table
