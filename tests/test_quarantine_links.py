"""Quarantine by a link from a letter, letters as templates (ADR-0035)."""

import email
import os
import re
from datetime import UTC, datetime, timedelta
from email import policy

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw.db.models import AdAddress, AdSyncState, Audit
from gw.db.models_console import UserList, WebSession
from gw.db.models_rules import ActionLog, QuarantineItem
from gw.quarantine import letters, links, report
from gw.quarantine import store as qstore
from gw.settings import SettingsService
from gw.settings.registry import get_def
from gw.web import pages_link
from rules_support import ad_rule

BASE = "https://gw.example.local:8006"
LETTERS_PAGE = "/config/spam/letters"


def behind_us(s):
    s.set("mail.relay_domains", "example.local", "test")


@pytest.fixture()
def app(engine, starter, vault, tmp_path, monkeypatch):
    add_users(starter)
    s = SettingsService(starter)
    s.set("quarantine.public_url", BASE, "test")
    behind_us(s)
    monkeypatch.setattr(pages_link, "LETTERS", pages_link._Letters())
    return make_client(engine, vault, tmp_path)


def put(session, vault, rcpt="u@example.local", kind="spam", sender="news@shop.example", subject="Sale", n=1):
    gw_id = f"gw-{rcpt[0]}{kind[0]}{n}"
    qstore.put(session, vault, gw_id, b"Subject: x\n\nbody\n", [(rcpt, kind)], sender, subject, 6.0)
    return session.scalars(select(QuarantineItem).where(QuarantineItem.gw_id == gw_id)).one()


def mailbox_link(session, vault, address="u@example.local"):
    return links.portal_url(SettingsService(session), vault.key, address).removeprefix(BASE)


def enter(client, session, vault, address="u@example.local"):
    path = mailbox_link(session, vault, address)
    return client.post(path, follow_redirects=False)


# --- signatures ----------------------------------------------------------------------------------------------
def test_mailbox_tokens():
    key, soon = os.urandom(32), datetime.now(UTC) + timedelta(days=1)
    for address in ("u@example.local", "ящик@example.local", "a.b.c@example.local"):
        tok = links.make_mailbox_token(key, address, soon)
        assert links.check_mailbox_token(key, tok) == address
        assert links.check_mailbox_token(os.urandom(32), tok) is None
        assert links.check_token(key, tok) is None
        name, stamp, sig = tok.split(".")
        assert links.check_mailbox_token(key, f"{name}.{int(stamp) + 1}.{sig}") is None
        other = links.make_mailbox_token(key, "x@example.local", soon).split(".")[0]
        assert links.check_mailbox_token(key, f"{other}.{stamp}.{sig}") is None
    old = links.make_mailbox_token(key, "u@example.local", datetime.now(UTC) - timedelta(seconds=1))
    assert links.check_mailbox_token(key, old) is None


@pytest.mark.parametrize("token", ["", "1", "a.b", "..", "1.1.ж", "1.99999999999999999999999.x", "!!.1.x", "/w.1.x",
                                   "MQ.99999999999999999999.x"], ids=range(9))
def test_garbage_is_no_token(token):
    assert links.check_token(b"k", token) is None and links.check_mailbox_token(b"k", token) is None


# --- signing in ----------------------------------------------------------------------------------------------
def test_link_opens_only_its_mailbox(app, session, factory, vault):
    client, _host = app
    mine, other = put(session, vault), put(session, vault, "z@example.local", subject="Not yours")
    virus = put(session, vault, kind="virus", subject="Bad", n=2)
    page = client.get(mailbox_link(session, vault))
    assert page.status_code == 200 and "u@example.local" in page.text and "data-send-now" in page.text
    assert not session.scalars(select(WebSession)).all()  # opening the address signs nobody in
    r = enter(client, session, vault)
    assert r.status_code == 303 and r.headers["location"] == "/portal"
    home = client.get("/portal").text
    assert "Sale" in home and "Not yours" not in home and "Bad" not in home
    token = csrf(client, "/portal")
    ids = [str(other.id), str(virus.id)]
    client.post("/portal/q", data={"csrf": token, "action": "delete", "ids[]": ids})
    assert client.get(f"/portal/q/{other.id}", follow_redirects=False).status_code == 303
    client.post("/portal/q", data={"csrf": token, "action": "release", "ids[]": [str(mine.id)]})
    client.post("/portal/lists/welcome", data={"csrf": token, "action": "add", "pattern": "friend.example"})
    with factory() as s:
        state = {i.id: i.state for i in s.scalars(select(QuarantineItem))}
        assert state == {mine.id: "released", other.id: "held", virus.id: "held"}
        assert s.scalars(select(ActionLog.actor)).all() == ["link:u@example.local"]
        assert [(x.owner, x.pattern) for x in s.scalars(select(UserList))] == [("u@example.local", "friend.example")]
    assert client.get("/dashboard", follow_redirects=False).headers["location"].startswith("/login")
    assert "friend.example" in client.get("/portal/lists/welcome").text


def test_other_lists_are_neither_shown_nor_removed(app, session, factory, vault):
    from gw.rules import userlists

    other = userlists.add(session, "z@example.local", "welcome", "secret.example", "test").id
    client, _host = app
    enter(client, session, vault)
    assert "secret.example" not in client.get("/portal/lists/welcome").text
    client.post("/portal/lists/welcome",
                data={"csrf": csrf(client, "/portal/lists/welcome"), "action": "delete", "id": str(other)})
    with factory() as s:
        assert s.get(UserList, other) is not None


def test_a_link_shows_the_entries_of_the_mailbox_but_takes_off_only_its_own(app, session, factory, vault):
    from gw.rules import userlists

    dn = "cn=u,ou=people,dc=example,dc=local"
    for address in ("u@example.local", "alias@example.local"):
        session.add(AdAddress(address=address, synced_at=datetime.now(UTC), owner_dn=dn))
    session.commit()
    whole = userlists.add(session, dn, "block", "whole.example", "test").id
    own = userlists.add(session, "u@example.local", "block", "own.example", "test").id
    client, _host = app
    enter(client, session, vault)
    page = client.get("/portal/lists/block").text
    assert "whole.example" in page and f'name="id" value="{own}"' in page and f'name="id" value="{whole}"' not in page
    for i in (whole, own):
        client.post("/portal/lists/block", data={"csrf": csrf(client, "/portal/lists/block"), "action": "delete",
                                                 "id": str(i)})
    with factory() as s:
        assert s.get(UserList, whole) is not None and s.get(UserList, own) is None


def test_address_in_another_case_is_the_same_mailbox(app, session, vault):
    client, _host = app
    put(session, vault, "User@Example.local", subject="Mixed")
    enter(client, session, vault, "User@Example.local")
    assert "Mixed" in client.get("/portal").text


def test_wrong_and_revoked_links(app, session, vault):
    client, _host = app
    item = put(session, vault)
    s = SettingsService(session)
    one = links.item_urls(s, vault.key, item)["release"].removeprefix(BASE)
    path = mailbox_link(session, vault)
    for bad in (path[:-2] + "xx", "/quarantine/open/abc", "/quarantine/open/1.2.3"):
        assert client.get(bad).status_code == 404 and client.post(bad).status_code == 404
    assert client.get(one).status_code == 200
    enter(client, session, vault)
    assert client.get("/portal/q", follow_redirects=False).status_code == 200
    portal = client.cookies.get("mkmg_session")
    client.cookies.clear()
    login(client, "claude-admin")
    page = client.get("/config/spam?tab=quarantine").text
    assert "Revoke all links" in page
    r = client.post("/config/spam/revoke-links", data={"csrf": csrf(client)}, follow_redirects=False)
    assert r.headers["location"].endswith("ok=revoked")
    assert client.get("/dashboard").status_code == 200  # the administrator stays
    assert client.get(one).status_code == 404 and client.get(path).status_code == 404
    client.cookies.clear()
    client.cookies.set("mkmg_session", portal)
    assert client.get("/portal", follow_redirects=False).headers["location"] == "/portal/login"
    session.expire_all()
    assert client.get(mailbox_link(session, vault)).status_code == 200  # a new letter has a working link


def test_only_an_administrator_revokes(app, session):
    client, _host = app
    login(client, "claude-helpdesk")
    r = client.post("/config/spam/revoke-links", data={"csrf": csrf(client)})
    assert r.status_code == 403
    session.expire_all()
    assert SettingsService(session).get(links.SERIES) == ""


def test_links_turned_off(app, session, vault):
    client, _host = app
    item = put(session, vault)
    s = SettingsService(session)
    one, path = links.item_urls(s, vault.key, item)["delete"].removeprefix(BASE), mailbox_link(session, vault)
    enter(client, session, vault)
    s.set("quarantine.link_login", "off", "test")
    assert client.get("/portal", follow_redirects=False).headers["location"] == "/portal/login"
    assert client.get(one).status_code == 404 and client.post(path).status_code == 404
    text = report.compose("u@example.local", [item], s, vault.key).decode()
    assert f"{BASE}/portal/login" in text and "/quarantine/" not in text
    s.set("web.portal", "off", "test")
    assert "https://" not in report.compose("u@example.local", [item], s, vault.key).decode()


def test_console_sign_in_is_not_lost_silently(app, session, vault):
    client, _host = app
    login(client, "claude-admin")
    page = client.get(mailbox_link(session, vault)).text
    assert "data-send-now" not in page and "ends that sign-in" in page
    # after a click in web mail the browser keeps the strict cookie back on the GET and sends it with the POST
    path, cookie = mailbox_link(session, vault), client.cookies.get("mkmg_session")
    client.cookies.clear()
    assert "data-send-now" in client.get(path).text
    client.cookies.set("mkmg_session", cookie)
    r = client.post(path, follow_redirects=False)
    assert r.status_code == 200 and "ends that sign-in" in r.text and "data-send-now" not in r.text
    assert client.get("/dashboard").status_code == 200
    assert client.post(path, data={"replace": "1"}, follow_redirects=False).headers["location"] == "/portal"


@pytest.mark.parametrize("headers", [{"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                                     {"Origin": "https://evil.example"}, {"Origin": "null"}])
def test_a_form_on_another_site_signs_nobody_in(app, session, vault, headers):
    client, _host = app
    path = mailbox_link(session, vault)
    r = client.post(path, headers=headers, follow_redirects=False)
    assert r.status_code == 200 and "data-send-now" not in r.text and not session.scalars(select(WebSession)).all()
    r = client.post(path, headers={"Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert r.headers["location"] == "/portal"


def test_a_foreign_recipient_gets_nothing(app, session, vault):
    client, host = app
    s = SettingsService(session)
    partner, own = put(session, vault, "partner@outside.example"), put(session, vault)
    assert report.send_reports(session, vault.key, run=host.sendmail) == 1
    assert [argv[-1] for argv, _ in host.sent] == ["u@example.local"]
    one = links.item_urls(s, vault.key, partner)["release"].removeprefix(BASE)
    assert client.get(one).status_code == 404 and client.post(one, data={"action": "release"}).status_code == 404
    assert client.post(mailbox_link(session, vault, "partner@outside.example")).status_code == 404
    # a mailbox that is gone from AD: its links end
    one = links.item_urls(s, vault.key, own)["release"].removeprefix(BASE)
    assert client.get(one).status_code == 200
    enter(client, session, vault)
    assert client.get("/portal/q", follow_redirects=False).status_code == 200
    ad_rule(session)
    assert links.ours(session, s, "u@example.local")  # AD is not connected: the rule tells nobody apart
    session.merge(AdSyncState(id=1, last_ok_at=datetime.now(UTC)))
    session.commit()
    assert client.get("/portal", follow_redirects=False).headers["location"] == "/portal/login"
    assert not links.ours(session, s, "u@example.local.")
    assert client.get(one).status_code == 404 and client.post(mailbox_link(session, vault)).status_code == 404
    session.add(AdAddress(address="u@example.local", synced_at=datetime.now(UTC)))
    session.commit()
    assert client.get(one).status_code == 200 and links.ours(session, s, "U@example.local.")


def test_a_hanging_mail_service_is_not_waited_for_every_time(app, session, vault):
    import subprocess

    def hang(argv, **_k):
        calls.append(argv)
        raise subprocess.TimeoutExpired(argv, 120)

    calls, failed = [], []
    for i in range(6):
        put(session, vault, f"u{i}@example.local", n=i)
    assert report.send_reports(session, vault.key, run=hang, failed=failed) == 0
    assert len(calls) == 3 and failed == ["TimeoutExpired"] * 3


def test_one_bad_letter_does_not_stop_the_others(app, session, vault, monkeypatch):
    _client, host = app
    for i, rcpt in enumerate(("a@example.local", "b@example.local", "c@example.local")):
        put(session, vault, rcpt, n=i)
    real = report.compose
    monkeypatch.setattr(report, "compose", lambda rcpt, *a: 1 / 0 if rcpt[0] == "b" else real(rcpt, *a))
    assert report.send_reports(session, vault.key, run=host.sendmail) == 2
    monkeypatch.setattr(report, "compose", real)
    assert report.send_reports(session, vault.key, run=host.sendmail) == 1  # the failed one: next time
    assert [argv[-1][0] for argv, _ in host.sent] == ["a", "c", "b"]


def test_public_pages_are_in_one_language(app, session, vault):
    client, _host = app
    SettingsService(session).set("notify.language", "ru", "test")
    page = client.get(mailbox_link(session, vault)).text
    assert 'lang="ru"' in page and "Открыть карантин" in page and "Open the quarantine" not in page
    assert "This link" not in client.get("/quarantine/open/x").text


# --- one message ---------------------------------------------------------------------------------------------
def test_actions_of_one_message(app, session, factory, vault, monkeypatch):
    client, host = app
    item = put(session, vault)
    release = links.item_urls(SettingsService(session), vault.key, item)["release"].removeprefix(BASE)
    real = qstore.release

    def absent(*_a, **_k):
        raise FileNotFoundError("sendmail")

    with monkeypatch.context() as m:  # never the sendmail of this machine: a gateway has one
        m.setattr(qstore, "release", lambda *a: real(*a, run=absent))
        assert client.post(release, data={"action": "release"}).status_code == 503  # no mail service
    monkeypatch.setattr(qstore, "release", lambda *a: real(*a, run=host.sendmail))
    item = put(session, vault)
    urls = {a: u.removeprefix(BASE) for a, u in links.item_urls(SettingsService(session), vault.key, item).items()}
    page = client.get(urls["block"]).text
    first = re.findall(r'name="action" value="(\w+)"', page)
    assert first == ["block", "release", "delete", "welcome"]
    with factory() as s:
        assert not s.scalars(select(UserList)).all()  # opening a link does nothing
    assert client.post(urls["release"], data={"action": "release"}).status_code == 200
    again = client.get(urls["welcome"])
    assert "already handled: delivered" in again.text  # the lists still work after the delivery
    assert re.findall(r'name="action" value="(\w+)"', again.text) == ["welcome", "block"]
    assert client.post(urls["welcome"], data={"action": "welcome"}).status_code == 200
    assert client.post(urls["delete"], data={"action": "delete"}).status_code == 409
    assert client.post(urls["delete"], data={"action": "nonsense"}).status_code == 409
    with factory() as s:
        row = s.scalars(select(UserList)).one()
        assert (row.owner, row.kind, row.pattern) == ("u@example.local", "welcome", "news@shop.example")
        assert s.get(QuarantineItem, item.id).state == "released"


@pytest.mark.parametrize("sender", ["bounce+u=example.local@shop.example", "o'brien@x.example", "a/b#c@x.example",
                                    "SRS0=ab=cd=shop.example=n@fwd.example", "имя@почта.example"], ids=range(5))
def test_unusual_senders_go_on_the_list(app, session, factory, vault, sender):
    from gw.rules import userlists

    client, _host = app
    url = links.item_urls(SettingsService(session), vault.key, put(session, vault, sender=sender))["block"]
    assert client.post(url.removeprefix(BASE), data={"action": "block"}).status_code == 200
    with factory() as s:
        assert userlists.adjust(s, None, "u@example.local", sender) == (100.0, "block")


def test_a_long_address_fits_the_audit():
    row = Audit(actor="link:" + "a" * 300, action="x", object="b" * 300)
    assert len(row.actor) == 128 and len(row.object) == 256


@pytest.mark.parametrize("sender", ["", "*.com", "gmail.com", "a b@x.example", "*@x.example"], ids=range(5))
def test_message_without_a_sender_has_no_list_links(app, session, vault, sender):
    client, _host = app
    item = put(session, vault, sender=sender)
    s = SettingsService(session)
    urls = links.item_urls(s, vault.key, item)
    assert urls["welcome"] == urls["block"] == "" and urls["release"]
    page = client.get(urls["release"].removeprefix(BASE)).text
    assert 'value="welcome"' not in page
    assert "Block this sender" not in report.compose("u@example.local", [item], s, vault.key).decode()


# --- a link on request ---------------------------------------------------------------------------------------
def test_link_on_request(app, session, vault):
    client, host = app
    session.add(AdAddress(address="u@example.local", synced_at=datetime.now(UTC)))
    session.commit()
    assert "Send me a link" not in client.get("/portal/login").text
    client.post("/portal/link", data={"address": "u@example.local"})
    assert host.sent == []  # off by default
    SettingsService(session).set("quarantine.link_request", "on", "test")
    assert "Send me a link" in client.get("/portal/login").text
    answers = [client.post("/portal/link", data={"address": a})
               for a in (" U@example.local", "nobody@example.local", "u@example.local", "", "x" * 5000)]
    assert len({(r.status_code, r.text) for r in answers}) == 1
    (argv, body), = host.sent  # one letter: unknown addresses and a second request get none
    assert argv[-1] == "u@example.local"
    path = re.search(re.escape(BASE) + r"(/quarantine/open/\S+)", body.decode())[1]
    assert client.post(path, follow_redirects=False).headers["location"] == "/portal"


def test_failed_letter_may_be_asked_again(app, session, monkeypatch):
    client, host = app
    session.add(AdAddress(address="u@example.local", synced_at=datetime.now(UTC)))
    session.commit()
    SettingsService(session).set("quarantine.link_request", "on", "test")
    with monkeypatch.context() as m:
        m.setattr(report, "send", lambda *a, **k: False)
        client.post("/portal/link", data={"address": "u@example.local"})
    client.post("/portal/link", data={"address": "u@example.local"})
    assert len(host.sent) == 1


def test_letters_of_all_addresses_have_a_limit():
    box = pages_link._Letters()
    assert [box.take(f"u{i}@example.local") for i in range(25)].count(True) == pages_link.BURST


def test_password_sign_in_off_leaves_the_link(app, session):
    client, _host = app
    s = SettingsService(session)
    s.set("web.portal", "off", "test")
    s.set("quarantine.link_request", "on", "test")
    page = client.get("/portal/login").text
    assert 'type="password"' not in page and "Send me a link" in page


# --- templates -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("letter", letters.LETTERS)
@pytest.mark.parametrize("lang", letters.LANGS)
def test_original_texts_are_good(letter, lang):
    for part in letters.PARTS:
        letters.check(letter, part, get_def(letters.key(letter, part, lang)).default)


@pytest.mark.parametrize("bad", [
    "", "{{ nothing }}", "{{ m.subject }}", "{% if days %}", "{{ days", "{{ days.__class__ }}", "{{ 'a' * 9 }}",
    "{{ address.upper() }}", "{% for m in messages %}{{ m.nope }}{% endfor %}", "{% set x = 1 %}",
    "{% for a in messages %}{% for b in messages %}{% endfor %}{% endfor %}", "{% include 'x' %}", "{{ range(9) }}",
    "{% for m in messages recursive %}{{ loop(messages) }}{% endfor %}", "{{ address|safe }}", "{{ 9 ** 9 }}",
    "{% macro f() %}{% endmacro %}", "{{ messages[0] }}", "{% if false %}{{ days.x() }}{% endif %}",
    "{{ days / 0 }}", "{{ 1|round(9) }}", "{{ address|replace('', 'x') }}", "x" * (letters.MAX_HTML + 1), "{{ " + "(" * 3000 + "1" + ")" * 3000 + " }}",
], ids=range(24))
def test_bad_texts_are_refused(bad):
    with pytest.raises(letters.LetterError):
        letters.check("report", "html", bad)


def test_a_filled_letter_has_a_limit():
    with pytest.raises(ValueError, match="too long"):
        letters._render("html", "{% for m in messages %}" + "x" * 60000 + "{% endfor %}", {"messages": [1] * 100})


def test_errors_have_no_words_of_the_parser():
    for bad, text in (("{{ days", "Line 1: the text cannot be read"), ("{{ nope }}", "Unknown variable: nope"),
                      ("{% for m in messages %}{{ m.oops }}{% endfor %}", "Unknown variable: oops")):
        with pytest.raises(letters.LetterError, match=text) as e:
            letters.check("report", "html", bad)
        assert "expected" not in str(e.value) and "undefined" not in str(e.value)


def test_link_letter_must_have_the_link():
    with pytest.raises(letters.LetterError, match="portal_url"):
        letters.check("link", "html", "<p>Hello {{ address }}</p>")


def test_foreign_text_is_escaped_and_headers_are_safe(session, vault):
    s = SettingsService(session)
    s.set("quarantine.public_url", BASE, "test")
    s.set("letters.report_subject_en", "{{ messages|length }} for {{ address }}", "test")
    item = put(session, vault, sender='"><img src=x>@a.example', subject="<script>\r\nBcc: x@example.org\r\n</script>")
    msg = email.message_from_bytes(report.compose("u@example.local", [item], s, vault.key), policy=policy.default)
    page = msg.get_body(("html",)).get_content()
    assert "<script>" not in page and "<img" not in page and "&lt;script&gt;" in page
    assert msg["Bcc"] is None and msg["Subject"] == "1 for u@example.local" and msg["Auto-Submitted"]
    assert "Deliver: https://" in msg.get_body(("plain",)).get_content()


def test_a_saved_text_that_fails_does_not_stop_the_report(session, vault, monkeypatch):
    s = SettingsService(session)
    item = put(session, vault)
    monkeypatch.setattr(letters, "check", lambda *a: None)
    s.set("letters.report_html_en", "{{ gone }}", "test")
    assert "Messages in the quarantine: 1" in report.compose("u@example.local", [item], s, vault.key).decode()


def test_a_long_report_is_cut_but_counts_all(session, vault):
    item = put(session, vault, subject="Цена" * 500)
    s = SettingsService(session)
    msg = email.message_from_bytes(report.compose("u@example.local", [item] * 503, s, vault.key), policy=policy.default)
    text = msg.get_body(("plain",)).get_content()
    assert "503 message(s)" in msg["Subject"] and "And 3 more" in text and text.count("shop.example") == 500


def test_non_ascii_recipient(session, vault):
    item = put(session, vault, "ящик@example.local")
    raw = report.compose("ящик@example.local", [item], SettingsService(session), vault.key)
    assert "To: <ящик@example.local>" in raw.decode()


# --- the page ------------------------------------------------------------------------------------------------
def save(client, **over):
    data = {"csrf": csrf(client, LETTERS_PAGE), "letter": "report", "lang": "ru", "subject": "Тема {{ count }}",
            "html": "<p>Привет\r\n{{ address }}</p>", **over}
    url = data.pop("url", LETTERS_PAGE)
    return client.post(url, data=data, follow_redirects=False)


def test_edit_save_and_reset(app, session, vault):
    client, _host = app
    login(client, "claude-admin")
    assert client.get("/config/spam?tab=letters", follow_redirects=False).headers["location"] == LETTERS_PAGE
    page = client.get(f"{LETTERS_PAGE}?letter=report&lang=ru").text
    assert "Открыть мой карантин" in page and "Return the original text" not in page
    assert save(client).status_code == 303
    session.expire_all()
    s = SettingsService(session)
    assert s.get("letters.report_html_ru") == "<p>Привет\n{{ address }}</p>"
    s.set("notify.language", "ru", "test")
    msg = email.message_from_bytes(report.compose("u@example.local", [put(session, vault)], s, vault.key),
                                   policy=policy.default)
    assert msg["Subject"] == "Тема 1" and "Привет u@example.local" in msg.get_body(("plain",)).get_content()
    assert "Return the original text" in client.get(f"{LETTERS_PAGE}?letter=report&lang=ru").text
    assert client.get("/admin/audit").status_code in (200, 404)
    assert save(client, action="reset").status_code == 303
    session.expire_all()
    assert s.is_default("letters.report_html_ru") and s.is_default("letters.report_subject_ru")


def test_a_wrong_text_is_not_saved_and_not_lost(app, session):
    client, host = app
    login(client, "claude-admin")
    for url in (LETTERS_PAGE, LETTERS_PAGE + "/test"):
        r = save(client, url=url, html="my text {{ nope }}", to="a@example.org")
        assert r.status_code == 400 and "my text {{ nope }}" in r.text and "Unknown variable" in r.text
    session.expire_all()
    assert SettingsService(session).is_default("letters.report_html_ru") and host.sent == []


def test_preview_runs_nothing(app):
    client, _host = app
    login(client, "claude-admin")
    r = save(client, url=LETTERS_PAGE + "/preview", html="<script>alert(1)</script>{{ address }}")
    assert r.status_code == 200 and "Тема 2" in r.text and "user@example.org" in r.text
    csp = r.headers["content-security-policy"]
    assert csp.startswith("sandbox;") and "default-src 'none'" in csp and "script" not in csp
    assert r.headers["x-frame-options"] == "SAMEORIGIN"
    assert client.get(LETTERS_PAGE + "/preview?letter=link&lang=ru").status_code == 200
    assert client.post(LETTERS_PAGE + "/preview", data={"html": "x"}).status_code == 403  # no form token


def test_test_letter(app, session):
    client, host = app
    login(client, "claude-admin")
    r = save(client, url=LETTERS_PAGE + "/test", to="claude-adm@example.org")
    assert r.status_code == 200 and "handed over" in r.text and "Привет" in r.text
    (argv, body), = host.sent
    assert argv[-1] == "claude-adm@example.org" and "Привет user@example.org" in body.decode()
    assert session.scalars(select(Audit).where(Audit.action == "letter.test")).one().object == "claude-adm@example.org"
    for to in ("", "not an address", "-oQ/tmp@example.org x"):
        assert save(client, url=LETTERS_PAGE + "/test", to=to).status_code == 400
    assert len(host.sent) == 1


def test_who_may_see_and_change_letters(app):
    client, _host = app
    login(client, "claude-audit")
    page = client.get(LETTERS_PAGE)
    assert page.status_code == 200 and "Send a test letter" not in page.text
    for url in (LETTERS_PAGE, LETTERS_PAGE + "/test", LETTERS_PAGE + "/preview"):
        assert save(client, url=url).status_code == 403
