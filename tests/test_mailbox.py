"""The quarantine as a mailbox: showing a message safely, the buttons of the other gateway, both sides (ADR-0036)."""

import base64
import importlib.util
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw.db.models_console import UserList
from gw.db.models_rules import QuarantineItem
from gw.quarantine import links, show
from gw.quarantine import store as qstore
from gw.quarantine.view import html_text, view
from gw.rules import store
from gw.settings import SettingsService

SPAM = "/quarantines/mail"
PAGE = (b"From: Shop <news@shop.example>\nSubject: x\nMIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n"
        b"<html><head><title>T</title><style>p{color:red}</style></head><body bgcolor=#eee onload=evil()>"
        b"<script>evil()</script><p onclick=evil()>Hello <a href='https://phish.example/x'>click</a></p>"
        b"<img src='http://track.example/1.gif'><img src='cid:logo'><form action=/x><input name=a>Send</form>"
        b"<iframe src='https://evil.example'></iframe></body></html>\n")


@pytest.fixture()
def app(engine, starter, vault, tmp_path):
    add_users(starter)
    s = SettingsService(starter)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("ad.recipient_check", "off", "test")
    s.set("quarantine.public_url", "https://gw.example.local", "test")
    return make_client(engine, vault, tmp_path)


def put(session, vault, n=1, raw=PAGE, rcpt="u@example.local", kind="spam", sender="news@shop.example", subject="Sale"):
    at = datetime.now(UTC) - timedelta(minutes=n)
    return qstore.put(session, vault, f"gw-{n}", raw, [(rcpt, kind)], sender, subject, 6.0, now=at)[0].id


def state(factory, item_id):
    with factory() as s:
        i = s.get(QuarantineItem, item_id)
        return i.state, i.seen_at is not None


def enter(client, session, vault, address="u@example.local"):
    url = links.portal_url(SettingsService(session), vault.key, address)
    assert client.post(url.removeprefix("https://gw.example.local"), follow_redirects=False).status_code == 303


# --- the message ---------------------------------------------------------------------------------------------
def test_html_is_rebuilt_without_anything_active():
    text, cut = show.body(PAGE)
    assert "Hello" in text and "color:red" in text and show.wants_remote(PAGE) and not cut
    for bad in ("evil", "<script", "onclick", "onload", "href", "<form", "<input", "<iframe", "track.example", "<title"):
        assert bad not in text, bad
    assert 'title="https://phish.example/x"' in text  # where the link leads is seen, not followed
    assert "http://track.example/1.gif" in show.body(PAGE, remote=True)[0]
    plain, _cut = show.body(PAGE, formatted=False)
    assert "Hello" in plain and "<p" not in plain.removeprefix("<pre")


@pytest.mark.parametrize("bad", [
    "<img src='javascript:evil()'>", "<a href='javascript:evil()' onmouseover=evil()>x</a>", "<svg><script>evil()</script></svg>",
    "<p title='\"><script>evil()</script>'>x</p>", "<style></style><script>evil()</script>", "<img src=x onerror=evil()>",
    "<style><!--</style><script>evil()</script>--></style>", "<meta http-equiv=refresh content='0;url=//evil.example'>",
    "<base href='//evil.example'>", "<object data='//evil.example'></object>", "<!--><script>evil()</script>-->",
], ids=range(11))
def test_tricks_leave_no_tag_and_no_handler(bad):
    raw = b"Content-Type: text/html\n\n<p>start</p>" + bad.encode() + b"<p>end</p>"
    text, _ = show.body(raw, remote=True)
    tags = re.findall(r"<([a-z0-9]+)((?:\s[^<>]*)?)>", text)
    assert not {t for t, _a in tags} & {"script", "svg", "meta", "base", "object"}
    assert not [a for _t, a in tags if re.search(r'\s(on\w+|href|srcset)=', re.sub(r'"[^"]*"', '""', a))]
    assert 'src="javascript' not in text and "start" in text


def test_pictures_inside_the_message_are_shown():
    raw = (b"MIME-Version: 1.0\nContent-Type: multipart/related; boundary=b\n\n--b\nContent-Type: text/html\n\n"
           b"<img src='cid:logo'><img src='cid:vector'>\n--b\nContent-Type: image/png\nContent-ID: <logo>\n"
           b"Content-Transfer-Encoding: base64\n\niVBORw0KGgo=\n--b\nContent-Type: image/svg+xml\nContent-ID: <vector>\n\n"
           b"<svg/>\n--b--\n")
    text, _cut = show.body(raw)
    assert text.count('src="data:image/png;base64,iVBORw0KGgo="') == 1 and "svg" not in text and not show.wants_remote(raw)


def test_plain_text_and_source_are_escaped():
    raw = b"Subject: s\r\nX-A: <b>\r\n\r\n<script>evil()</script>"
    assert "&lt;script&gt;" in show.body(raw)[0]
    assert show.source(raw)[0].endswith("<script>evil()</script>")  # escaped by the frame
    assert show.source(raw, headers_only=True) == ("Subject: s\r\nX-A: <b>", False)
    assert show.source(b"a" * (show.MAX_RAW + 1))[1]


@pytest.mark.parametrize(("head", "coding"), [
    ("", "utf-8"), ("", "cp1251"), ("; charset=us-ascii", "cp1251"), ("; charset=koi8-r", "koi8-r"),
    ("; charset=no-such", "utf-8"),
])
def test_russian_text_without_a_right_charset_is_readable(head, coding):
    raw = f"Content-Type: text/plain{head}\nContent-Transfer-Encoding: 8bit\n\nПростой текст".encode(coding)
    assert "Простой текст" in show.body(raw)[0]
    if coding != "koi8-r":
        assert "Простой текст" in show.source(raw)[0]


@pytest.mark.parametrize("page", [
    "<style>" + "url(" + " " * 200_000 + "</style>", "<p style='url(" + " " * 200_000 + "'>x</p>", "<script>" * 30_000,
    "<style " * 30_000, "<" * 200_000, "<!--" * 50_000, "<div>" * 40_000, "<a x='" * 30_000,
], ids=range(8))
def test_a_hostile_page_takes_no_time(page):
    raw = b"Content-Type: text/html\n\nstart" + page.encode()
    began = time.perf_counter()
    show.body(raw), show.body(raw, formatted=False), show.wants_remote(raw), view(raw)
    assert time.perf_counter() - began < 5  # was minutes: one message stopped the whole console


def test_a_picture_shown_many_times_does_not_fill_the_memory():
    raw = (b"MIME-Version: 1.0\nContent-Type: multipart/related; boundary=b\n\n--b\nContent-Type: text/html\n\n"
           + b"<img src=cid:a>" * 500 + b"\n--b\nContent-Type: image/png\nContent-ID: <a>\n"
           b"Content-Transfer-Encoding: base64\n\n" + base64.b64encode(b"x" * 300_000) + b"\n--b--\n")
    text, _cut = show.body(raw)
    assert 0 < text.count("src=") < 30 and len(text) < show.MAX_PICTURES + 100_000


def test_text_in_unusual_elements_is_not_hidden():
    raw = b"Content-Type: text/html\n\n<svg><noscript>one</noscript><select><option>two<object>three <b>four</b>"
    text, cut = show.body(raw)
    assert all(w in text for w in ("one", "two", "three", "four")) and not cut
    assert show.body(b"Content-Type: text/html\n\nseen<iframe>hidden")[1]  # the reader is told
    bg = b"Content-Type: text/html\n\n<td background='http://x.example/b.gif'>x</td>"
    assert show.wants_remote(bg) and "x.example" not in show.body(bg)[0] and "x.example" in show.body(bg, remote=True)[0]


@pytest.mark.parametrize("raw", [
    b"Content-Type: text/plain; charset=utf-7\n\nHello +2AA-", b"Content-Type: text/html; charset*=idna''%ff\n\nHello",
    b"Content-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-7''+2AA-\n\nx",
    b"".join(b"Content-Type: multipart/mixed; boundary=b%d\n\n--b%d\n" % (i, i) for i in range(1500)) + b"\nHello",
], ids=range(4))
def test_a_broken_message_can_still_be_handled(app, session, factory, vault, raw):
    client, host = app
    n = put(session, vault, raw=raw)
    login(client, "claude-admin")
    r = client.get(f"{SPAM}/{n}")
    assert r.status_code == 200 and 'value="release"' in r.text
    assert client.get(f"{SPAM}/{n}/body").status_code in (200, 404)
    assert client.get(f"{SPAM}/{n}/body?view=source").status_code == 200
    client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "release"})
    assert state(factory, n)[0] == "released" and len(host.sent) == 1


def test_a_message_is_handled_once(app, session, factory, vault):
    client, host = app
    n = put(session, vault)
    session.get(QuarantineItem, n)  # read before the other one acts
    with factory() as other:
        qstore.delete(other, n, "web:other")
    with pytest.raises(qstore.QuarantineError):  # read anew under the lock, not from the memory of the session
        qstore.release(session, vault, n, "web:me", run=None)
    session.rollback()
    login(client, "claude-admin")
    r = client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "release"})
    assert r.status_code == 409 and "This message was already handled." in r.text and not host.sent
    r = client.post(f"{SPAM}/{n + 99}", data={"csrf": csrf(client), "action": "release"}, follow_redirects=False)
    assert "ok=" not in r.headers["location"]  # nothing done, nothing claimed
    assert client.get(f"{SPAM}/{10**22}", follow_redirects=False).status_code == 303


def test_a_file_that_cannot_be_removed_goes_later(session, vault, monkeypatch):
    now = datetime.now(UTC)
    ids = [put(session, vault, n) for n in (1, 2, 3)]
    items = [session.get(QuarantineItem, n) for n in ids]
    paths = [Path(i.path) for i in items]
    real = Path.unlink
    monkeypatch.setattr(Path, "unlink", lambda self, **k: (_ for _ in ()).throw(PermissionError("busy"))
                        if self == paths[0] else real(self, **k))
    qstore.delete(session, ids[2], "web:me")
    for i in items[:2]:
        i.expires_at = now - timedelta(days=1)
    session.commit()
    assert qstore.purge(session, now) == 2  # one stuck file stops neither the run nor the others
    assert [p.exists() for p in paths] == [True, False, False]
    monkeypatch.undo()
    keep = put(session, vault, 4)
    assert qstore.purge(session, now + timedelta(days=1)) == 0
    assert not paths[0].exists() and Path(session.get(QuarantineItem, keep).path).exists()


def test_text_of_a_page_is_not_lost():
    assert html_text("цена < 100 руб, звоните 123") == "цена < 100 руб, звоните 123"
    assert html_text("<p>a < b</p>, хвост <b") .split() == ["a", "<", "b", ",", "хвост", "<b"]
    assert "важный" in html_text("İ" * 40 + "<ScRiPt>x</sCrIpT>важный") and "x" not in html_text("<script>x</script>")


def test_a_thousand_chosen_messages_fit_in_the_form(app, session, factory, vault):
    client, _host = app
    n = put(session, vault, sender="")
    login(client, "claude-admin")
    ids = [str(n), *(str(i) for i in range(10_000, 10_999))]
    r = client.post(SPAM, data={"csrf": csrf(client), "action": "delete_block", "ids[]": ids}, follow_redirects=False)
    assert r.headers["location"] == f"{SPAM}?ok=deleted"  # no sender: nobody is on the list, and it is not said
    assert state(factory, n)[0] == "deleted"


def test_the_frame_runs_nothing_and_asks_nobody(app, session, vault):
    client, _host = app
    n = put(session, vault)
    login(client, "claude-admin")
    page = client.get(f"{SPAM}/{n}").text
    assert f'sandbox title="Text of the message" src="{SPAM}/{n}/body"' in page and "Load pictures" in page
    csp = client.get(f"{SPAM}/{n}/body").headers["content-security-policy"]
    assert csp.startswith("sandbox;") and "default-src 'none'" in csp and "http" not in csp and "allow" not in csp
    r = client.get(f"{SPAM}/{n}/body?view=images")
    assert "img-src data: http: https:" in r.headers["content-security-policy"] and "track.example" in r.text
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["x-frame-options"] == "SAMEORIGIN"
    source = client.get(f"{SPAM}/{n}/body?view=source").text
    assert "&lt;script&gt;evil()" in source and "<script>evil" not in source
    SettingsService(session).set("quarantine.view_images", "off", "test")
    assert "Load pictures" not in client.get(f"{SPAM}/{n}").text
    r = client.get(f"{SPAM}/{n}/body?view=images")
    assert "track.example" not in r.text and "http:" not in r.headers["content-security-policy"]


def test_a_virus_is_plain_text_only(app, session, vault):
    client, _host = app
    n = put(session, vault, kind="virus")
    login(client, "claude-admin")
    base = f"/quarantines/virus/{n}"
    page = client.get(base).text
    assert "Download" not in page and "Load pictures" not in page
    body = client.get(base + "/body?view=images")
    assert "Hello" in body.text and "track.example" not in body.text and "<p" not in body.text.split("<pre")[1]
    source = client.get(base + "/body?view=source").text
    assert "Subject: x" in source and "phish" not in source


# --- the list ------------------------------------------------------------------------------------------------
def test_the_whole_row_is_the_link_and_opening_marks_it_read(app, session, factory, vault):
    client, _host = app
    n = put(session, vault)
    login(client, "claude-audit")
    client.get(f"{SPAM}/{n}")
    assert state(factory, n) == ("held", False)  # who may only look changes nothing
    login(client, "claude-admin")
    row = re.search(r'<li class="(.*?)">\s*<a data-row href="(.*?)">(.*?)</a>', client.get(SPAM).text, re.S)
    assert row[1] == "unread" and row[2] == f"{SPAM}/{n}"
    assert all(x in row[3] for x in ("news@shop.example", "Sale", "6.0", "u@example.local"))
    part = client.get(f"{SPAM}/{n}?part=1").text
    assert "<html" not in part and 'data-seen="1"' in part and "Deliver" in part
    assert state(factory, n) == ("held", True) and '<li class="unread' not in client.get(SPAM).text
    assert "data-view-new" in part and f'{SPAM}/{n}?view=source"' in part  # the switch for the bar over the list
    assert f'data-view><a class="btn ghost" data-pane href="{SPAM}/{n}"' in client.get(f"{SPAM}/{n}?view=source").text


def test_search_and_filters_survive_the_action(app, session, factory, vault):
    client, host = app
    a = put(session, vault, 1, sender="one@a.example", subject="100% off")
    b = put(session, vault, 2, sender="two@a.example", subject="Second")
    c = put(session, vault, 3, sender="three@b.example", rcpt="z@example.local")
    login(client, "claude-admin")
    found = lambda q: re.findall(r'data-row href="/quarantines/mail/(\d+)', client.get(SPAM + q).text)  # noqa: E731
    assert found("?q=a.example") == [str(a), str(b)] and found("?q=SECOND") == [str(b)]
    assert found("?q=0%25") == [str(a)] and found("?q=_") == [] and found("?rcpt=z@") == [str(c)]
    r = client.post(f"{SPAM}/{a}?q=a.example", data={"csrf": csrf(client), "action": "delete", "go": "next"},
                    follow_redirects=False)
    assert r.headers["location"] == f"{SPAM}/{b}?q=a.example&ok=deleted"
    r = client.post(f"{SPAM}/{b}?q=a.example", data={"csrf": csrf(client), "action": "release", "go": "next"},
                    follow_redirects=False)
    assert r.headers["location"] == f"{SPAM}?q=a.example&ok=released"  # nothing is left to open
    assert state(factory, b)[0] == "released" and len(host.sent) == 1


def test_buttons_with_the_lists(app, session, factory, vault):
    client, host = app
    good, bad = put(session, vault, 1, sender="good@a.example"), put(session, vault, 2, sender="bad@a.example")
    nobody = put(session, vault, 3, sender="")
    login(client, "claude-admin")
    assert "welcomelist the sender" not in client.get(f"{SPAM}/{nobody}?part=1").text
    client.post(f"{SPAM}/{good}", data={"csrf": csrf(client), "action": "release_welcome"})
    client.post(SPAM, data={"csrf": csrf(client), "action": "delete_block", "ids[]": [str(bad), str(nobody)]})
    with factory() as s:
        rows = {(r.owner, r.kind, r.pattern) for r in s.scalars(select(UserList))}
    assert rows == {("u@example.local", "welcome", "good@a.example"), ("u@example.local", "block", "bad@a.example")}
    assert [state(factory, i)[0] for i in (good, bad, nobody)] == ["released", "deleted", "deleted"]
    assert len(host.sent) == 1


def test_a_failed_delivery_puts_nobody_on_the_list(app, session, factory, vault, monkeypatch):
    client, _host = app
    n = put(session, vault)

    def broken(*_a, **_k):
        raise qstore.QuarantineError("sendmail exit 75")

    monkeypatch.setattr(qstore, "release", broken)
    login(client, "claude-admin")
    r = client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "release_welcome"})
    assert r.status_code == 409 and "sendmail exit 75" in r.text and "Sale" in r.text
    with factory() as s:
        assert not s.scalars(select(UserList)).all() and s.get(QuarantineItem, n).state == "held"


def test_who_may_press_what(app, session, factory, vault):
    client, _host = app
    n = put(session, vault)
    login(client, "claude-audit")
    page = client.get(f"{SPAM}/{n}").text
    assert 'name="ids[]"' not in page and "Deliver" not in page and "Source text" in page
    assert client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "delete"}).status_code == 403
    login(client, "claude-admin")
    assert client.get(f"/quarantines/virus/{n}/body").status_code == 404  # another quarantine


def test_spam_and_attachments_are_one_quarantine_viruses_only_for_the_administrator(app, session, vault):
    client, _host = app
    put(session, vault, subject="Sale")
    exe = put(session, vault, 2, kind="attachment", subject="Setup")
    bad = put(session, vault, 3, kind="virus", subject="Trojan")
    login(client, "claude-admin")
    page = client.get(SPAM).text
    assert "Sale" in page and "Setup" in page and "Trojan" not in page and 'href="/quarantines/virus"' in page
    assert client.get(f"{SPAM}/{exe}").status_code == 200 and "Trojan" in client.get("/quarantines/virus").text
    for role in ("qmanager", "helpdesk", "audit"):
        login(client, f"claude-{role}")
        page = client.get(SPAM).text
        assert "Setup" in page and "/quarantines/virus" not in page and "Trojan" not in page
        for path in ("", f"/{bad}", f"/{bad}/body", f"/{bad}/body?view=source"):
            assert client.get("/quarantines/virus" + path).status_code == 403, (role, path)
        assert client.get(f"{SPAM}/{bad}/body").status_code == 404
        if role != "audit":
            token = csrf(client, SPAM)
            for path in ("/quarantines/virus", f"/quarantines/virus/{bad}", f"{SPAM}/{bad}"):
                client.post(path, data={"csrf": token, "action": "delete", "ids[]": [str(bad)]})
    session.expire_all()
    assert session.get(QuarantineItem, bad).state == "held"


# --- the portal ----------------------------------------------------------------------------------------------
def test_the_portal_shows_only_its_own(app, session, factory, vault):
    client, host = app
    mine, other = put(session, vault), put(session, vault, 2, rcpt="z@example.local", subject="Not yours")
    virus = put(session, vault, 3, kind="virus", subject="Bad")
    file = b"Subject: Setup\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=a.pdf\n\nx"
    exe = put(session, vault, 4, raw=file, kind="attachment", subject="Setup")
    enter(client, session, vault)
    page = client.get(f"/portal/q/{mine}").text
    assert "Sale" in page and "Not yours" not in page and "Message ID" not in page and "<aside" not in page
    assert "Setup" in page and "ecause of its attachment" not in page and "Bad" not in page  # one list
    assert "Continue?" in client.get(f"/portal/q/{exe}?part=1").text
    assert "Continue?" not in client.get(f"/portal/q/{mine}?part=1").text
    assert 'href="/portal"' in client.get("/portal/lists/block").text
    assert 'href="/portal/lists/welcome"' in page and 'name="rcpt"' not in page
    for n in (other, virus):
        for tail in ("", "/body", "/body?view=source"):
            r = client.get(f"/portal/q/{n}{tail}", follow_redirects=False)
            assert r.status_code in (303, 404) and b"Hello" not in r.content, (n, tail)
        client.post(f"/portal/q/{n}", data={"csrf": csrf(client, "/portal"), "action": "release"})
        client.post("/portal/q", data={"csrf": csrf(client, "/portal"), "action": "delete_block", "ids[]": str(n)})
    assert state(factory, other) == state(factory, virus) == ("held", False)
    assert "Hello" in client.get(f"/portal/q/{mine}/body").text
    client.post(f"/portal/q/{mine}", data={"csrf": csrf(client, "/portal"), "action": "release_welcome"})
    with factory() as s:
        row = s.scalars(select(UserList)).one()
        assert (row.owner, row.kind, row.created_by) == ("u@example.local", "welcome", "link:u@example.local")
    assert len(host.sent) == 1


def test_migration_0012_adds_and_removes_the_column(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    path = Path(store.__file__).parents[1] / "migrations" / "versions" / "0012_quarantine_seen.py"
    spec = importlib.util.spec_from_file_location("m0012", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE quarantine_items (id INTEGER PRIMARY KEY, state TEXT)"))
        conn.execute(sa.text("INSERT INTO quarantine_items (state) VALUES ('held')"))
        with Operations.context(MigrationContext.configure(conn)):
            m.upgrade()
            assert conn.execute(sa.text("SELECT seen_at FROM quarantine_items")).scalars().all() == [None]
            m.downgrade()
        assert [c["name"] for c in sa.inspect(conn).get_columns("quarantine_items")] == ["id", "state"]
