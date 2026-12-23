"""The quarantine as a mailbox: showing a message safely, the buttons of the other gateway, both sides (ADR-0036)."""

import importlib.util
import re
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
from gw.rules import store
from gw.settings import SettingsService

SPAM = "/quarantines/spam"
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
    text, remote = show.body(PAGE)
    assert "Hello" in text and "color:red" in text and remote
    for bad in ("evil", "<script", "onclick", "onload", "href", "<form", "<input", "<iframe", "track.example", "<title"):
        assert bad not in text, bad
    assert 'title="https://phish.example/x"' in text  # where the link leads is seen, not followed
    assert "http://track.example/1.gif" in show.body(PAGE, remote=True)[0]
    plain, remote = show.body(PAGE, formatted=False)
    assert "Hello" in plain and "<p" not in plain.removeprefix("<pre") and not remote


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
    text, remote = show.body(raw)
    assert text.count('src="data:image/png;base64,iVBORw0KGgo="') == 1 and "svg" not in text and not remote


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
    assert client.get(base + "/download", follow_redirects=False).status_code == 303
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
    r = client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "unseen"}, follow_redirects=False)
    assert r.headers["location"] == SPAM and state(factory, n) == ("held", False)


def test_search_and_filters_survive_the_action(app, session, factory, vault):
    client, host = app
    a = put(session, vault, 1, sender="one@a.example", subject="100% off")
    b = put(session, vault, 2, sender="two@a.example", subject="Second")
    c = put(session, vault, 3, sender="three@b.example", rcpt="z@example.local")
    login(client, "claude-admin")
    found = lambda q: re.findall(r'data-row href="/quarantines/spam/(\d+)', client.get(SPAM + q).text)  # noqa: E731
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
    assert 'name="ids[]"' not in page and "Deliver" not in page and "Download" not in page and "Source text" in page
    assert client.get(f"{SPAM}/{n}/download").status_code == 403
    assert client.post(f"{SPAM}/{n}", data={"csrf": csrf(client), "action": "delete"}).status_code == 403
    login(client, "claude-admin")
    r = client.get(f"{SPAM}/{n}/download")
    assert r.content == PAGE and r.headers["content-disposition"] == 'attachment; filename="gw-1.eml"'
    assert client.get(f"/quarantines/attachment/{n}/body").status_code == 404  # another quarantine


# --- the portal ----------------------------------------------------------------------------------------------
def test_the_portal_shows_only_its_own(app, session, factory, vault):
    client, host = app
    mine, other = put(session, vault), put(session, vault, 2, rcpt="z@example.local", subject="Not yours")
    virus = put(session, vault, 3, kind="virus", subject="Bad")
    enter(client, session, vault)
    page = client.get(f"/portal/q/spam/{mine}").text
    assert "Sale" in page and "Not yours" not in page and "Message ID" not in page and "data-side-toggle" not in page
    assert 'href="/portal/lists/welcome"' in page and 'name="rcpt"' not in page
    for n in (other, virus):
        for kind in ("spam", "virus", "attachment"):
            for tail in ("", "/body", "/body?view=source", "/download"):
                r = client.get(f"/portal/q/{kind}/{n}{tail}", follow_redirects=False)
                assert r.status_code in (303, 404) and b"Hello" not in r.content, (kind, n, tail)
            client.post(f"/portal/q/{kind}/{n}", data={"csrf": csrf(client, "/portal"), "action": "seen"})
            client.post(f"/portal/q/{kind}", data={"csrf": csrf(client, "/portal"), "action": "delete_block", "ids[]": str(n)})
    assert state(factory, other) == state(factory, virus) == ("held", False)
    assert "Hello" in client.get(f"/portal/q/spam/{mine}/body").text
    client.post(f"/portal/q/spam/{mine}", data={"csrf": csrf(client, "/portal"), "action": "release_welcome"})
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
