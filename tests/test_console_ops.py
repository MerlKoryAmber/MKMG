"""Stage 5: quarantine portal, console quarantine, personal lists on the mail path, root requests."""

from __future__ import annotations

import json
import subprocess

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw import rootreq
from gw.db.models import AdAddress
from gw.db.models_rules import ActionLog, AdOwner, QuarantineItem, RuleHit
from gw.mail import filter as mfilter
from gw.rules import userlists
from rules_support import EICAR, add_owner, env, run, services

OWNER = "cn=claude user,ou=users,dc=example,dc=local"


@pytest.fixture()
def app(engine, starter, vault, tmp_path):
    add_users(starter)
    binds = []

    def fake_bind(servers, security, timeout, user, password):
        binds.append(user)
        return password == "claude-ad-pass"

    client, host = make_client(engine, vault, tmp_path, ad_bind=fake_bind)
    return client, host, binds


def _owner(session):
    add_owner(session, "u@example.local", OWNER)
    session.add(AdAddress(address="alias@example.local", synced_at=session.get(AdAddress, "u@example.local").synced_at,
                          owner_dn=OWNER))
    row = session.get(AdOwner, OWNER)
    row.sam, row.upn = "claude-user", "claude-user@example.local"
    session.commit()


def _spam_for(factory, monkeypatch, vault, *rcpts):
    rc, _ = run(factory, monkeypatch, vault, b"Subject: claude spam\n\nbuy\n", env(*rcpts), score=6.0)
    assert rc == 0


def test_portal_login_by_ad_and_only_own_items(app, factory, session, monkeypatch, vault):
    client, _host, binds = app
    _owner(session)
    _spam_for(factory, monkeypatch, vault, "alias@example.local", "other@example.local")
    r = client.post("/portal/login", data={"name": "claude-user", "password": "wrong", "lang": "en"})
    assert r.status_code == 401
    r = client.post("/portal/login", data={"name": "nobody", "password": "claude-ad-pass", "lang": "en"})
    assert r.status_code == 401 and binds[0] == "claude-user@example.local"
    assert binds[1].endswith("@invalid")  # unknown login: the same AD round trip, with a name that cannot exist
    r = client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"},
                    follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/portal/q/spam").text
    assert "claude spam" in page and "other@example.local" not in page
    with factory() as s:
        mine = s.scalars(select(QuarantineItem).where(QuarantineItem.recipient == "alias@example.local")).one()
        theirs = s.scalars(select(QuarantineItem).where(QuarantineItem.recipient == "other@example.local")).one()
    assert client.get(f"/portal/q/spam/{theirs.id}", follow_redirects=False).status_code == 303  # not shown
    token = csrf(client, "/portal/q/spam")
    client.post("/portal/q/spam", data={"csrf": token, "action": "delete", "ids[]": [str(theirs.id)]})
    client.post("/portal/q/spam", data={"csrf": token, "action": "release", "ids[]": [str(mine.id)]})
    with factory() as s:
        assert s.get(QuarantineItem, theirs.id).state == "held"  # someone else's item untouched
        assert s.get(QuarantineItem, mine.id).state == "released"
        assert s.scalars(select(ActionLog)).one().actor == "portal:claude-user@example.local"
    # the console is not open to a portal session
    assert client.get("/dashboard", follow_redirects=False).status_code == 303


def test_portal_never_shows_or_releases_a_virus(app, factory, session, monkeypatch, vault):
    client, *_ = app
    _owner(session)
    rc, _ = run(factory, monkeypatch, vault, b"Subject: v\n\n" + EICAR + b"\n", env("u@example.local"),
                av="virus")
    assert rc == 0
    with factory() as s:
        item = s.scalars(select(QuarantineItem).where(QuarantineItem.kind == "virus")).one()
    client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"})
    assert client.get("/portal/q/virus", follow_redirects=False).status_code in (200, 303)
    assert "Virus" not in client.get("/portal/q/spam").text.split("<main")[1][:200]
    r = client.get(f"/portal/q/spam/{item.id}", follow_redirects=False)
    assert r.status_code == 303
    token = csrf(client, "/portal/q/spam")
    client.post("/portal/q/spam", data={"csrf": token, "action": "release", "ids[]": [str(item.id)]})
    client.post("/portal/q/spam", data={"csrf": token, "action": "delete", "ids[]": [str(item.id)]})
    client.post(f"/portal/q/spam/{item.id}", data={"csrf": token, "action": "delete"})
    with factory() as s:
        assert s.get(QuarantineItem, item.id).state == "held"  # neither released nor deleted from the portal


def test_portal_lists_change_the_decision_for_that_mailbox_only(app, factory, session, monkeypatch, vault):
    client, *_ = app
    _owner(session)
    client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"})
    token = csrf(client, "/portal/lists/welcome")
    client.post("/portal/lists/welcome", data={"csrf": token, "action": "add", "pattern": "friend.example"})
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("alias@example.local", "other@example.local", sender="news@friend.example"), score=6.0)
    assert rc == 0
    assert sm.rcpts() == [["alias@example.local"]]  # welcomelisted owner (via alias) gets it; other: quarantine
    with factory() as s:
        hit = s.scalars(select(RuleHit).where(RuleHit.rule_name == "User welcomelist")).one()
        assert hit.recipient == "alias@example.local" and hit.action == "score-100"
        assert s.scalars(select(QuarantineItem)).one().recipient == "other@example.local"


def test_blocklist_raises_score_for_that_mailbox_only(factory, starter, monkeypatch, vault):
    add_owner(starter, "u@example.local", OWNER)
    userlists.add(starter, OWNER, "block", "pest@example.org", "test")
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("u@example.local", "other@example.local", sender="pest@example.org"), score=0.5)
    assert rc == 0 and sm.rcpts() == [["other@example.local"]]  # u: 100.5 ≥ high → blocked


def test_outbound_mail_ignores_personal_lists(factory, starter, monkeypatch, vault):
    # the recipient is one of our mailboxes with a blocklist entry for the sender: inbound it would be blocked
    add_owner(starter, "u@example.local", OWNER)
    userlists.add(starter, OWNER, "block", "pest@example.org", "test")
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n",
                 env("u@example.local", direction="out", sender="pest@example.org"), score=0.5)
    assert rc == 0 and sm.rcpts() == [["u@example.local"]]


def test_portal_sign_in_is_throttled(app, session):
    from gw.web import pages_session

    client, _host, binds = app
    _owner(session)
    pages_session.PORTAL_THROTTLE._fails.clear()
    for _ in range(5):
        r = client.post("/portal/login", data={"name": "claude-user", "password": "wrong", "lang": "en"})
        assert r.status_code == 401
    n = len(binds)
    r = client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"})
    assert r.status_code == 401 and len(binds) == n  # locked: AD is not asked, the right password is refused
    r = client.post("/portal/login", data={"name": "claude-user@example.local", "password": "claude-ad-pass",
                                           "lang": "en"})
    assert r.status_code == 401 and len(binds) == n  # the same account by its UPN: still locked
    from gw.web.pages_session import LIMIT

    for i in range(LIMIT + 5):  # a spray of other names does not lift the lock
        pages_session.PORTAL_THROTTLE.record(f"spray-{i}", False, 5, 15)
    r = client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"})
    assert r.status_code == 401
    pages_session.PORTAL_THROTTLE._fails.clear()


def test_russian_list_error(app, session):
    client, *_ = app
    _owner(session)
    client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "ru"})
    token = csrf(client, "/portal/lists/welcome")
    r = client.post("/portal/lists/welcome", data={"csrf": token, "action": "add", "pattern": "not an address"})
    assert "expected an address" not in r.text and "Укажите адрес" in r.text


def test_list_patterns_are_checked():
    with pytest.raises(userlists.ListError):
        userlists.normalise("not an address")
    with pytest.raises(userlists.ListError):
        userlists.normalise("*.a@b.org")
    assert userlists.matches("*.example.org", "x@mail.example.org")
    assert not userlists.matches("example.org", "x@mail.example.org")


def test_console_virus_release_needs_role_and_confirmation(app, factory, session, monkeypatch, vault):
    client, *_ = app
    rc, _ = run(factory, monkeypatch, vault, b"Subject: v\n\nx\n", env("u@example.local"), av="virus")
    assert rc == 0
    with factory() as s:
        item = s.scalars(select(QuarantineItem)).one()
    login(client, "claude-helpdesk")
    token = csrf(client, "/quarantines/virus")
    client.post(f"/quarantines/virus/{item.id}", data={"csrf": token, "action": "release", "virus_confirmed": "1"})
    with factory() as s:
        assert s.get(QuarantineItem, item.id).state == "held"  # helpdesk may not release a virus
    client.cookies.clear()
    login(client, "claude-admin")
    token = csrf(client, "/quarantines/virus")
    client.post(f"/quarantines/virus/{item.id}", data={"csrf": token, "action": "release"})
    with factory() as s:
        assert s.get(QuarantineItem, item.id).state == "held"  # no confirmation box
    client.post(f"/quarantines/virus/{item.id}", data={"csrf": token, "action": "release", "virus_confirmed": "1"})
    with factory() as s:
        assert s.get(QuarantineItem, item.id).state == "released"


def test_quarantine_view_is_harmless(app, factory, session, monkeypatch, vault):
    client, *_ = app
    raw = (b"Subject: html\nMIME-Version: 1.0\nContent-Type: text/html\n\n"
           b"<script>alert(1)</script><p>Hello <a href='http://x'>click</a><img src='http://t/x.gif'></p>\n")
    _owner(session)
    rc, _ = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=6.0)
    with factory() as s:
        item = s.scalars(select(QuarantineItem)).one()
    login(client, "claude-admin")
    page = client.get(f"/quarantines/spam/{item.id}").text
    assert "Hello" not in page  # the text is in a frame of its own
    page = client.get(f"/quarantines/spam/{item.id}/body").text
    assert "Hello" in page and "click" in page
    assert "<script>alert" not in page and "<img src='http://t" not in page and "href='http://x'" not in page


# --- root requests -----------------------------------------------------------------------------------------
def test_request_shapes_are_checked(tmp_path):
    for kind, args in (("rm -rf", {}), ("restart", {"service": "sshd"}), ("queue-delete", {"ids": ["ABC;rm"]}),
                       ("queue-hold", {"ids": "ALL"}), ("ad-secret", {"password": "a\nb"}),
                       ("certificate", {"name": "../../etc/passwd"})):
        with pytest.raises(rootreq.RequestError):
            rootreq.submit(str(tmp_path), kind, args, "t")
    assert not list((tmp_path / "requests").glob("*.json")) if (tmp_path / "requests").exists() else True


@pytest.mark.skipif(not hasattr(__import__("os"), "O_NOFOLLOW"), reason="POSIX only")
def test_root_side_never_follows_links(tmp_path):
    import os

    rootreq.submit(str(tmp_path), "apply", {}, "t")
    secret = tmp_path / "secret.json"
    secret.write_text("{}")
    req = next((tmp_path / "requests").glob("*.json"))
    req.unlink()
    os.symlink(secret, req)
    rootreq.run_all(str(tmp_path), "/bin/true", run=lambda *a, **k: None)
    assert secret.exists() and [r["state"] for r in rootreq.recent(str(tmp_path))] == ["rejected"]


def test_run_all_runs_fixed_commands_and_records(tmp_path):
    calls = []

    def fake(argv, **kw):
        calls.append((argv, kw.get("input")))
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    rootreq.submit(str(tmp_path), "queue-hold", {"ids": ["4ABCDEF123", "5BCDEF1234"]}, "web:claude-admin")
    rootreq.submit(str(tmp_path), "apply", {}, "web:claude-admin")
    rid = rootreq.submit(str(tmp_path), "restart", {"service": "postfix"}, "web:claude-admin")
    # a tampered request (kind changed on disk) is rejected, not run
    bad = tmp_path / "requests" / f"{rid}.json"
    data = json.loads(bad.read_text())
    data["args"] = {"service": "sshd"}
    bad.write_text(json.dumps(data))
    n = rootreq.run_all(str(tmp_path), "/opt/mkmg/current/venv/bin/mkmg", run=fake)
    assert n == 3
    argvs = [c[0] for c in calls]
    assert ["/usr/sbin/postsuper", "-h", "-"] in argvs
    assert calls[argvs.index(["/usr/sbin/postsuper", "-h", "-"])][1] == "4ABCDEF123\n5BCDEF1234\n"
    assert ["/opt/mkmg/current/venv/bin/mkmg", "postfix", "apply"] in argvs
    assert not any("sshd" in a for argv in argvs for a in argv)
    results = {r["id"]: r for r in rootreq.recent(str(tmp_path)) if r.get("state") != "pending"}
    assert results[rid]["state"] == "rejected" and len(results) == 3
    assert not list((tmp_path / "requests").glob("*.json"))


def test_filter_import_does_not_need_the_console():
    assert mfilter.run and services  # imports used


def test_portal_shows_and_removes_entries_kept_under_an_address(app, factory, session):
    """Imported from the other gateway (ADR-0034): the owner is an address, not an AD entry."""
    from gw.db.models_console import UserList
    from gw.rules import userlists

    client, *_ = app
    _owner(session)
    mine = userlists.add(session, "alias@example.local", "welcome", "mine.example", "test").id
    other = userlists.add(session, "other@example.local", "welcome", "other.example", "test").id
    client.post("/portal/login", data={"name": "claude-user", "password": "claude-ad-pass", "lang": "en"})
    page = client.get("/portal/lists/welcome").text
    assert "mine.example" in page and "other.example" not in page
    token = csrf(client, "/portal/lists/welcome")
    for i in (mine, other):
        client.post("/portal/lists/welcome", data={"csrf": token, "action": "delete", "id": str(i)})
    with factory() as s:
        assert s.get(UserList, mine) is None and s.get(UserList, other) is not None
