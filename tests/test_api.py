"""ADR-0042: the quarantine for other systems — keys, whose messages they see, what they may do."""

from __future__ import annotations

import re
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from console_support import add_users, csrf, login, make_client
from gw import apikeys, events
from gw.db.models import Audit, Message, utcnow
from gw.db.models_console import ApiKey
from gw.db.models_rules import ActionLog, QuarantineItem, RuleHit
from gw.quarantine import store as qstore
from gw.settings import SettingsService
from gw.web import api, auth, labels
from rules_support import add_owner

API = "/api/v1/quarantine"
PAGE = "/config/api"
OWNER = "cn=claude-u,ou=staff,dc=example,dc=local"
RAW = (b"From: Shop <news@shop.example>\nTo: u@example.local\nSubject: Sale\nX-Secret: internal\nMIME-Version: 1.0\n"
       b"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\n\n"
       b"<p>Buy <b>now</b></p><script>alert(1)</script>\n--b\nContent-Type: application/pdf\n"
       b"Content-Disposition: attachment; filename=price.pdf\n\nPDFDATA\n--b--\n")


@pytest.fixture
def app(engine, session, vault, tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "FAILED", auth._Failed())  # counted for all tests of the process otherwise
    add_users(session)
    client, host = make_client(engine, vault, tmp_path)
    client.host = host
    return client


def put(session, vault, n=1, rcpt="u@example.local", kind="spam", subject="Sale", raw=RAW, score=6.04):
    gw_id = f"gw-claude{n:04d}"
    if session.get(Message, gw_id) is None:
        session.add(Message(gw_id=gw_id, env_from="news@shop.example", direction="in", port=25,
                            received_at=utcnow()))
        session.commit()
    return qstore.put(session, vault, gw_id, raw, [(rcpt, kind)], "news@shop.example", subject, score)[0].id


def make(session, scope="user", rights=("view", "release", "delete"), where="", days=30, name=None) -> dict:
    n = len(session.scalars(select(ApiKey)).all())
    key = apikeys.create(session, name or f"claude {n}", scope, set(rights), where, days, "test")
    return {"Authorization": f"Bearer {key}"}


def code(r):
    return r.status_code, r.json()["error"]["code"]


def state(session, item):
    session.expire_all()
    return session.get(QuarantineItem, item).state


# --- the key ------------------------------------------------------------------------------------------------
def test_nothing_without_a_good_key(app, session, vault):
    item = put(session, vault)
    good = make(session, "all")
    late = make(session, "all", name="late")
    session.scalars(select(ApiKey).where(ApiKey.name == "late")).one().expires_at = utcnow() - timedelta(seconds=1)
    session.commit()
    login(app, "claude-admin")  # a signed-in browser is not a key
    for headers in ({}, {"Authorization": "Bearer "}, {"Authorization": "Bearer mkmg_wrong"}, late,
                    {"Authorization": good["Authorization"].replace("Bearer", "Basic")},
                    {"Authorization": good["Authorization"][:-1]}):
        for call in (lambda h: app.get(API, headers=h), lambda h: app.get(f"{API}/{item}", headers=h),
                     lambda h: app.post(f"{API}/{item}/release", headers=h),
                     lambda h: app.post(f"{API}/{item}/delete", headers=h)):
            r = call(headers)
            assert r.status_code in (401, 429) and "Sale" not in r.text, headers
    assert state(session, item) == "held" and not app.host.sent
    assert app.get(API, headers=good).status_code == 200  # wrong keys from the same address do not stop a good one
    assert app.get(API, headers={"Authorization": good["Authorization"].replace("Bearer", "bearer")}).status_code == 200


def test_the_key_itself_is_nowhere(app, session):
    key = make(session)["Authorization"].split()[1]
    row = session.scalars(select(ApiKey)).one()
    assert key.startswith("mkmg_") and len(key) > 45 and row.key_hash == apikeys.digest(key)
    kept = [str(v) for r in (row, *session.scalars(select(Audit))) for v in vars(r).values()]
    assert not [v for v in kept if key in v]


def test_a_revoked_key_stops_at_once(app, session):
    key = make(session, "all")
    assert app.get(API, headers=key).status_code == 200
    apikeys.revoke(session, session.scalars(select(ApiKey.id)).one(), "test")
    assert code(app.get(API, headers=key)) == (401, "unauthorized")


@pytest.mark.parametrize("ip,where,ok", [
    ("10.0.0.5", "10.0.0.5", True), ("10.0.0.6", "10.0.0.5", False), ("10.0.1.9", "10.0.0.5, 10.0.1.0/24", True),
    ("::ffff:10.0.0.5", "10.0.0.5", True), ("2001:db8::1", "10.0.0.0/8", False), ("testclient", "10.0.0.0/8", False),
    ("10.9.9.9", "", True)])
def test_addresses_of_a_key(ip, where, ok):
    assert apikeys.works_from(ApiKey(networks=" ".join(apikeys.networks(where))), ip) is ok


def test_a_key_from_another_address_is_refused_and_noted(app, session, vault):
    item = put(session, vault)
    key = make(session, "all", where="10.0.0.5", name="claude far")
    assert code(app.post(f"{API}/{item}/delete", headers=key)) == (403, "address_not_allowed")
    assert state(session, item) == "held"
    row = session.scalars(select(Audit).where(Audit.action == "login.api.failed")).one()
    assert row.object == "claude far" and "address" in row.new_value and session.scalars(select(ApiKey)).one().last_used_at is None


def test_wrong_keys_are_noted_and_then_only_counted(app, session):
    codes = [app.get(API, headers={"Authorization": f"Bearer mkmg_{i}"}).status_code for i in range(30)]
    assert codes == [401] * 20 + [429] * 10
    noted = len(session.scalars(select(Audit).where(Audit.action == "login.api.failed")).all())
    assert 1 <= noted <= 20  # the limit of failed sign-ins from one address (ADR-0039)


def test_the_audit_log_and_syslog_show_a_wrong_key(app, session):
    far = make(session, "all", where="10.0.0.5", name="claude far")
    app.get(API, headers={"Authorization": "Bearer mkmg_wrong"})
    app.get(API, headers=far)  # right after a wrong key from the same address: named all the same
    login(app, "claude-admin")
    page = app.get("/audit")
    assert page.status_code == 200 and "Request to the API with a wrong key" in page.text
    assert "the key is wrong, revoked or expired" in page.text and "claude far" in page.text
    assert "unknown account" not in page.text
    rows = session.scalars(select(Audit).where(Audit.action == "login.api.failed").order_by(Audit.id)).all()
    got = [next(events._audit(session, str(r.id), "login")) for r in rows]
    assert [(e["client_ip"], e["reason"], e["result"]) for e in got] == [
        ("testclient", "key", "failure"), ("testclient", "address", "failure")]
    for action in ("login.api.failed", "api.key.add"):  # an odd line does not close the page
        assert labels.audit_value(action, "not json", "en")[0]


def test_limit_of_requests(app, session):
    SettingsService(session).set("api.requests_per_minute", 3, "test")
    one, two = make(session, "all"), make(session, "all")
    got = [app.get(API, headers=one) for _ in range(5)]
    assert [r.status_code for r in got] == [200, 200, 200, 429, 429]
    assert 1 <= int(got[3].headers["retry-after"]) <= 61
    assert app.get(API, headers=two).status_code == 200  # each key has its own count


def test_the_limiter_starts_anew_every_minute_and_does_not_grow():
    now = [0.0]
    lim = apikeys.Limiter(clock=lambda: now[0], size=3)
    assert [lim.hit("a", 2) for _ in range(3)] == [0, 0, 61]
    now[0] = 59.5
    assert lim.hit("a", 2) == 1
    now[0] = 60
    assert lim.hit("a", 2) == 0
    for i in range(10):
        lim.hit(i, 1)
    assert len(lim._seen) == 3


# --- whose messages -----------------------------------------------------------------------------------------
def test_a_user_key_sees_only_the_named_mailbox_and_its_aliases(app, session, vault):
    add_owner(session, "u@example.local", OWNER)
    add_owner(session, "alias@example.local", OWNER)
    add_owner(session, "z@example.local", OWNER.replace("claude-u", "claude-z"))
    mine, alias = put(session, vault), put(session, vault, 2, rcpt="ALIAS@example.local", subject="Alias")
    other = put(session, vault, 3, rcpt="z@example.local", subject="Not yours")
    key = make(session)
    for user in ("u@example.local", "U@Example.local", "alias@example.local"):
        got = app.get(API, headers=key, params={"user": user}).json()["messages"]
        assert [m["id"] for m in got] == [alias, mine], user
    who = {"user": "u@example.local"}
    assert code(app.get(f"{API}/{other}", headers=key, params=who)) == (404, "not_found")
    for what in ("release", "delete"):
        assert code(app.post(f"{API}/{other}/{what}", headers=key, params=who)) == (404, "not_found")
    assert state(session, other) == "held" and not app.host.sent
    assert app.get(API, headers=key, params={"user": "nobody@example.local"}).json()["messages"] == []


@pytest.mark.parametrize("params,want", [
    ({}, "user_required"), ({"user": ""}, "user_required"), ({"user": " "}, "user_required"),
    ({"user": "u"}, "bad_user"), ({"user": "a@b@c"}, "bad_user"), ({"user": "u@example.local, z@example.local"}, "bad_user"),
    ({"usr": "u@example.local"}, "bad_parameter"),
    ([("user", "u@example.local"), ("user", "z@example.local")], "bad_parameter")])
def test_a_user_key_must_name_one_mailbox(app, session, vault, params, want):
    item = put(session, vault)
    key = make(session)
    for r in (app.get(API, headers=key, params=params), app.get(f"{API}/{item}", headers=key, params=params),
              app.post(f"{API}/{item}/delete", headers=key, params=params)):
        assert code(r) == (400, want)
    assert state(session, item) == "held"


def test_a_key_for_all_messages(app, session, vault):
    a, b = put(session, vault), put(session, vault, 2, rcpt="z@example.local")
    key = make(session, "all")
    assert [m["id"] for m in app.get(API, headers=key).json()["messages"]] == [b, a]
    assert [m["id"] for m in app.get(API, headers=key, params={"user": "z@example.local"}).json()["messages"]] == [b]
    # an empty or misspelt mailbox is an error, never the messages of everybody
    assert code(app.get(API, headers=key, params={"user": ""})) == (400, "user_required")
    assert code(app.get(API, headers=key, params={"usr": "z@example.local"})) == (400, "bad_parameter")


@pytest.mark.parametrize("scope", ["user", "all"])
def test_viruses_do_not_exist_here(app, session, vault, scope):
    bad = put(session, vault, kind="virus", subject="Trojan")
    held = put(session, vault, 2, kind="attachment", subject="Invoice")
    key, who = make(session, scope), {"user": "u@example.local"}
    got = app.get(API, headers=key, params=who | {"state": "any"}).json()["messages"]
    assert [m["id"] for m in got] == [held] and "kind" not in got[0]
    assert app.get(f"{API}/{bad}", headers=key, params=who).status_code == 404
    for what in ("release", "delete"):
        assert app.post(f"{API}/{bad}/{what}", headers=key, params=who).status_code == 404
    assert state(session, bad) == "held" and not app.host.sent


def test_a_found_virus_is_a_virus_whatever_rule_held_it(app, session, factory, monkeypatch, vault):
    """A rule above "Virus" put it into the quarantine: still only for administrators."""
    from gw.rules import store
    from rules_support import EICAR, env, run

    store.import_rules(session, "rules:\n  - {name: All, direction: in, priority: 99, "
                                "actions: [{type: quarantine, kind: attachment}]}\n", "test", apply=True)
    raw = b"Subject: claude\n\n" + EICAR
    assert run(factory, monkeypatch, vault, raw, env("u@example.local"), av="virus")[0] == 0
    assert run(factory, monkeypatch, vault, raw, env("v@example.local"), av="clean")[0] == 0
    session.expire_all()
    kinds = {i.recipient: (i.kind, i.id) for i in session.scalars(select(QuarantineItem))}
    assert kinds["u@example.local"][0] == "virus" and kinds["v@example.local"][0] == "attachment"
    assert app.get(f"{API}/{kinds['u@example.local'][1]}", headers=make(session, "all")).status_code == 404
    login(app, "claude-helpdesk")
    assert app.get(f"/quarantines/mail/{kinds['u@example.local'][1]}/body").status_code == 404
    login(app, "claude-admin")
    assert ">All<" in app.get(f"/quarantines/virus/{kinds['u@example.local'][1]}").text  # the rule that held it


# --- the list and a message ----------------------------------------------------------------------------------
def test_pages_states_and_search(app, session, vault):
    ids = [put(session, vault, n, subject=f"Offer {n}") for n in range(1, 6)]
    qstore.delete(session, ids[0], "test")
    key = make(session, "all")
    seen, before = [], None
    while True:
        r = app.get(API, headers=key, params={"limit": 2, **({"before": before} if before else {})}).json()
        seen += [m["id"] for m in r["messages"]]
        before = r["next"]
        if before is None:
            break
    assert seen == ids[:0:-1]
    names = lambda **p: [m["subject"] for m in app.get(API, headers=key, params=p).json()["messages"]]  # noqa: E731
    assert names(state="deleted") == ["Offer 1"] and len(names(state="any")) == 5
    assert names(q="offer 3") == ["Offer 3"] and names(q="%") == []
    for bad in ({"limit": 0}, {"limit": 201}, {"limit": "x"}, {"limit": "٣"}, {"before": -1}, {"before": 10**12},
                {"state": "virus"}):
        assert code(app.get(API, headers=key, params=bad)) == (400, "bad_parameter"), bad


def test_a_message_is_plain_text_without_files(app, session, vault):
    item = put(session, vault)
    session.add(RuleHit(gw_id="gw-claude0001", recipient="u@example.local", rule_name="Spam low", rule_version=1,
                        action="quarantine", at=utcnow()))
    session.commit()
    r = app.get(f"{API}/{item}", headers=make(session), params={"user": "u@example.local"})
    m = r.json()
    assert r.headers["content-type"] == "application/json" and r.headers["cache-control"] == "no-store"
    assert (m["sender"], m["recipient"], m["subject"], m["score"], m["state"]) == (
        "news@shop.example", "u@example.local", "Sale", 6.0, "held")
    assert m["headers"]["from"] == "Shop <news@shop.example>" and "Buy" in m["text"] and "now" in m["text"]
    assert "<" not in m["text"] and "alert" not in m["text"] and not m["text_cut"]
    assert m["attachments"] == [{"name": "price.pdf", "type": "application/pdf", "size": 7}]
    assert "PDFDATA" not in r.text and "internal" not in r.text and "rules" not in m
    assert m["received_at"].endswith("+00:00") and m["expires_at"] > m["received_at"]
    assert app.get(f"{API}/{item}", headers=make(session, "all")).json()["rules"] == ["Spam low"]


def test_only_a_look_of_the_owner_counts_as_read(app, session, vault):
    item = put(session, vault)
    row = lambda: (session.expire_all(), session.get(QuarantineItem, item))[1]  # noqa: E731
    app.get(API, headers=make(session, "all"))
    app.get(f"{API}/{item}", headers=make(session, "all"), params={"user": "u@example.local"})
    assert row().seen_at is not None and row().owner_seen_at is None
    r = app.get(f"{API}/{item}", headers=make(session), params={"user": "u@example.local"})
    assert row().owner_seen_at is not None and r.json()["read"] is True


def test_a_broken_file_does_not_count_as_read(app, session, vault):
    item = put(session, vault)
    Path(session.get(QuarantineItem, item).path).write_bytes(b"")
    r = app.get(f"{API}/{item}", headers=make(session), params={"user": "u@example.local"})
    assert code(r) == (503, "unreadable")
    session.expire_all()
    assert session.get(QuarantineItem, item).owner_seen_at is None


# --- deliver and delete ---------------------------------------------------------------------------------------
def test_deliver_once(app, session, vault):
    item = put(session, vault)
    key, who = make(session, name="claude app"), {"user": "u@example.local"}
    r = app.post(f"{API}/{item}/release", headers=key, params=who)
    assert r.status_code == 200 and r.json()["state"] == "released"
    assert [argv[-1] for argv, _b in app.host.sent] == ["u@example.local"]
    for what in ("release", "delete"):  # the other system asks again after a broken connection
        r = app.post(f"{API}/{item}/{what}", headers=key, params=who)
        assert code(r) == (409, "already_handled") and "released" in r.json()["error"]["message"]
    assert len(app.host.sent) == 1
    act = session.scalars(select(ActionLog).where(ActionLog.action == "release")).one()
    assert act.actor == "api:claude app" and labels.actor(act.actor, "ru") == "claude app (ключ API)"
    m = app.get(f"{API}/{item}", headers=key, params=who).json()
    assert m["text"] is None and m["attachments"] == []


def test_delete(app, session, vault):
    item = put(session, vault)
    path = session.get(QuarantineItem, item).path
    r = app.post(f"{API}/{item}/delete", headers=make(session, "all"))
    assert r.status_code == 200 and r.json()["state"] == "deleted" and not app.host.sent
    assert not Path(path).exists()


@pytest.mark.parametrize("right", ["view", "release", "delete"])
def test_a_key_does_only_what_it_may(app, session, vault, right):
    item = put(session, vault)
    key = make(session, "all", rights=(right,))
    calls = {"view": lambda: (app.get(API, headers=key), app.get(f"{API}/{item}", headers=key)),
             "release": lambda: (app.post(f"{API}/{item}/release", headers=key),),
             "delete": lambda: (app.post(f"{API}/{item}/delete", headers=key),)}
    for name, call in calls.items():
        if name != right:
            assert [code(r) for r in call()] == [(403, "not_allowed")] * len(call())
    assert state(session, item) == "held" and not app.host.sent
    assert {r.status_code for r in calls[right]()} == {200}


def test_a_failed_delivery_keeps_the_message(engine, session, vault, tmp_path):
    client, _h = make_client(engine, vault, tmp_path,
                             sendmail_run=lambda argv, **_k: subprocess.CompletedProcess(
                                 argv, 75, b"", b"no space"))
    item = put(session, vault)
    r = client.post(f"{API}/{item}/release", headers=make(session, "all"))
    assert code(r) == (503, "not_done") and "no space" not in r.text and state(session, item) == "held"


def test_the_database_does_not_answer(app, session, vault, monkeypatch):
    item, key = put(session, vault), make(session, "all")

    def broken(*_a, **_k):
        raise OperationalError("select", {}, Exception("claude secret address"))

    monkeypatch.setattr(apikeys, "find", broken)
    for r in (app.get(API, headers=key), app.post(f"{API}/{item}/release", headers=key)):
        assert code(r) == (503, "try_later") and "secret" not in r.text and r.headers["retry-after"]


def test_errors_are_always_json(app, session):
    key = make(session, "all")
    for path in ("9" * 5000, "abc", "-1", "0", "99999999999", "\u0663"):
        assert code(app.get(f"{API}/{path}", headers=key)) == (404, "not_found"), path[:20]
    assert code(app.get("/api/v2/quarantine", headers=key)) == (404, "not_found")
    assert code(app.put(API, headers=key)) == (405, "method_not_allowed")
    assert "detail" in app.get("/claude-nowhere").json()  # the console's own pages as before


def test_large_messages_one_at_a_time(app, session, vault):
    big = put(session, vault, raw=RAW + b"x" * (3 << 20))
    small, key = put(session, vault, 2), make(session, "all")
    assert app.get(f"{API}/{big}", headers=key).status_code == 200
    with api._large:
        assert code(app.get(f"{API}/{big}", headers=key)) == (503, "busy")
        assert app.get(f"{API}/{small}", headers=key).status_code == 200
    assert app.get(f"{API}/{big}", headers=key).status_code == 200  # the place is free again


def test_a_key_revoked_at_this_very_moment(app, session, monkeypatch):
    key, found = make(session, "all"), apikeys.find

    def find(s, k):
        row = found(s, k)
        s.connection().exec_driver_sql("delete from api_keys")
        return row

    monkeypatch.setattr(apikeys, "find", find)
    assert code(app.get(API, headers=key)) == (401, "unauthorized")


def test_migration_0016(tmp_path):
    import importlib.util

    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    path = Path(apikeys.__file__).parent / "migrations" / "versions" / "0016_virus_kind.py"
    spec = importlib.util.spec_from_file_location("m0016", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with eng.begin() as c:
        c.exec_driver_sql("create table quarantine_items (id integer, gw_id text, recipient text, kind text, state text)")
        c.exec_driver_sql("create table verdicts (gw_id text, source text, result text)")
        c.exec_driver_sql("insert into verdicts values ('a','antivirus','virus'),('b','antivirus','clean'),"
                          "('c','antivirus','virus'),('d','antivirus','virus')")
        c.exec_driver_sql("insert into quarantine_items values (1,'a','u','attachment','held'),"
                          "(2,'b','u','attachment','held'),(3,'c','u','spam','deleted'),(4,'d','u','virus','held')")
        with Operations.context(MigrationContext.configure(c)):
            m.upgrade()
            rows = dict(c.exec_driver_sql("select id, kind from quarantine_items").all())
            assert rows == {1: "virus", 2: "attachment", 3: "spam", 4: "virus"}
            m.downgrade()


@pytest.mark.parametrize("path", [f"{API}/1/release", f"{API}/1/delete"])
def test_a_link_cannot_do_anything(app, session, vault, path):
    assert put(session, vault) == 1
    assert app.get(path, headers=make(session, "all")).status_code == 405 and state(session, 1) == "held"


# --- the page -------------------------------------------------------------------------------------------------
def test_only_an_administrator_sees_the_keys(app, session):
    make(session, name="claude app")
    for role in ("audit", "helpdesk", "qmanager"):
        login(app, f"claude-{role}")
        assert app.get(PAGE).status_code == 403
        assert app.post(PAGE, data={"csrf": csrf(app), "action": "add"}).status_code == 403
        if role != "qmanager":
            assert PAGE not in app.get("/config").text
    login(app, "claude-admin")
    assert "claude app" in app.get(PAGE).text and PAGE in app.get("/config").text


def test_make_use_and_revoke_a_key_in_the_console(app, session, vault):
    item = put(session, vault)
    login(app, "claude-admin")
    data = {"csrf": csrf(app, PAGE), "action": "add", "name": " claude  app ", "scope": "user", "days": "90",
            "rights[]": ["view", "release"], "networks": ""}
    page = app.post(PAGE, data=data)
    key = re.search(r'value="(mkmg_[^"]+)"', page.text)[1]
    assert page.status_code == 200 and "claude app" in page.text
    assert key not in app.get(PAGE).text  # only once
    head, who = {"Authorization": f"Bearer {key}"}, {"user": "u@example.local"}
    assert app.get(f"{API}/{item}", headers=head, params=who).status_code == 200
    assert app.post(f"{API}/{item}/delete", headers=head, params=who).status_code == 403
    row = session.scalars(select(ApiKey)).one()
    assert (row.name, row.scope, row.can_delete, row.created_by) == ("claude app", "user", False, "web:claude-admin")
    assert row.last_ip == "testclient" and "testclient" in app.get(PAGE).text
    r = app.post(PAGE, data={"csrf": csrf(app, PAGE), "action": "revoke", "id": str(row.id)}, follow_redirects=False)
    assert r.status_code == 303 and app.get(API, headers=head, params=who).status_code == 401
    audit = [a.action for a in session.scalars(select(Audit).where(Audit.action.like("api.%")).order_by(Audit.id))]
    assert audit == ["api.key.add", "api.key.delete"]
    assert labels.audit_action("api.key.add", "ru") == "Ключ API создан"
    line = session.scalars(select(Audit).where(Audit.action == "api.key.add")).one().new_value
    assert labels.audit_value("api.key.add", line, "ru")[0] == (
        "От имени сотрудника; Смотреть, Доставить; Любой адрес; 90 дней")
    assert app.get("/audit").status_code == 200


@pytest.mark.parametrize("change", [
    {"name": ""}, {"name": "<b>"}, {"name": "x" * 65}, {"name": "taken"}, {"scope": "admin"}, {"rights[]": []},
    {"rights[]": ["view", "virus"]}, {"days": "7"}, {"days": ""}, {"networks": "10.0.0.300"},
    {"networks": " ".join(f"10.0.0.{i}" for i in range(51))}])
def test_a_bad_form_makes_no_key(app, session, change):
    make(session, name="taken")
    login(app, "claude-admin")
    data = {"csrf": csrf(app, PAGE), "action": "add", "name": "claude", "scope": "user", "rights[]": ["view"],
            "days": "30", "networks": "10.0.0.5"} | change
    r = app.post(PAGE, data=data)
    assert r.status_code == 400 and "mkmg_" not in r.text and len(session.scalars(select(ApiKey)).all()) == 1


def test_the_limit_is_changed_on_the_page(app, session):
    login(app, "claude-admin")
    post = lambda v: app.post(PAGE, data={"csrf": csrf(app, PAGE), "api.requests_per_minute": v},  # noqa: E731
                              follow_redirects=False).status_code
    assert post("7") == 303 and SettingsService(session).get("api.requests_per_minute") == 7
    assert post("0") == 400
