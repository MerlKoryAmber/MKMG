"""ADR-0043: recipients are compared with AD only by a rule; a rule that only blocks acts on receipt."""

from __future__ import annotations

import importlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from gw.db.models import AdAddress, AdSyncState, Setting
from gw.db.models_rules import ObjectGroup, Rule
from gw.mail.policy import BLOCKED, DUNNO, LIST_STALE, NO_MAILBOX, NOT_YET, Policy
from gw.rules import edit, store
from gw.settings import REGISTRY, SettingsService
from rules_support import add_owner, decide, facts

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
GROUPS = """
groups:
  - {name: unknown, kind: who, items: [{type: ad_unknown, value: null}]}
  - {name: known, kind: who, items: [{type: ad_known, value: null}]}
  - {name: not-known, kind: who, mode: none, items: [{type: ad_known, value: null}]}
  - {name: friend, kind: who, items: [{type: email, value: friend@example.org}]}
  - {name: old, kind: who, items: [{type: email, value: old@example.local}, {type: ad_unknown, value: null}]}
  - {name: spam, kind: what, items: [{type: spam_score, value: {min: 5}}]}
  - {name: night, kind: when, items: [{type: timeframe, value: {start: "22:00", end: "23:00"}}]}
rules:
"""


def rule(name="AD", priority=50, to="unknown", action="block", **more):
    extra = "".join(f", {k.rstrip('_')}: {v}" for k, v in more.items())
    return f"  - {{name: {name}, direction: in, priority: {priority}, to: [{to}], actions: [{{type: {action}}}]{extra}}}\n"


def load(session, *rules):
    s = SettingsService(session)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("spf.check", "off", "test")  # no questions to a real DNS
    store.import_rules(session, GROUPS + "".join(rules), "test", apply=True)


def mailboxes(session, *addresses, age=timedelta(0), now=NOW):
    for a in addresses:
        session.merge(AdAddress(address=a, synced_at=now, owner_dn=None))
    session.merge(AdSyncState(id=1, last_ok_at=now - age, address_count=len(addresses)))
    session.commit()


@pytest.fixture
def ask(factory, tmp_path):
    clock = {"now": NOW}
    p = Policy(factory, str(tmp_path / "none"), now=lambda: clock["now"])

    def go(rcpt, sender="a@example.org", port="25", ip="192.0.2.7"):
        p.refresh(force=True)
        return p.decide({"protocol_state": "RCPT", "recipient": rcpt, "sender": sender, "client_address": ip,
                         "server_port": port})

    go.clock = clock
    return go


# --- on receipt -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rules", [
    [], [rule(enabled="false")], [rule(action="quarantine")], [rule(action="drop")], [rule(what="[spam]")],
    [rule().replace("direction: in", "direction: out")], [rule(to="friend")]])
def test_without_a_rule_that_only_blocks_everybody_is_taken(session, ask, rules):
    load(session, *rules)
    mailboxes(session, "in@example.local")
    assert ask("in@example.local") == ask("no@example.local") == DUNNO


@pytest.mark.parametrize("to", ["unknown", "not-known"])
@pytest.mark.parametrize("action", ["block", "bounce"])
def test_the_rule_refuses_only_after_a_later_download(session, ask, to, action):
    load(session, rule(to=to, action=action))
    mailboxes(session, "in@example.local")
    assert ask("In@Example.local") == ask("in@example.local.") == DUNNO
    ask.clock["now"] += timedelta(minutes=1)
    assert ask("no@example.local") == NOT_YET.format(rcpt="no@example.local")
    mailboxes(session, now=NOW + timedelta(minutes=15))
    ask.clock["now"] += timedelta(minutes=20)
    assert ask("no@example.local") == NO_MAILBOX.format(rcpt="no@example.local")
    assert ask("someone@example.net") == DUNNO  # not ours: Postfix decides
    assert ask("no@example.local", port="26") == DUNNO


@pytest.mark.parametrize("to", ["unknown", "not-known"])
def test_no_list_yet_nobody_is_refused(session, ask, to):
    """AD is not connected: a rule that is on must not stop all mail."""
    load(session, rule(to=to))
    assert ask("in@example.local") == DUNNO
    session.merge(AdSyncState(id=1, last_attempt_at=NOW, last_error="refused"))
    session.commit()
    assert ask("in@example.local") == DUNNO and decide(session, facts(), "in@example.local").final == "accept"


def test_an_old_list_asks_to_come_later_and_never_refuses(session, ask):
    load(session, rule())
    mailboxes(session, "in@example.local", age=timedelta(hours=25))
    assert ask("in@example.local") == DUNNO
    assert ask("no@example.local") == LIST_STALE.format(rcpt="no@example.local")


@pytest.mark.parametrize("above,sender,refused", [
    ([rule("Friends", 60, "known, unknown", "accept", from_="[friend]")], "friend@example.org", False),
    ([rule("Friends", 60, "known, unknown", "accept", from_="[friend]")], "a@example.org", True),
    ([rule("Friends", 40, "known, unknown", "accept", from_="[friend]")], "friend@example.org", True),
    ([rule("Hold", 60, "unknown", "quarantine")], "a@example.org", False),
    ([rule("Spam", 60, "unknown", "quarantine", what="[spam]")], "a@example.org", True),
    ([rule("Maybe", 60, "unknown", "accept", what="[spam]")], "a@example.org", False),
    ([rule("Mark", 60, "unknown", "tag, tag: x")], "a@example.org", True),
    ([rule("Unused", 60, "unknown", "accept", enabled="false")], "a@example.org", True)])
def test_the_order_of_the_rules_counts(session, ask, above, sender, refused):
    load(session, rule(), *above)
    mailboxes(session, "in@example.local")
    assert (ask("no@example.local", sender) != DUNNO) is refused


def test_from_and_when_of_the_rule_count(session, ask):
    load(session, rule(from_="[friend]"))
    mailboxes(session, "in@example.local")
    assert ask("no@example.local") == DUNNO and ask("no@example.local", "friend@example.org") != DUNNO
    load(session, rule(when="[night]"))
    assert ask("no@example.local") == DUNNO  # 12:00 in Moscow


def test_a_mailbox_named_in_the_rule_is_refused_at_once(session, ask):
    load(session, rule(to="old"))
    mailboxes(session, "in@example.local", "old@example.local")
    assert ask("old@example.local") == BLOCKED.format(rcpt="old@example.local") and ask("in@example.local") == DUNNO


def test_broken_rules_refuse_nobody(session, ask):
    load(session, rule())
    mailboxes(session, "in@example.local")
    session.scalars(select(Rule)).one().body = {"to": ["unknown", "gone"], "actions": ["block"]}
    session.commit()
    assert ask("no@example.local") == DUNNO  # the filter keeps such mail in the queue


def test_a_message_that_was_taken_is_never_thrown_away_by_it(session, ask):
    """Taken because a rule above might accept it, by the outbound port, or before the rule was on."""
    now = datetime.now(UTC)
    ask.clock["now"] = now
    load(session, rule(), rule("Maybe", 60, "unknown", "accept", what="[spam]"))
    mailboxes(session, "in@example.local", now=now)
    assert ask("new@example.local") == DUNNO
    d = decide(session, facts(), "new@example.local")
    assert d.final == "accept" and not d.hits
    load(session, rule().replace("direction: in", "direction: both"))
    assert ask("new@example.local") != DUNNO and ask("new@example.local", port="26") == DUNNO
    for direction in ("in", "out"):
        assert decide(session, facts(direction), "new@example.local").final == "accept"


@pytest.mark.parametrize("when", ["known", "first_seen_unknown"])
@pytest.mark.parametrize("to", ["unknown", "old"])
def test_a_download_in_the_middle_never_ends_in_a_refusal(session, factory, ask, monkeypatch, when, to):
    """The mailbox comes with the list that is saved between two questions to the database."""
    from gw.mail import ad

    load(session, rule(to=to))
    mailboxes(session, "in@example.local")
    ask.clock["now"] += timedelta(minutes=1)
    assert ask("new@example.local").startswith("450")
    mailboxes(session, now=NOW + timedelta(minutes=15))
    ask.clock["now"] += timedelta(minutes=20)
    real = getattr(ad, when)

    def slow(s, *a):
        with factory() as other:
            mailboxes(other, "new@example.local", now=NOW + timedelta(minutes=20))
        s.expire_all()
        return real(s, *a)

    monkeypatch.setattr(ad, when, slow)
    assert ask("new@example.local").startswith("450")
    monkeypatch.undo()
    assert ask("new@example.local") == DUNNO


def test_an_unfinished_installation_gets_the_starter_set_whole(engine, session):
    session.merge(Setting(key="ad.servers", value='"dc1.example.local"', updated_by="test"))
    session.commit()
    _migrate(engine)
    session.expire_all()
    assert store.is_new_host(session) and not store.has_rules(session)


# --- in the filter --------------------------------------------------------------------------------------------
def test_other_actions_work_as_usual_rules(session):
    now = datetime.now(UTC)
    load(session, rule(action="quarantine"), rule("Known", 40, "known", "tag, tag: x"))
    mailboxes(session, "in@example.local", now=now)
    assert decide(session, facts(), "no@example.local").final == "quarantine"
    d = decide(session, facts(), "IN@example.local")
    assert d.final == "accept" and [h.rule_name for h in d.hits] == ["Known"]
    assert decide(session, facts(), "someone@example.net").final == "accept"  # the list has our domains only


def test_an_old_list_is_not_used_by_the_filter(session):
    load(session, rule(action="quarantine"))
    mailboxes(session, "in@example.local", now=datetime.now(UTC), age=timedelta(hours=25))
    assert decide(session, facts(), "no@example.local").final == "accept"


def test_the_other_ad_objects_do_not_need_a_fresh_list(session):
    store.import_rules(session, "groups: [{name: g, kind: who, items: [{type: ad_user, value: claude-u}]}]\n"
                                "rules: [{name: R, direction: in, priority: 1, to: [g], actions: [{type: block}]}]",
                       "test", apply=True)
    add_owner(session, "u@example.local", "cn=claude-u,dc=example,dc=local")
    assert decide(session, facts(), "u@example.local").final == "block"


# --- the setting is gone, the starter rule is off -------------------------------------------------------------
def test_the_starter_rule_is_off_and_the_first(starter):
    assert "ad.recipient_check" not in REGISTRY
    first = edit.ordered(starter)[0]
    assert (first.name, first.enabled, first.body["to"]) == ("Unknown recipients", False, ["ad-unknown"])
    assert not store.by_ad_list(starter)


def _migrate(engine):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
        importlib.import_module("gw.migrations.versions.0018_ad_rule").upgrade()


@pytest.mark.parametrize("check,servers,top,added", [
    (None, "dc1.example.local", 98, True), ("on", "dc1.example.local", 100, True), ("off", "dc1.example.local", 98, False),
    (None, None, 98, False), ("on", "", 98, False)])
def test_migration_keeps_what_a_working_gateway_does(engine, session, ask, check, servers, top, added):
    load(session, rule("Zed", top, "friend"), rule("Accept", 90, "friend", "accept"))
    mailboxes(session, "in@example.local")
    before = [r.name for r in edit.ordered(session)]
    for k, v in (("ad.recipient_check", check), ("ad.servers", servers)):
        if v is not None:
            session.merge(Setting(key=k, value=json.dumps(v), updated_by="test"))
    session.commit()
    _migrate(engine)
    session.expire_all()
    rows = edit.ordered(session)
    assert [r.name for r in rows] == (["Unknown recipients"] if added else []) + before
    assert session.get(Setting, "ad.recipient_check") is None
    assert len({r.priority for r in rows}) == len(rows) and all(0 <= r.priority <= 100 for r in rows)
    assert (ask("no@example.local") != DUNNO) is added
    if added:  # then the update adds what is missing of the starter set: not this rule again
        rep = store.add_missing(session, store.starter_text(), "test", apply=True)
        assert "Unknown recipients" not in rep.rules_added + rep.rules_changed
        session.expire_all()
        assert edit.ordered(session)[0].name == "Unknown recipients" and edit.ordered(session)[0].enabled


def test_migration_with_the_names_taken(engine, session):
    load(session, rule("Unknown recipients", 5))
    session.add(ObjectGroup(name="ad-unknown", kind="what", description=""))
    session.merge(Setting(key="ad.servers", value='"dc1.example.local"', updated_by="test"))
    session.commit()
    _migrate(engine)
    session.expire_all()
    assert edit.ordered(session)[0].name == "Unknown recipients-2"
    assert edit.ordered(session)[0].body["to"] == ["ad-unknown-2"] and store.load(session)


# --- console --------------------------------------------------------------------------------------------------
def test_console(engine, session, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client, save_rule

    store.import_rules(session, store.starter_text(), "test", apply=True)
    SettingsService(session).set("mail.relay_domains", "example.local", "test")
    add_users(session)
    client, _h = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    assert "Check recipients in Active Directory" not in client.get("/config/users?tab=ldap").text
    assert "Unknown recipients" in client.get("/config/users?tab=ldap").text
    rid = session.scalars(select(Rule.id).where(Rule.name == "Unknown recipients")).one()
    page = lambda: client.get(f"/rules?id={rid}&part=1").text  # noqa: E731
    assert "Address is not in AD" in page() and "There is no list of mailboxes" in page()
    mailboxes(session, "in@example.local", now=datetime.now(UTC))
    assert "There is no list of mailboxes" not in page() and "refused at once" in page()
    assert save_rule(client, rid, enabled="1").status_code == 303
    session.expire_all()
    assert store.by_ad_list(session)
    assert save_rule(client, rid, remove=[("actions", "block")], add=[("actions", "quarantine")]).status_code == 303
    assert "refused at once" not in page()  # taken first, then the quarantine
    gid = session.scalars(select(ObjectGroup.id).where(ObjectGroup.name == "welcomelist")).one()
    r = client.post(f"/objects/who/{gid}", data={"csrf": csrf(client, "/objects/who"), "action": "add_item",
                                                 "type": "ad_known"}, follow_redirects=False)
    assert r.status_code == 303 and "Address is in AD" in client.get(f"/objects/who/{gid}").text
