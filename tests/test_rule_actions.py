"""Rule actions added 20.12.2026 (owner:): subject tag, header removal, another
recipient, another delivery host, bounce / drop, notice to each recipient, tag in the Tracking Center."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from gw.db.models import Recipient
from gw.db.models_rules import ActionLog, RuleHit
from gw.mail import postfix
from gw.rules import modify, store
from gw.rules.engine import RuleError, check_actions
from gw.settings import SettingsService
from gw.settings import validators as v
from rules_support import Sendmail, env, run

RAW = (b"From: Partner <a@example.org>\nTo: <u@example.local>\nSubject: claude hello\n"
       b"X-Mailer: claude-mailer\n  folded\nDate: Sun, 20 Dec 2026 10:00:00 +0300\n"
       b"Message-ID: <claude-2@example.org>\n\nhello\n")


def _rules(session, actions: str, direction: str = "in") -> None:
    s = SettingsService(session)
    s.set("mail.relay_domains", "example.local", "test")
    store.import_rules(session, f"""
groups: []
rules:
  - name: Claude action
    direction: {direction}
    priority: 50
    actions: [{actions}]
""", "test", apply=True)


def _delivered(sm: Sendmail) -> list[tuple[list[str], bytes]]:
    return [(c[c.index("--") + 1:], b) for c, b in sm.calls if c[c.index("-f") + 1] != ""]


def _status(factory, address="u@example.local") -> str:
    with factory() as s:
        return s.scalars(select(Recipient.status).where(Recipient.address == address)).one()


# --- checks -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [
    {"type": "header_remove", "field": "From"},
    {"type": "header_remove", "field": "content-type"},
    {"type": "header_remove", "field": "Content-ID"},
    {"type": "header_remove", "field": "content-language"},
    {"type": "header_remove", "field": "X-MKMG-ID"},
    {"type": "header_remove", "field": "bad name"},
    {"type": "subject_tag", "tag": " "},
    {"type": "subject_tag", "tag": "[x]", "position": "middle"},
    {"type": "redirect", "to": "nobody"},
    {"type": "route", "host": "Bad Name"},
    {"type": "tag", "tag": "a" * 25},
    {"type": "tag", "tag": "a\nb"},
])
def test_bad_new_actions_are_refused(bad):
    with pytest.raises(RuleError):
        check_actions([bad])


def test_one_final_action_only():
    with pytest.raises(RuleError):
        check_actions([{"type": "bounce"}, {"type": "drop"}])
    assert [a.type for a in check_actions([{"type": "drop"}, {"type": "tag", "tag": "x"},
                                           {"type": "subject_tag", "tag": "[x]"}])] == ["subject_tag", "tag", "drop"]


# --- message changes ------------------------------------------------------------------------------------------
def test_remove_header_and_tag_subject_once():
    out = modify.remove_header(RAW, "x-mailer")
    assert b"X-Mailer" not in out and b"folded" not in out and out.endswith(b"\n\nhello\n")
    tagged, subject = modify.tag_subject(RAW, "claude hello", "[EXT]")
    assert b"Subject: [EXT] claude hello" in tagged and subject == "[EXT] claude hello"
    assert modify.tag_subject(tagged, subject, "[ext]") == (tagged, subject)  # already there: no second tag
    after, _s = modify.tag_subject(RAW, "claude hello", "(checked)", "suffix")
    assert b"Subject: claude hello (checked)" in after


def test_subject_tag_and_header_removal_on_delivery(session, factory, monkeypatch, vault):
    _rules(session, '{type: subject_tag, tag: "[SPAM __SCORE__]"}, {type: header_remove, field: X-Mailer}')
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0
    ((rcpts, body),) = _delivered(sm)
    assert rcpts == ["u@example.local"] and b"Subject: [SPAM 0.5] claude hello" in body
    assert b"X-Mailer" not in body and b"claude-mailer" not in body


# --- where the message goes ---------------------------------------------------------------------------------
def test_redirect_delivers_to_the_new_address_only(session, factory, monkeypatch, vault):
    _rules(session, "{type: redirect, to: claude-review@example.local}")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"))
    assert rc == 0
    assert [r for r, _b in _delivered(sm)] == [["claude-review@example.local"]]
    assert _status(factory) == "delivered" and _status(factory, "v@example.local") == "delivered"
    with factory() as s:
        logs = s.scalars(select(ActionLog).where(ActionLog.action == "redirect")).all()
    assert sorted(x.recipient for x in logs) == ["u@example.local", "v@example.local"]
    assert {x.detail for x in logs} == {"claude-review@example.local"}


def test_route_marks_the_message_for_the_delivery_host(session, factory, monkeypatch, vault):
    SettingsService(session).set("mail.delivery_hosts", "claude-relay=[10.0.0.5]:2525", "test")
    _rules(session, "{type: route, host: claude-relay}")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0
    ((rcpts, body),) = _delivered(sm)
    assert rcpts == ["u@example.local"] and b"X-MKMG-Route: claude-relay\n" in body
    with factory() as s:
        assert "route:claude-relay" in s.scalars(select(RuleHit.action)).all()


def test_route_to_a_host_removed_from_the_list_waits_in_the_queue(session, factory, monkeypatch, vault):
    _rules(session, "{type: route, host: claude-gone}")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 75 and not _delivered(sm)  # exit 75: Postfix keeps the message and retries, nothing lost
    assert _status(factory) not in ("delivered", "blocked")


def test_route_header_from_outside_never_reaches_postfix(session, factory, monkeypatch, vault):
    _rules(session, "{type: tag, tag: plain}")
    planted = RAW.replace(b"Subject:", b"X-MKMG-Route: claude-relay\nSubject:")
    rc, sm = run(factory, monkeypatch, vault, planted, env("u@example.local"))
    assert rc == 0 and b"X-MKMG-Route" not in _delivered(sm)[0][1]


def test_delivery_hosts_validated_and_rendered_as_filter(session):
    assert v.delivery_hosts("claude-a=[10.0.0.5]:25 claude-b=mx.example.local") is None
    for bad in ("-claude=[10.0.0.5]", "claude_a=[10.0.0.5]", "a=10.0.0.5", "a=[x] a=[y]", "a", "a=[x]:99999"):
        assert v.delivery_hosts(bad) is not None, bad
    s = SettingsService(session)
    s.set("mail.delivery_hosts", "claude-a=[10.0.0.5]:2525 claude-b=mx.example.local", "test")
    checks = postfix.render(postfix.MailSettings.from_service(s), "gw.example.local")[postfix.HEADER_CHECKS]
    lines = checks.splitlines()
    assert "/^X-MKMG-Route: claude-a$/ FILTER relay:[10.0.0.5]:2525" in lines
    assert "/^X-MKMG-Route: claude-b$/ FILTER relay:mx.example.local" in lines
    assert lines[-1] == "/^X-MKMG-Route:/ HOLD"  # any other name: held, never the usual way unasked
    assert "/^X-MKMG-Hold:/ HOLD" in lines and "/^X-MKMG-ID:/ INFO" in lines


# --- final actions --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("final,ndr_setting,reports", [
    ("block", "off", 0), ("block", "on", 1), ("bounce", "off", 1), ("drop", "on", 0),
])
def test_block_bounce_drop_reports(session, factory, monkeypatch, vault, final, ndr_setting, reports):
    SettingsService(session).set("rules.ndr_on_block", ndr_setting, "test")
    _rules(session, f"{{type: {final}}}")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0 and not _delivered(sm)
    ndrs = [c for c, b in sm.calls if c[c.index("-f") + 1] == "" and b"Undelivered" in b]
    assert len(ndrs) == reports and all(c[-1] == "a@example.org" for c in ndrs)
    assert _status(factory) == "blocked"
    with factory() as s:
        assert final in s.scalars(select(RuleHit.action)).all()


# --- notice to each recipient, tag ---------------------------------------------------------------------------
def test_notify_each_recipient(session, factory, monkeypatch, vault):
    _rules(session, "{type: notify, to: __RCPT__}")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"))
    assert rc == 0
    notices = [c[-1] for c, b in sm.calls if b"Claude action" in b]
    assert sorted(notices) == ["u@example.local", "v@example.local"]


def test_tag_is_searchable_in_the_tracking_center(engine, session, factory, monkeypatch, vault, tmp_path):
    from console_support import add_users, login, make_client

    _rules(session, "{type: tag, tag: claude-finance}")
    rc, _sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    with factory() as s:
        (gw_id,) = s.scalars(select(RuleHit.gw_id).where(RuleHit.action == "tag:claude-finance")).all()
    assert gw_id in client.get("/tracking?tag=claude-finance").text
    assert gw_id not in client.get("/tracking?tag=claude-other").text
    card = client.get(f"/tracking/{gw_id}").text
    assert "Метка: claude-finance" in card or "Tag: claude-finance" in card


def test_rule_editor_round_trip_of_new_actions(engine, session, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client
    from gw.db.models_rules import Rule

    SettingsService(session).set("mail.delivery_hosts", "claude-relay=[10.0.0.5]", "test")
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    token = csrf(client, "/rules/new")
    page = client.get("/rules/new").text
    assert '<option value="claude-relay">' in page
    r = client.post("/rules/save", data={
        "csrf": token, "name": "claude-all", "direction": "in", "priority": "40", "enabled": "1",
        "subject_tag": "[EXT]", "subject_position": "suffix", "header_remove": "X-Mailer",
        "redirect_to": "claude-review@example.local", "route_host": "claude-relay", "notify_rcpt": "1",
        "tag": "claude-t", "final": "bounce"}, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    session.expire_all()
    rule = session.scalars(select(Rule).where(Rule.name == "claude-all")).one()
    types = {a["type"]: a for a in rule.body["actions"]}
    assert types["subject_tag"] == {"type": "subject_tag", "tag": "[EXT]", "position": "suffix"}
    assert types["route"]["host"] == "claude-relay" and types["notify"]["to"] == "__RCPT__"
    assert set(types) == {"subject_tag", "header_remove", "redirect", "route", "notify", "tag", "bounce"}
    page = client.get(f"/rules/{rule.id}").text
    assert 'value="X-Mailer"' in page and 'value="claude-review@example.local"' in page
    assert '<option value="claude-relay" selected>' in page and '<option value="bounce" selected>' in page
    bad = client.post("/rules/save", data={"csrf": token, "name": "claude-bad", "direction": "in",
                                           "priority": "40", "header_remove": "From", "subject_tag": "[keep]",
                                           "tag": "claude-keep", "final": "drop"})
    assert bad.status_code == 400
    # what was typed stays in the form, the reason is in Russian without technical text
    assert 'value="From"' in bad.text and 'value="[keep]"' in bad.text and 'value="claude-keep"' in bad.text
    assert '<option value="drop" selected>' in bad.text
    assert "claude-bad: header_remove" not in bad.text  # the reason from the catalog, not the technical text
    from gw.rules.engine import prepare_rule
    from gw.web import labels

    with pytest.raises(RuleError) as exc:
        prepare_rule(None, "claude-bad", 1, "in", 40, {"actions": [{"type": "header_remove", "field": "From"}]}, {})
    assert str(exc.value).startswith("claude-bad: ") and "удалять нельзя" in labels.error(exc.value, "ru")
    # editing an existing rule: the refused input is shown, not the saved values
    bad = client.post("/rules/save", data={"csrf": token, "id": str(rule.id), "name": "claude-all",
                                           "direction": "in", "priority": "40", "header_remove": "Content-ID",
                                           "final": "none"})
    assert bad.status_code == 400 and 'value="Content-ID"' in bad.text and 'value="X-Mailer"' not in bad.text


def test_redirect_retry_after_partial_delivery_sends_nothing_twice(engine, session, factory, monkeypatch, vault,
                                                                  tmp_path):
    from console_support import add_users, login, make_client

    SettingsService(session).set("mail.relay_domains", "example.local", "test")
    store.import_rules(session, """
groups:
  - {name: claude-u, kind: who, items: [{type: email, value: u@example.local}]}
rules:
  - {name: Claude redirect, direction: in, priority: 50, to: [claude-u],
     actions: [{type: redirect, to: claude-review@example.local}]}
""", "test", apply=True)
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"), sm=Sendmail(fail_on=2))
    assert rc == 75  # the second group failed: Postfix retries the whole message
    rc, sm2 = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"))
    assert rc == 0
    sent = [r for r, _b in _delivered(sm) if r != ["v@example.local"]] + [r for r, _b in _delivered(sm2)]
    assert sent == [["claude-review@example.local"], ["v@example.local"]]
    assert _status(factory) == "delivered" and _status(factory, "v@example.local") == "delivered"
    with factory() as s:
        (log,) = s.scalars(select(ActionLog).where(ActionLog.action == "redirect")).all()
        gw_id = log.gw_id
    assert (log.recipient, log.detail) == ("u@example.local", "claude-review@example.local")
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    assert "u@example.local → claude-review@example.local" in client.get(f"/tracking/{gw_id}").text
