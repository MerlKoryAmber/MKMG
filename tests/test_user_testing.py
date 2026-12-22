"""Findings of the user test of 22.12.2026 (docs/agent_reports/user-testing/REPORT-2026-12-22.md)."""

from __future__ import annotations

import json
import re
import subprocess
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from console_support import add_users, csrf, login, make_client
from gw.db.models import Audit, Message, Recipient, Verdict, utcnow
from gw.db.models_rejects import Reject
from gw.db.models_rules import ActionLog, ObjectGroup, QuarantineItem, Rule, RuleHit
from gw.settings import SettingsService
from gw.web import labels, pages_admin, reject_stats

GW = "gw-claude-ut1"


@pytest.fixture()
def app(engine, starter, vault, tmp_path):
    add_users(starter)
    client, host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    return client, host


def _message(session, **kw):
    session.add(Message(gw_id=GW, direction="in", port=25, env_from="claude-a@example.org", queue_id="9ABCDEF012",
                        **kw))
    session.add(Recipient(gw_id=GW, address="claude-u@example.local", status="delivered"))
    session.add(Recipient(gw_id=GW, address="claude-w@example.local", status="delivered"))
    session.commit()


def _group(client, session, name="claude-ut"):
    token = csrf(client, "/objects/who")
    client.post("/objects/who", data={"csrf": token, "name": name})
    return token, session.scalars(select(ObjectGroup.id).where(ObjectGroup.name == name)).one()


def test_an_error_never_says_saved_and_keeps_what_was_typed(app, session):
    client, _ = app
    token, gid = _group(client, session)
    url = f"/objects/who/{gid}?ok=saved"  # the address left by the previous step
    for type_, value, text in (("email", "claude.example", "choose the type Domain"),
                               ("domain", "a@claude.example", "without @"),
                               ("email", "@claude.example", "choose the type Domain"),
                               ("domain", "a b", "without @"),
                               ("network", "abc", "10.0.0.0/8")):
        r = client.post(url, data={"csrf": token, "action": "add_item", "type": type_, "value": value})
        assert r.status_code == 400 and text in r.text and "data-toast" not in r.text, type_
        assert f'<option value="{type_}" selected>' in r.text and f'value="{value}"' in r.text
    for type_, value in (("email", "a@claude.example"), ("domain", "*.claude.example"), ("network", "10.0.0.5")):
        r = client.post(url, data={"csrf": token, "action": "add_item", "type": type_, "value": value},
                        follow_redirects=False)
        assert r.status_code == 303, value


def test_widening_a_rule_that_is_on_asks_first(app, session):
    client, _ = app
    rule = next(r for r in session.scalars(select(Rule)) if len(r.body["from"]) == 1 and r.body["actions"])
    token = csrf(client, "/rules")

    def page(on: bool) -> str:
        data = {"csrf": token, "action": "props", "id": str(rule.id), "name": rule.name, "direction": rule.direction}
        client.post("/rules", data={**data, **({"enabled": "1"} if on else {})})
        return client.get(f"/rules?id={rule.id}").text.split('id="block-from"')[1].split('id="block-to"')[0]

    on, off = page(True), page(False)
    assert "Without this object the block means: Any sender" in on and "data-any-confirm" in on
    assert "data-confirm" not in off and "data-any-confirm" not in off
    # a rule that catches everything asks when it is switched on, and when it is on and gets an action
    client.post("/rules", data={"csrf": token, "action": "create", "name": "claude-all", "direction": "in"})
    rid = session.scalars(select(Rule.id).where(Rule.name == "claude-all")).one()
    assert "data-on-confirm" not in client.get(f"/rules?id={rid}").text  # no action: it does nothing
    client.post("/rules", data={"csrf": token, "action": "props", "id": str(rid), "name": "claude-all",
                                "direction": "in", "enabled": "1"})
    assert "the action will work on all mail" in client.get(f"/rules?id={rid}").text
    client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "actions", "name": "accept"})
    assert "data-on-confirm" in client.get(f"/rules?id={rid}").text
    # "any" where it is any already: nothing is saved, so nothing says "Saved."
    r = client.post("/rules", data={"csrf": token, "action": "add", "id": str(rule.id), "field": "when",
                                    "name": "*any*"}, follow_redirects=False)
    assert r.status_code == 303 and "ok=" not in r.headers["location"]


def test_the_log_of_a_message_follows_it_to_the_delivery(engine, starter, vault, tmp_path):
    _message(starter)
    add_users(starter)
    client, host = make_client(engine, vault, tmp_path)
    asked = []

    def run(argv, **kw):
        if not argv[0].endswith("journalctl"):
            return host(argv, **kw)
        asked.append(argv[argv.index("--grep") + 1])
        journal = (f"2026-12-22T18:44:38+0300 h postfix/cleanup[7]: 860082F3E5D: info: header X-MKMG-ID: {GW} from local",
                   "2026-12-22T18:44:39+0300 h postfix/relay/smtp[8]: 860082F3E5D: to=<u>, status=sent (250 Ok)",
                   "2026-12-22T18:44:39+0300 h postfix/pipe[9]: 9ABCDEF012: to=<u>, relay=mkmg-in",
                   # a stranger whose envelope names our message: its delivery is not ours
                   "2026-12-22T18:44:39+0300 h postfix/cleanup[7]: 777777777AA: info: header X-MKMG-ID: gw-other "
                   f"from local; from=<{GW}@claude.example> to=<other>",
                   "2026-12-22T18:44:39+0300 h postfix/relay/smtp[8]: 777777777AA: to=<other>, status=sent")
        out = "\n".join(ln for ln in journal if re.search(asked[-1], ln))
        return subprocess.CompletedProcess(argv, 0, out, "")

    client.app.state.web.run = run
    login(client, "claude-admin")
    page = client.get(f"/tracking/{GW}").text
    assert "860082F3E5D: to=&lt;u&gt;, status=sent" in page and "relay=mkmg-in" in page and "to=&lt;other&gt;, status" not in page
    assert len(asked) == 2  # two readings of the journal, however many queue ids
    assert pages_admin._NEXT_QUEUE_ID.search("x postfix/smtpd[7]: 860082F3E5D: info: header X-MKMG-ID: y from local") is None


def test_removed_attachments_are_seen_in_the_list_for_that_recipient_only(app, session):
    client, _ = app
    _message(session)
    session.add(RuleHit(gw_id=GW, recipient="claude-u@example.local", rule_name="claude-r", rule_version=1,
                        action="remove_attachments"))
    session.commit()
    page = client.get("/tracking").text
    assert page.count("attachments removed by a rule") == 1
    row = next(x for x in page.split("<tr") if "attachments removed by a rule" in x)
    assert "claude-u@example.local" in row


def test_quarantine_item_says_why_and_who_released(app, session):
    client, _ = app
    _message(session)
    item = QuarantineItem(gw_id=GW, recipient="claude-u@example.local", kind="virus", path="/nonexistent",
                          subject="s", sender="claude-a@example.org", created_at=utcnow(), expires_at=utcnow(),
                          state="released")
    session.add_all([item, Verdict(gw_id=GW, source="antivirus", result="virus", detail="Claude-Test"),
                     RuleHit(gw_id=GW, recipient="claude-u@example.local", rule_name="claude-r", rule_version=1,
                             action="quarantine")])
    session.commit()
    for actor, n in (("web:claude-one", item.id), ("web:claude-two", int(f"{item.id}0"))):
        session.add(ActionLog(actor=actor, action="release", gw_id=GW, recipient=item.recipient,
                              detail=f"virus; item {n}"))
    session.commit()
    page = client.get(f"/quarantines/virus/{item.id}").text
    assert "claude-r" in page and "Claude-Test" in page and "claude-one" in page and "claude-two" not in page
    assert "No held messages" in client.get("/quarantines/virus").text
    assert "Nothing found." in client.get("/quarantines/virus?rcpt=claude-nobody").text


def test_dashboard_counts_refusals_as_the_summary_does(app, session):
    client, _ = app
    for service in ("in", "postscreen", "out"):
        session.add(Reject(at=utcnow(), service=service, client_ip="10.0.0.5", sender="a@example.org",
                           recipient="b@example.local", code="550 5.1.1", reason="x"))
    session.commit()
    tile = re.search(r'href="/stats/rejects\?days=1"><div class="v">(\d+)</div>', client.get("/dashboard").text)
    now = utcnow()
    total = reject_stats.summary(session, now - timedelta(days=1), now, "in")
    assert int(tile[1]) == total["final"] + total["temporary"] == 2


def test_new_account_has_no_role_chosen(app):
    client, _ = app
    page = client.get("/config/users").text
    form = page.split('id="u-role"')[1]
    assert re.match(r'[^>]*required><option value="">Choose a role</option>', form)
    assert "At least 12 characters" in page or re.search(r"At least \d+ characters", page)


def test_audit_shows_only_what_changed(app, session):
    old = {"name": "r", "enabled": True, "body": {"from": ["a"], "actions": ["block"]}}
    new = {**old, "body": {"from": [], "actions": ["block"]}}
    pair = labels.audit_pair("rule.set", json.dumps(old), json.dumps(new), "en")
    assert pair == [("From: a", ""), ("From: —", "")]
    gone = labels.audit_pair("rule.delete", json.dumps({**old, "direction": "in"}), None, "en")
    assert gone[1] == ("", "") and "Direction: Inbound" in gone[0][1] and "Action: Block" in gone[0][1]
    # a long list: only what came and went; a cut first line is whole in the details
    many = {"name": "g", "description": "d", "items": [f"d{i}.example" for i in range(300)]}
    more = {**many, "items": [*many["items"][1:], "new.example"]}
    pair = labels.audit_pair("group.set", json.dumps(many), json.dumps(more), "en")
    assert pair == [("Objects (300), removed: d0.example", ""), ("Objects (300), added: new.example", "")]
    pair = labels.audit_pair("group.set", json.dumps(many), json.dumps({**many, "items": many["items"][::-1]}), "en")
    assert "only the order" in pair[1][0]
    long = {**many, "description": "x" * 200 + "LAST", "name": "h"}
    pair = labels.audit_pair("group.set", json.dumps({**many, "name": "h"}), json.dumps(long), "en")
    assert "LAST" not in pair[1][0] and "LAST" in pair[1][1]
    created = labels.audit_pair("rule.set", None, json.dumps(new), "en")
    assert created[0] == ("", "") and created[1][0].startswith("Name: r") and "Rule is on: Yes" in created[1][1]
    assert labels.audit_pair("setting.set", '"on"', '"off"', "en") == [('"on"', '"on"'), ('"off"', '"off"')]
    svc = SettingsService(session)
    svc.set("checks.spam", "off", "claude")
    count = session.scalar(select(func.count()).select_from(Audit))
    svc.set("checks.spam", "off", "claude")
    assert session.scalar(select(func.count()).select_from(Audit)) == count
    svc.set("checks.spam", "on", "claude")
    assert session.scalar(select(func.count()).select_from(Audit)) == count + 1


def test_details_are_words(app):
    assert labels.action_detail("attachment; item 448", "ru") == "Вложение, запись карантина 448"
    assert labels.action_detail("claude other", "en") == "claude other"
    client, _ = app
    page = client.get("/objects/what").text
    assert "spam.threshold" not in page and "rules.dangerous_extensions" not in page
