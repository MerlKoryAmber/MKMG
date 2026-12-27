"""A rule is saved as a whole by one Save (owner 22.12.2026, ADR-0028)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client, rule_form, save_rule
from gw.db.models import Audit
from gw.db.models_rules import Rule, RuleVersion


@pytest.fixture()
def client(engine, starter, vault, tmp_path):
    add_users(starter)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    token = csrf(c, "/objects/who")
    for name in ("claude-a", "claude-b"):
        c.post("/objects/who", data={"csrf": token, "name": name})
    return c


@pytest.fixture()
def rule(client, starter):
    """On, From = claude-a, action = accept."""
    client.post("/rules", data={"csrf": csrf(client, "/rules"), "action": "create", "name": "claude-r",
                                "direction": "in"})
    rid = starter.scalars(select(Rule.id).where(Rule.name == "claude-r")).one()
    r = save_rule(client, rid, add=[("from", "claude-a"), ("actions", "accept")], enabled="1")
    assert r.status_code == 303, r.text[:300]
    return rid


def state(session, rid):
    session.expire_all()
    r = session.get(Rule, rid)
    return r.name, r.direction, r.enabled, r.version, {k: v for k, v in r.body.items() if v}


def test_everything_goes_in_one_version_and_one_audit_line(client, starter, rule):
    lines = len(starter.scalars(select(Audit).where(Audit.action == "rule.set")).all())
    r = save_rule(client, rule, add=[("from", "claude-b"), ("to", "claude-b"), ("actions", "notify-admin")],
                  remove=[("from", "claude-a")], name="claude-new", direction="both")
    assert r.status_code == 303 and r.headers["location"].endswith("ok=saved")
    assert state(starter, rule) == ("claude-new", "both", True, 3, {
        "from": ["claude-b"], "to": ["claude-b"], "actions": ["accept", "notify-admin"]})
    assert len(starter.scalars(select(Audit).where(Audit.action == "rule.set")).all()) == lines + 1
    assert starter.scalars(select(RuleVersion.version).where(RuleVersion.rule_id == rule)
                           .order_by(RuleVersion.version)).all() == [1, 2, 3]


@pytest.mark.parametrize("action", ["add", "remove", "props", "toggle"])
def test_nothing_is_saved_past_the_button(client, starter, rule, action):
    before = state(starter, rule)
    r = client.post("/rules", data={"csrf": csrf(client, "/rules"), "action": action, "id": str(rule),
                                    "field": "from", "name": "claude-b", "direction": "in"})
    assert r.status_code == 400 and state(starter, rule) == before


def test_the_box_closes_after_save_and_the_list_shows_the_rule(client, starter, rule):
    r = save_rule(client, rule, add=[("to", "claude-b")], name="claude-shut", mode_from="none")
    assert r.headers["location"] == f"/rules?last={rule}&ok=saved"
    page = client.get(r.headers["location"]).text
    assert 'class="rule-detail hidden"' in page and 'id="rule-form"' not in page
    row = page.split(f'data-id="{rule}"')[1].split("</tr>")[0]
    assert "selected" in row.split(">")[0] and "None must match: claude-a" in row and "<td>claude-b</td>" in row
    assert "Accept (deliver)" in row and "—" in row  # What and When are empty
    assert 'class="rule-detail"' in client.get(f"/rules?id={rule}").text


def test_an_error_of_a_rule_is_shown_in_its_box(client, rule):
    page = save_rule(client, rule, name=" ").text
    before, box = page.split('class="rule-detail"')
    assert "Give the rule a name" in box and "flash err" not in before
    # an error of the order is about the list, though a rule is open
    page = client.post("/rules", data={"csrf": csrf(client, "/rules"), "action": "order", "id": str(rule), "order[]": ["1"]}).text
    assert "flash err" in page.split('class="rule-detail hidden"')[0]
    # and an error without a rule is on the page
    page = client.post("/rules", data={"csrf": csrf(client, "/rules"), "action": "create", "name": "", "direction": "in"}).text
    assert "flash err" in page.split('class="rule-detail hidden"')[0]


def test_explanations_are_tips_and_warnings_stay_text(client, rule):
    import re

    box = client.get(f"/rules?id={rule}").text.split('class="rule-detail"')[1]
    seen = re.sub(r"<[^>]*>", " ", box)
    for text in ("MAIL FROM", "RCPT TO", "Time of receipt", "One final action per rule", "An inbound rule never"):
        assert text in box and text not in seen, text
    # what an object or an action does is a tip on its name, in the box and in the list
    save_rule(client, rule, add=[("actions", "notify-admin")])
    page = client.get(f"/rules?id={rule}").text
    rows = re.sub(r"<select.*?</select>", "", page, flags=re.S)
    assert "Notify: The administrator" in rows and "Notify: The administrator" not in re.sub(r"<[^>]*>", " ", rows)
    save_rule(client, rule, remove=[("from", "claude-a")], confirmed="all")
    seen = re.sub(r"<[^>]*>", " ", client.get(f"/rules?id={rule}").text)
    assert "the rule works on all mail" in seen


def test_an_error_keeps_what_was_chosen_and_saves_nothing(client, starter, rule):
    before = state(starter, rule)
    r = save_rule(client, rule, add=[("to", "claude-b"), ("actions", "drop")], name="claude-typed")
    assert r.status_code == 400 and state(starter, rule) == before
    assert 'data-dirty="1"' in r.text and 'value="claude-typed"' in r.text
    assert '<input type="hidden" name="to[]" value="claude-b">' in r.text
    assert '<input type="hidden" name="to[]" value="claude-a" disabled>' in r.text


def test_a_change_of_somebody_else_is_not_overwritten(client, starter, rule):
    mine = rule_form(client, rule)
    assert save_rule(client, rule, add=[("to", "claude-b")]).status_code == 303
    theirs = state(starter, rule)
    r = client.post("/rules", data={**mine, "name": "claude-mine"}, follow_redirects=False)
    assert r.status_code == 400 and "changed by someone else" in r.text and state(starter, rule) == theirs
    # the page still holds the old version: pressing Save again does not get through either
    assert f'name="version" value="{mine["version"]}"' in r.text and 'value="claude-mine"' in r.text
    for version in (None, "", "x"):
        assert client.post("/rules", data={k: v for k, v in {**mine, "version": version}.items()
                                           if v is not None}).status_code == 400
    assert state(starter, rule) == theirs


def test_a_rule_that_is_on_asks_before_it_widens(client, starter, rule):
    save_rule(client, rule, add=[("to", "claude-b")])
    before = state(starter, rule)
    r = save_rule(client, rule, remove=[("to", "claude-b")])
    assert r.status_code == 409 and "will mean: Any recipient. Continue?" in r.text
    assert 'name="confirmed" value="to"' in r.text and state(starter, rule) == before
    # the answer to one question is not the answer to another
    r = save_rule(client, rule, remove=[("to", "claude-b"), ("from", "claude-a")], confirmed="to")
    assert r.status_code == 409 and 'name="confirmed" value="all"' in r.text and state(starter, rule) == before
    assert save_rule(client, rule, remove=[("to", "claude-b")], confirmed="to").status_code == 303
    assert "to" not in state(starter, rule)[4]


def test_a_rule_for_all_mail_asks(client, starter, rule):
    everything = {"remove": [("from", "claude-a")]}
    assert save_rule(client, rule, **everything, enabled=None).status_code == 303  # off: no question
    assert save_rule(client, rule, enabled="1").status_code == 409
    assert save_rule(client, rule, enabled="1", confirmed="all").status_code == 303
    assert save_rule(client, rule, add=[("actions", "notify-admin")]).status_code == 409
    assert save_rule(client, rule, direction="both").status_code == 409
    assert save_rule(client, rule, name="claude-other").status_code == 303  # the name widens nothing
    assert save_rule(client, rule, remove=[("actions", "accept")]).status_code == 303  # does nothing: no question


def test_an_error_is_said_before_the_question(client, rule):
    r = save_rule(client, rule, remove=[("from", "claude-a")], add=[("actions", "drop")])
    assert r.status_code == 400 and "data-ask" not in r.text


def test_an_action_the_page_cannot_name_is_kept(client, starter, rule):
    row = starter.get(Rule, rule)
    old = {"type": "header", "field": "X-Claude", "value": "1"}
    row.body = {**row.body, "actions": [old, "accept"]}
    starter.commit()
    assert save_rule(client, rule, add=[("to", "claude-b")]).status_code == 303
    assert state(starter, rule)[4]["actions"] == [old, "accept"]


def test_the_same_form_sent_twice_is_not_a_conflict(client, starter, rule):
    form = {**rule_form(client, rule), "name": "claude-twice"}
    for _ in range(2):
        r = client.post("/rules", data=form, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].endswith("ok=saved")
    assert state(starter, rule)[3] == 3


def test_a_save_without_changes_says_nothing_and_makes_no_version(client, starter, rule):
    before = state(starter, rule)
    r = save_rule(client, rule)
    assert r.status_code == 303 and "ok=" not in r.headers["location"] and state(starter, rule) == before


def test_the_order_saved_meanwhile_stays(client, starter, rule):
    from gw.rules import edit

    row = starter.get(Rule, rule)
    new = edit.draft(row, "claude-late", "in", True, {"from": ["claude-a"], "actions": ["accept"]})
    edit.reorder(starter, [rule] + [r.id for r in edit.ordered(starter) if r.id != rule], "test")
    top = starter.get(Rule, rule).priority
    assert top != new["priority"]
    assert edit.save_draft(starter, rule, row.version, new, "test").priority == top


def test_enter_is_not_the_answer_to_the_question(client, rule):
    page = save_rule(client, rule, remove=[("from", "claude-a")]).text.split('id="rule-form"')[1]
    first = page[page.index('<button type="submit"'):].split(">")[0]
    assert "confirmed" not in first and 'name="confirmed"' in page


def test_an_old_action_keeps_its_place_and_a_blank_name_is_said_in_words(client, starter, rule):
    row = starter.get(Rule, rule)
    old = {"type": "header", "field": "X-Claude", "value": "1"}
    row.body = {**row.body, "actions": ["accept", old]}
    starter.commit()
    before = state(starter, rule)
    assert save_rule(client, rule).status_code == 303 and state(starter, rule) == before
    r = save_rule(client, rule, name="   ")
    assert r.status_code == 400 and "Give the rule a name" in r.text and "{&#39;" not in r.text
