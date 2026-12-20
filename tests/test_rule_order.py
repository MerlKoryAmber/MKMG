"""Rule order by drag and drop (owner 20.12.2026): the list order becomes the priorities, no numbers to type."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from gw.db.models import Audit
from gw.db.models_rules import Rule
from gw.rules import edit, store
from gw.rules.engine import RuleError


def _names(session) -> list[str]:
    session.expire_all()
    return [r.name for r in edit.ordered(session)]


def test_reorder_sets_distinct_priorities_and_the_filter_follows(starter):
    rows = edit.ordered(starter)
    ids = [r.id for r in rows]
    new = [ids[-1], *ids[:-1]]  # the last rule to the top
    edit.reorder(starter, new, "claude-test")
    assert _names(starter) == [rows[-1].name] + [r.name for r in rows[:-1]]
    prios = [r.priority for r in edit.ordered(starter)]
    assert prios == sorted(prios, reverse=True) and len(set(prios)) == len(prios) and min(prios) >= 0
    loaded = [r.name for r in store.load(starter).rules]  # the order the filter runs them in
    assert loaded == [n for n in _names(starter) if n in loaded]
    (a,) = starter.scalars(select(Audit).where(Audit.action == "rule.order")).all()
    assert rows[-1].name in a.new_value


def test_reorder_refuses_a_stale_list(starter):
    ids = [r.id for r in edit.ordered(starter)]
    before = [(r.id, r.priority) for r in edit.ordered(starter)]
    for bad in (ids[:-1], ids + [999999], ids[:-1] + ids[:1]):
        with pytest.raises(RuleError):
            edit.reorder(starter, bad, "claude-test")
        starter.rollback()
        starter.expire_all()
        assert [(r.id, r.priority) for r in edit.ordered(starter)] == before


def test_console_new_rule_goes_last_drag_order_saved(engine, starter, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client

    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    token = csrf(client, "/rules")
    page = client.get("/rules").text
    assert 'data-reorder="rule-order"' in page and 'draggable="true"' in page and "r-prio" not in page
    assert 'name="priority"' not in client.get("/rules/new").text
    r = client.post("/rules/save", data={"csrf": token, "name": "claude-last", "direction": "in",
                                         "final": "accept"}, follow_redirects=False)
    assert r.status_code == 303
    assert _names(starter)[-1] == "claude-last"
    # edit keeps the place
    rid = starter.scalars(select(Rule.id).where(Rule.name == "claude-last")).one()
    before = _names(starter)
    client.post("/rules/save", data={"csrf": token, "id": str(rid), "name": "claude-last", "direction": "both",
                                     "final": "accept"})
    assert _names(starter) == before
    ids = [r.id for r in edit.ordered(starter)]
    order = [ids[-1], *ids[:-1]]
    r = client.post("/rules", data={"csrf": token, "action": "order", "order[]": [str(i) for i in order]},
                    follow_redirects=False)
    assert r.status_code == 303 and _names(starter)[0] == "claude-last"
    stale = client.post("/rules", data={"csrf": token, "action": "order", "order[]": [str(i) for i in order[1:]]})
    assert stale.status_code == 400 and _names(starter)[0] == "claude-last"
    # a priority slipped into the form does not move the rule
    first = edit.ordered(starter)[0]
    client.post("/rules/save", data={"csrf": token, "id": str(first.id), "name": first.name,
                                     "direction": first.direction, "priority": "1", "final": "accept"})
    starter.expire_all()
    assert _names(starter)[0] == first.name
    login(client, "claude-audit")  # a role that may only look: no dragging, no ordering
    assert 'draggable="true"' not in client.get("/rules").text
    token = csrf(client, "/rules")
    r = client.post("/rules", data={"csrf": token, "action": "order", "order[]": [str(i) for i in order[::-1]]},
                    follow_redirects=False)
    assert r.status_code == 403 and _names(starter)[0] == first.name
