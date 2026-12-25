"""ADR-0019: rules name their actions; built-in final actions and action objects; migration 0008."""

from __future__ import annotations

import importlib

import pytest
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup, ObjectItem, Rule
from gw.rules import actions, store
from gw.rules.engine import RuleError, prepare_group, prepare_rule

OLD = """
groups:
  - {name: claude-u, kind: who, items: [{type: email, value: u@example.local}]}
rules:
  - {name: A, direction: in, priority: 50, to: [claude-u],
     actions: [{type: subject_tag, tag: "[X]"}, {type: tag, tag: t1}, {type: quarantine, kind: spam}]}
  - {name: B, direction: in, priority: 40,
     actions: [{type: tag, tag: t1}, {type: notify, to: __SENDER__}, {type: block}]}
  - {name: C, direction: out, priority: 30, actions: [{type: tag, tag: t2}, {type: accept}]}
"""


def _compiled(session):
    return {r.name: [(a.type, a.params) for a in r.actions] for r in store.load(session).rules}


def test_to_objects_names_finals_and_shares_equal_objects():
    objects: dict = {}
    a = actions.to_objects([{"type": "tag", "tag": "t1"}, {"type": "quarantine", "kind": "virus"}], objects)
    b = actions.to_objects([{"type": "tag", "tag": "t1"}, {"type": "tag", "tag": "T 1"}, {"type": "drop"}], objects)
    assert a == ["tag-t1", "quarantine"]
    assert b[0] == "tag-t1" and b[1] == "tag-t-1" and b[2] == "drop"
    assert objects == {"tag-t1": {"type": "tag", "tag": "t1"}, "tag-t-1": {"type": "tag", "tag": "T 1"}}
    # a taken name gets a number; a built-in name is never taken
    objects = {"tag-t1": {"type": "tag", "tag": "other"}}
    assert actions.to_objects([{"type": "tag", "tag": "t1"}], objects) == ["tag-t1-2"]
    assert actions.to_objects([{"type": "subject_tag", "tag": ""}], {})[0] not in actions.BUILTIN


def test_old_yaml_is_imported_as_objects_with_the_same_decisions(session):
    store.import_rules(session, OLD, "test", apply=True)
    rules = {r.name: r.body["actions"] for r in session.scalars(select(Rule))}
    assert rules["A"][-1] == "quarantine" and rules["B"][-1] == "block" and rules["C"][-1] == "accept"
    assert rules["A"][1] == rules["B"][0]  # the same tag is one object
    kinds = [g.kind for g in session.scalars(select(ObjectGroup))]
    assert kinds.count("action") == 4  # subject tag, tag t1, notify sender, tag t2
    compiled = _compiled(session)
    assert compiled["B"] == [("tag", {"tag": "t1"}), ("notify", {"to": "__SENDER__"}), ("block", {})]
    # export and import again: nothing changes
    text = store.export_rules(session)
    rep = store.import_rules(session, text, "test", apply=False)
    assert not rep.changed


def test_unknown_or_bad_action_objects_are_refused():
    with pytest.raises(RuleError):
        prepare_rule(None, "x", 1, "in", 1, {"actions": ["claude-none"]}, {})
    with pytest.raises(RuleError):  # final actions are built in, not objects
        prepare_group("claude-a", "action", [("block", {})], lambda k: None)
    with pytest.raises(RuleError):
        prepare_group("drop", "action", [("tag", {"tag": "x"})], lambda k: None)
    with pytest.raises(RuleError):  # one action per object
        prepare_group("claude-a", "action", [("tag", {"tag": "x"}), ("tag", {"tag": "y"})], lambda k: None)
    with pytest.raises(RuleError):  # the engine's own checks
        prepare_group("claude-a", "action", [("header_remove", {"field": "From"})], lambda k: None)
    with pytest.raises(RuleError):  # two final actions
        prepare_rule(None, "x", 1, "in", 1, {"actions": ["block", "drop"]}, {})


def _run(engine, fn_name):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    mod = importlib.import_module("gw.migrations.versions.0008_action_objects")
    with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
        getattr(mod, fn_name)()


def test_migration_0008_down_and_up_keeps_the_decisions(engine, starter, capsys):
    session = starter
    store.import_rules(session, OLD, "test", apply=False)  # nothing applied: only checked
    named = {r.name: r.body for r in session.scalars(select(Rule))}
    before = _compiled(session)
    _run(engine, "downgrade")  # the state before ADR-0019: descriptions in the rules, no action objects
    session.expire_all()
    old = {r.name: r.body for r in session.scalars(select(Rule))}
    assert all(isinstance(a, dict) for b in old.values() for a in b["actions"])
    assert not [g for g in session.scalars(select(ObjectGroup)) if g.kind == "action"]
    assert _compiled(session) == before
    _run(engine, "upgrade")
    out = capsys.readouterr().out
    session.expire_all()
    assert _compiled(session) == before  # the same decisions, counted action by action
    after = {r.name: r.body for r in session.scalars(select(Rule))}
    assert after == named
    changed = sum(any(isinstance(a, dict) for a in b["actions"]) for b in old.values())
    assert f"rules changed {changed}," in out
    _run(engine, "upgrade")  # a second run changes nothing
    assert "rules changed 0, action objects added 0" in capsys.readouterr().out


def test_migration_0017(engine, starter):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    session = starter
    before = _compiled(session)
    rows = {r.name: r for r in session.scalars(select(Rule))}
    for r in rows.values():  # as they were before the migration
        r.body = {**r.body, "actions": ["quarantine-spam" if a == "quarantine" else a for a in r.body["actions"]]}
    for name, old in (("Virus", "quarantine-virus"), ("Spam low", "quarantine-spam"),
                      ("Broken MIME", {"type": "quarantine", "kind": "attachment"})):
        rows[name].body = {**rows[name].body, "actions": [old]}
    # an administrator's own action object with the name that is built in now
    session.add(ObjectGroup(name="quarantine", kind="action", description="",
                            items=[ObjectItem(type="tag", value={"tag": "mine"})]))
    rows["DNSBL"].body = {**rows["DNSBL"].body, "actions": ["quarantine", "quarantine-spam"]}
    session.commit()
    mod = importlib.import_module("gw.migrations.versions.0017_one_quarantine")
    for step in ("upgrade", "upgrade"):  # a second run changes nothing
        with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
            getattr(mod, step)()
        session.expire_all()
        got = {r.name: r.body["actions"] for r in session.scalars(select(Rule))}
        assert got["Virus"] == got["Spam low"] == ["quarantine"]
        assert got["Broken MIME"] == [{"type": "quarantine"}]
        assert got["DNSBL"] == ["quarantine-2", "quarantine"]
        after = _compiled(session)
        assert after.pop("DNSBL") == [("tag", {"tag": "mine"}), ("quarantine", {})]
        assert after == {k: v for k, v in before.items() if k != "DNSBL"}


def test_names_never_clash_with_who_what_when_groups(session):
    text = OLD.replace("  - {name: claude-u,", "  - {name: tag-t1, kind: what, items: [{type: virus, value: null}]}\n"
                       "  - {name: claude-u,")
    store.import_rules(session, text, "test", apply=True)
    rules = {r.name: r.body["actions"] for r in session.scalars(select(Rule))}
    assert "tag-t1-2" in rules["B"] and "tag-t1" not in rules["B"]
    kinds = {g.name: g.kind for g in session.scalars(select(ObjectGroup))}
    assert kinds["tag-t1"] == "what" and kinds["tag-t1-2"] == "action"


def test_migration_0008_with_a_clashing_group_and_an_empty_rule(engine, session, capsys):
    from gw.db.models_rules import ObjectItem

    session.add(ObjectGroup(name="tag-t1", kind="what", description="", items=[ObjectItem(type="virus", value=None)]))
    session.add(Rule(name="Old", direction="in", priority=10, enabled=True, version=1,
                     body={"actions": [{"type": "tag", "tag": "t1"}, {"type": "block"}]}))
    session.add(Rule(name="Empty", direction="in", priority=5, enabled=True, version=1, body={"actions": []}))
    session.commit()
    _run(engine, "upgrade")
    session.expire_all()
    old = session.scalars(select(Rule).where(Rule.name == "Old")).one()
    assert old.body["actions"] == ["tag-t1-2", "block"]
    _run(engine, "downgrade")
    session.expire_all()
    empty = session.scalars(select(Rule).where(Rule.name == "Empty")).one()
    assert empty.enabled is False and empty.body["actions"] == [{"type": "accept"}]
    assert session.scalars(select(Rule).where(Rule.name == "Old")).one().body["actions"] == [
        {"type": "tag", "tag": "t1"}, {"type": "block"}]


def test_a_bad_entry_is_a_rule_error():
    with pytest.raises(RuleError):
        actions.to_objects([None], {})


def test_cli_rules_list_shows_action_names(starter, monkeypatch, capsys):
    from argparse import Namespace

    from gw import cli_rules

    class S:
        def __enter__(self):
            return starter

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(cli_rules, "_session", lambda cfg: S())
    assert cli_rules.cmd_rules_list(None, Namespace()) == 0
    out = capsys.readouterr().out
    assert " Virus |" in out and "| quarantine\n" in out and "add-disclaimer" in out
