"""ADR-0034: how objects are combined — any, all, not all, none — in a group and in a block of a rule."""

from __future__ import annotations

import importlib.util
from email.message import EmailMessage
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client, rule_form, save_rule
from gw.db.models_rules import ObjectGroup, Rule
from gw.rules import facts as F
from gw.rules import modify, store
from rules_support import decide, facts

BLOCK = {"type": "block"}


def rules(session, groups, what=(), frm=(), modes=None, actions=(BLOCK,), when=(), to=()):
    import yaml

    data = {"groups": [{"name": n, "kind": k, "mode": m, "items": [{"type": t, "value": v} for t, v in items]}
                       for n, k, m, items in groups],
            "rules": [{"name": "r", "direction": "in", "priority": 50, "from": list(frm), "what": list(what),
                       "when": list(when), "to": list(to), "modes": modes or {}, "actions": list(actions)}]}
    store.import_rules(session, yaml.safe_dump(data), "test", apply=True)


def mail(*names, verdicts=None):
    m = EmailMessage()
    m["Subject"] = "hi"
    m.set_content("text")
    for n in names:
        m.add_attachment(b"data", maintype="application", subtype="octet-stream", filename=n)
    raw = m.as_bytes()
    v = verdicts or {"mime": F.Verdict("ok"), "antivirus": F.Verdict("clean")}
    return raw, F.build(raw, "in", "a@example.org", "192.0.2.7", v)


@pytest.mark.parametrize("mode, senders", [
    ("any", {"a@one.example", "b@one.example", "a@two.example"}),
    ("all", {"a@one.example"}),
    ("not_all", {"b@one.example", "a@two.example", "c@three.example"}),
    ("none", {"c@three.example"}),
])
def test_modes_of_a_group_and_of_a_block_are_the_same_logic(session, mode, senders):
    everyone = ("a@one.example", "b@one.example", "a@two.example", "c@three.example")
    a, one = ("regex", "a@.*"), ("domain", "one.example")
    rules(session, [("g", "who", mode, [a, one])], frm=["g"])
    assert {s for s in everyone if decide(session, facts(sender=s)).final == "block"} == senders
    rules(session, [("g1", "who", "any", [a]), ("g2", "who", "any", [one])], frm=["g1", "g2"],
          modes={"from": mode})
    assert {s for s in everyone if decide(session, facts(sender=s)).final == "block"} == senders


@pytest.mark.parametrize("mode, final", [("any", "accept"), ("all", "accept"), ("none", "block"),
                                         ("not_all", "block")])
def test_an_empty_group_matches_nothing_and_its_opposite_everything(session, mode, final):
    rules(session, [("g", "who", mode, [])], frm=["g"])
    assert decide(session, facts()).final == final
    rules(session, [("g", "what", mode, [])], what=["g"])
    assert decide(session, facts()).final == final


def test_an_empty_block_is_any_whatever_its_mode(session):
    rules(session, [], modes={"from": "none", "what": "not_all"})
    assert decide(session, facts()).final == "block"
    assert "modes" not in session.scalars(select(Rule)).one().body


@pytest.mark.parametrize("names, final", [
    (("report.pdf.exe",), "block"), (("report.pdf", "tool.exe"), "accept"), ((), "accept")])
def test_all_is_asked_of_one_attachment(session, names, final):
    rules(session, [("g", "what", "all", [("filename", {"regex": "report"}), ("filename", {"regex": "exe$"})])],
          what=["g"])
    assert decide(session, mail(*names)[1]).final == final


@pytest.mark.parametrize("result, name, final", [
    ("virus", "a.exe", "block"), ("clean", "a.exe", "accept"), ("virus", "a.txt", "accept")])
def test_a_message_object_counts_for_every_attachment(session, result, name, final):
    rules(session, [("g", "what", "all", [("virus", None), ("filename", {"regex": "exe$"})])], what=["g"])
    f = mail(name, verdicts={"mime": F.Verdict("ok"), "antivirus": F.Verdict(result)})[1]
    assert decide(session, f).final == final


def test_none_of_message_objects(session):
    rules(session, [("g", "what", "none", [("spam_score", {"min": 3})])], what=["g"])
    assert decide(session, facts(score=1)).final == "block"
    assert decide(session, facts(score=5)).final == "accept"


def test_blocks_ask_the_whole_message(session):
    """Between groups the parts may differ: a PDF and an EXE side by side match "all" of two groups."""
    groups = [("pdf", "what", "any", [("filename", {"regex": "pdf$"})]),
              ("exe", "what", "any", [("filename", {"regex": "exe$"})])]
    rules(session, groups, what=["pdf", "exe"], modes={"what": "all"})
    assert decide(session, mail("a.pdf", "b.exe")[1]).final == "block"
    assert decide(session, mail("a.pdf")[1]).final == "accept"
    rules(session, groups, what=["pdf", "exe"], modes={"what": "none"})
    assert decide(session, mail("a.pdf")[1]).final == "accept"
    assert decide(session, mail("a.txt")[1]).final == "block"


def removed(session, raw, f):
    d = decide(session, f)
    return modify.apply(raw, d.changes, f, "gw-1", "en")[1], d


REMOVE = {"type": "remove_attachments", "quarantine": True}


def test_remove_takes_every_attachment_except_the_listed(session):
    rules(session, [("pdf", "what", "none", [("filename", {"regex": "pdf$"})])], what=["pdf"],
          actions=[REMOVE])
    assert removed(session, *mail("a.pdf", "b.exe", "c.zip"))[0] == ["b.exe", "c.zip"]
    names, d = removed(session, *mail("a.pdf"))
    assert names == [] and d.changes == () and d.hits == ()  # nothing to take: no copy in the quarantine
    assert removed(session, *mail())[1].changes == ()


def test_remove_with_all_takes_the_matching_one(session):
    rules(session, [("g", "what", "all", [("filename", {"regex": "a"}), ("filename", {"regex": "exe$"})])],
          what=["g"], actions=[REMOVE])
    assert removed(session, *mail("a.pdf", "b.exe", "a.exe"))[0] == ["a.exe"]


def test_remove_everything_does_not_look_at_the_mode(session):
    rules(session, [("g", "what", "none", [("filename", {"regex": "pdf$"})])], what=["g"],
          actions=[{**REMOVE, "all": True}])
    assert removed(session, *mail("a.pdf", "b.exe"))[0] == ["a.pdf", "b.exe"]


def test_remove_without_attachment_objects_takes_all_as_before(session):
    rules(session, [("g", "what", "none", [("spam_score", {"min": 3})])], what=["g"], actions=[REMOVE])
    assert removed(session, *mail("a.pdf", "b.exe"))[0] == ["a.pdf", "b.exe"]


def test_files_and_audit_know_modes_and_bad_ones_are_refused(session):
    rules(session, [("g", "who", "none", [("domain", "one.example")])], frm=["g"], modes={"from": "all"})
    text = store.export_rules(session)
    assert "mode: none" in text and "from: all" in text
    assert not store.import_rules(session, text, "test").changed
    for bad in ("groups: [{name: g, kind: who, mode: some}]",
                "groups: [{name: g, kind: action, mode: all, items: [{type: tag, value: {tag: x}}]}]",
                "rules: [{name: r, direction: in, priority: 1, modes: {from: some}}]",
                "rules: [{name: r, direction: in, priority: 1, modes: {actions: all}}]",
                "rules: [{name: r, direction: in, priority: 1, modes: [from]}]"):
        with pytest.raises(store.RuleError):
            store.import_rules(session, bad, "test", apply=True)


def test_the_starter_set_is_written_without_modes(starter):
    assert "mode" not in store.export_rules(starter)


def test_modes_in_the_console(engine, starter, vault, tmp_path):
    add_users(starter)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    token = csrf(c, "/objects/who")
    c.post("/objects/who", data={"csrf": token, "name": "claude-g"})
    gid = starter.scalars(select(ObjectGroup.id).where(ObjectGroup.name == "claude-g")).one()
    path = f"/objects/who/{gid}"
    c.post(path, data={"csrf": token, "action": "add_item", "type": "email", "value": "a@example.org"})
    c.post(path, data={"csrf": token, "action": "save", "name": "claude-g", "mode": "none"})
    c.post(path, data={"csrf": token, "action": "add_item", "type": "email", "value": "b@example.org"})
    starter.expire_all()
    assert starter.get(ObjectGroup, gid).mode == "none"  # adding an object keeps the mode
    assert '<option value="none" selected>' in c.get(path).text
    assert "None must match" in c.get("/objects/who").text
    assert c.post(path, data={"csrf": token, "action": "save", "name": "claude-g",
                              "mode": "some"}).status_code == 400

    c.post("/rules", data={"csrf": token, "action": "create", "name": "claude-r", "direction": "in"})
    rid = starter.scalars(select(Rule.id).where(Rule.name == "claude-r")).one()
    save_rule(c, rid, add=[("from", "claude-g")], mode_from="all", mode_to="all")
    starter.expire_all()
    assert starter.get(Rule, rid).body["modes"] == {"from": "all"}  # an empty block keeps no mode
    page = c.get(f"/rules?id={rid}").text
    assert '<option value="all" selected>' in page and "None must match: Email address" in page
    audit = c.get("/audit").text
    assert "Match in the blocks: From: All must match" in audit and "Match: None must match" in audit
    version = rule_form(c, rid)["version"]
    save_rule(c, rid, remove=[("from", "claude-g")])
    starter.expire_all()
    r = starter.get(Rule, rid)
    assert "modes" not in r.body and r.version == int(version) + 1


def test_migration_0011_adds_and_removes_the_column(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    path = Path(store.__file__).parents[1] / "migrations" / "versions" / "0011_group_mode.py"
    spec = importlib.util.spec_from_file_location("m0011", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE object_groups (id INTEGER PRIMARY KEY, name TEXT)"))
        conn.execute(sa.text("INSERT INTO object_groups (name) VALUES ('old')"))
        with Operations.context(MigrationContext.configure(conn)):
            m.upgrade()
            assert conn.execute(sa.text("SELECT mode FROM object_groups")).scalars().all() == ["any"]
            m.downgrade()
        assert [c["name"] for c in sa.inspect(conn).get_columns("object_groups")] == ["id", "name"]
