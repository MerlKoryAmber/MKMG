"""Stages 3–4: rule engine (PLAN.md §5, §5.6), starter set, YAML import, AD owners and groups."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from gw.db.models import Audit
from gw.db.models_rules import AdOwner, Rule, RuleVersion
from gw.rules import facts as F
from gw.rules import store
from gw.rules.engine import RuleError
from gw.settings import SettingsService
from rules_support import SALES_DN, SALES_RULES, add_owner, decide, facts


# --- PLAN §5.6 on the starter set ---------------------------------------------------------------------------
@pytest.mark.parametrize(("kw", "final", "kind", "rule"), [
    ({"av": "virus"}, "quarantine", "virus", "Virus"),
    ({"mime": "broken"}, "quarantine", "attachment", "Broken MIME"),
    ({"score": 12.0}, "block", None, "Spam high"),
    ({"score": 6.0}, "quarantine", "spam", "Spam medium"),
    ({"score": 3.5}, "quarantine", "spam", "Spam low"),
    ({"score": 1.0}, "accept", None, None),
])
def test_starter_inbound_rule_hits(starter, kw, final, kind, rule):
    d = decide(starter, facts(**kw))
    assert (d.final, d.kind) == (final, kind)
    assert (d.hits[-1].rule_name if d.hits else None) == rule


@pytest.mark.parametrize("kw", [{"mime": "broken"}, {"score": 6.0}])
def test_inbound_rule_not_applied_to_outbound(starter, kw):
    d = decide(starter, facts(direction="out", **kw))
    assert d.final == "accept" or d.hits[-1].rule_name.startswith("Outbound")
    assert all(h.rule_name not in ("Broken MIME", "Spam medium") for h in d.hits)


def test_outbound_rules(starter):
    assert decide(starter, facts(direction="out", av="virus")).hits[-1].rule_name == "Outbound virus"
    assert decide(starter, facts(direction="out", score=3.0)).final == "block"
    assert decide(starter, facts(direction="out", score=2.9)).final == "accept"
    assert decide(starter, facts(direction="in", score=2.9)).final == "accept"


def test_thresholds_are_settings(starter):
    SettingsService(starter).set("spam.threshold_high", 7, "test")
    assert decide(starter, facts(score=7.5)).hits[-1].rule_name == "Spam high"


def test_blocklist_before_welcomelist_before_spam(starter):
    text = store.export_rules(starter).replace(
        "- name: blocklist\n  kind: who\n  description: Senders whose mail is always blocked (addresses, domains). Empty after install.\n  items: []",
        "- name: blocklist\n  kind: who\n  description: x\n  items: [{type: email, value: bad@example.org}]").replace(
        "- name: welcomelist\n  kind: who\n  description: Senders whose mail is never treated as spam (addresses, domains). Empty after install.\n  items: []",
        "- name: welcomelist\n  kind: who\n  description: y\n  items: [{type: domain, value: example.org}, {type: email, value: bad@example.org}]")
    store.import_rules(starter, text, "test", apply=True)
    assert decide(starter, facts(score=50.0, sender="friend@example.org")).final == "accept"
    assert decide(starter, facts(score=0.0, sender="bad@example.org")).final == "block"
    # the welcomelist does not let a virus through (virus rule has a higher priority)
    assert decide(starter, facts(av="virus", sender="friend@example.org")).kind == "virus"


def test_dangerous_attachment_is_a_change_not_a_stop(starter):
    d = decide(starter, facts(ctype="application/octet-stream", filename="invoice.EXE", body=b"MZ\n"))
    assert d.final == "accept" and [c.type for c in d.changes] == ["remove_attachments"]
    SettingsService(starter).set("rules.dangerous_extensions", "zip", "test")
    assert decide(starter, facts(ctype="application/octet-stream", filename="a.exe", body=b"MZ\n")).changes == ()


# --- who: AD user / group, other recipient, several recipients ----------------------------------------------


def test_ad_group_rule_touches_only_members(session):
    store.import_rules(session, SALES_RULES, "test", apply=True)
    add_owner(session, "ann@example.local", "cn=ann,ou=u,dc=example,dc=local", [SALES_DN])
    add_owner(session, "ann.alias@example.local", "cn=ann,ou=u,dc=example,dc=local")
    add_owner(session, "ivan@example.local", "cn=ivan,ou=u,dc=example,dc=local")
    f = facts(score=4.0)
    assert decide(session, f, "ann@example.local").final == "quarantine"
    assert decide(session, f, "ann.alias@example.local").final == "quarantine"  # alias of a member
    assert decide(session, f, "ivan@example.local").final == "accept"  # other recipient
    assert decide(session, f, "stranger@example.local").final == "accept"  # not in AD tables
    assert decide(session, facts(direction="out", score=4.0), "ann@example.local").final == "accept"


def test_ad_user_by_sam_and_header_change(session):
    store.import_rules(session, SALES_RULES, "test", apply=True)
    add_owner(session, "boss@example.local", "cn=boss,ou=u,dc=example,dc=local")
    d = decide(session, facts(score=1.5), "boss@example.local")
    assert d.final == "accept" and d.changes[0].type == "header"


def test_when_timeframe_over_midnight(session):
    text = """
groups:
  - {name: night, kind: when, items: [{type: timeframe, value: {days: [1], start: "22:00", end: "06:00"}}]}
rules:
  - {name: Night, direction: in, priority: 10, when: [night], actions: [{type: block}]}
"""
    store.import_rules(session, text, "test", apply=True)
    msk = timedelta(hours=3)
    mon_23 = datetime(2026, 12, 21, 23, 0, tzinfo=UTC) - msk  # Monday 23:00 МСК
    tue_05 = datetime(2026, 12, 22, 5, 0, tzinfo=UTC) - msk  # Tuesday 05:00 МСК, still Monday's frame
    tue_23 = datetime(2026, 12, 22, 23, 0, tzinfo=UTC) - msk
    assert decide(session, facts(at=mon_23)).final == "block"
    assert decide(session, facts(at=tue_05)).final == "block"
    assert decide(session, facts(at=tue_23)).final == "accept"


# --- YAML import --------------------------------------------------------------------------------------------
def test_import_is_dry_run_by_default_and_versions(session):
    rep = store.import_rules(session, store.starter_text(), "test")
    assert len(rep.rules_added) == 18 and not store.has_rules(session)
    store.import_rules(session, store.starter_text(), "test", apply=True)
    assert session.scalars(select(Rule)).all() and not store.import_rules(session, store.starter_text(), "t").changed
    changed = store.starter_text().replace("priority: 60", "priority: 61")
    rep = store.import_rules(session, changed, "alice", apply=True)
    assert rep.rules_changed == ["Spam low"]
    low = session.scalars(select(Rule).where(Rule.name == "Spam low")).one()
    assert low.version == 2 and low.priority == 61
    assert [v.version for v in session.scalars(select(RuleVersion).where(RuleVersion.rule_id == low.id))] == [1, 2]
    assert session.scalars(select(Audit).where(Audit.action == "rule.set", Audit.actor == "alice")).all()


@pytest.mark.parametrize(("text", "msg"), [
    ("rules: [{name: x, direction: in, priority: 1, from: [nope], actions: [{type: block}]}]", "unknown group"),
    ("rules: [{name: x, direction: in, priority: 1, actions: [{type: block}, {type: accept}]}]", "only one final"),
    ("rules: [{name: x, direction: sideways, priority: 1, actions: [{type: block}]}]", "direction"),
    ("rules: [{name: x, direction: in, priority: 101, actions: [{type: block}]}]", "priority"),
    ("rules: [{name: x, direction: in, priority: 1, actions: [{type: header, field: X-MKMG-Hold, value: y}]}]",
     "gateway"),
    ("groups: [{name: n, kind: who, items: [{type: network, value: 10.0.0.0/8}]}]\n"
     "rules: [{name: x, direction: in, priority: 1, to: [n], actions: [{type: block}]}]", "from"),
    ("groups: [{name: r, kind: who, items: [{type: regex, value: '('}]}]", "regular expression"),
    ("rules: [{name: x, direction: in, priority: 1, actions: [{type: block}]}, "
     "{name: x, direction: in, priority: 2, actions: [{type: block}]}]", "duplicate"),
])
def test_import_rejects_bad_files(session, text, msg):
    with pytest.raises(RuleError, match=msg):
        store.import_rules(session, text, "test", apply=True)
    assert not store.has_rules(session)


def test_export_round_trip(starter):
    text = store.export_rules(starter)
    assert not store.import_rules(starter, text, "test").changed


# --- AD download: owners and nested groups ------------------------------------------------------------------
def test_ad_sync_keeps_owners_and_nested_groups(session):
    from gw.mail import ad

    cfg = ad.AdConfig(servers=("dc1.example.local",), security="none", base_dn="DC=example,DC=local",
                      bind_user="svc@example.local", password="pw", sync_filter="(mail=*)", timeout=5)
    entries = [
        {"_dn": ["CN=Ann,OU=U,DC=example,DC=local"], "mail": ["Ann@example.local"],
         "proxyAddresses": ["smtp:ann.alias@example.local", "SMTP:ann@example.local"],
         "sAMAccountName": ["ann"], "memberOf": ["CN=Sales-EU,OU=G,DC=example,DC=local"]},
        {"_dn": ["CN=Ivan,OU=U,DC=example,DC=local"], "mail": ["ivan@example.local"], "sAMAccountName": ["ivan"]},
        {"_dn": ["CN=Sales-EU,OU=G,DC=example,DC=local"], "cn": ["Sales-EU"], "_group": ["1"],
         "memberOf": ["CN=Sales,OU=G,DC=example,DC=local"]},
        {"_dn": ["CN=Sales,OU=G,DC=example,DC=local"], "cn": ["Sales"], "_group": ["1"],
         "memberOf": ["CN=Sales-EU,OU=G,DC=example,DC=local"]},  # a cycle must not hang
    ]
    ok, _ = ad.sync(session, cfg, frozenset({"example.local"}), 50, fetch=lambda c: entries)
    assert ok
    d = store.DbDirectory(session)
    ann = "cn=ann,ou=u,dc=example,dc=local"
    assert d.owner("ann.alias@example.local") == ann == d.owner("ann@example.local")
    assert d.user_owner("ann") == ann and d.user_owner("ann.alias@example.local") == ann
    assert d.in_group(ann, "sales") and d.in_group(ann, "sales-eu")
    assert d.in_group(ann, "cn=sales,ou=g,dc=example,dc=local")
    assert not d.in_group("cn=ivan,ou=u,dc=example,dc=local", "sales")
    ok, _ = ad.sync(session, cfg, frozenset({"example.local"}), 50, fetch=lambda c: entries)  # repeatable
    assert ok and len(session.scalars(select(AdOwner)).all()) == 2


# --- review round 1: priority order, PLAN §5.6 matrix for every starter rule -------------------------------
def test_priority_order_not_insertion_order(session):
    text = """
rules:
  - {name: A-low, direction: in, priority: 10, actions: [{type: block}]}
  - {name: Z-high, direction: in, priority: 90, actions: [{type: accept}]}
"""
    store.import_rules(session, text, "test", apply=True)
    d = decide(session, facts())
    assert d.final == "accept" and [h.rule_name for h in d.hits] == ["Z-high"]


def _with_items(session, items: dict[str, list], enable: tuple[str, ...] = ()) -> None:
    import yaml

    data = yaml.safe_load(store.export_rules(session))
    for g in data["groups"]:
        if g["name"] in items:
            g["items"] = items[g["name"]]
    for r in data["rules"]:
        if r["name"] in enable:
            r["enabled"] = True
    store.import_rules(session, yaml.safe_dump(data, sort_keys=False), "test", apply=True)


@pytest.fixture()
def listed(starter):
    _with_items(starter, {"blocklist": [{"type": "email", "value": "bad@example.org"}],
                          "welcomelist": [{"type": "domain", "value": "example.net"}]})
    return starter


EXE = {"ctype": "application/octet-stream", "filename": "a.exe", "body": b"MZ\n"}
MATRIX = [  # rule, direction, facts that trigger it, expected final
    ("Blocklist", "in", {"sender": "bad@example.org"}, "block"),
    ("Virus", "in", {"av": "virus"}, "quarantine"),
    ("Broken MIME", "in", {"mime": "broken"}, "quarantine"),
    ("Dangerous attachments", "in", EXE, "accept"),
    ("Welcomelist", "in", {"sender": "friend@example.net", "score": 6.0}, "accept"),
    ("Spam high", "in", {"score": 12.0}, "block"),
    ("Spam medium", "in", {"score": 6.0}, "quarantine"),
    ("Spam low", "in", {"score": 3.5}, "quarantine"),
    ("Outbound virus", "out", {"av": "virus"}, "block"),
    ("Outbound spam", "out", {"score": 4.0}, "block"),
]


@pytest.mark.parametrize(("rule", "direction", "kw", "final"), MATRIX, ids=[m[0] for m in MATRIX])
def test_starter_matrix(listed, rule, direction, kw, final):
    f = facts(direction=direction, **kw)
    d1 = decide(listed, f, "u@example.local")
    # 1. the message it is meant for
    assert rule in [h.rule_name for h in d1.hits] and d1.final == final
    # 2. another recipient: starter rules have "to: any", so the same decision for everyone
    d2 = decide(listed, f, "other@example.local")
    assert (d2.final, d2.kind, [h.rule_name for h in d2.hits]) == (d1.final, d1.kind, [h.rule_name for h in d1.hits])
    # 3. the other direction: this rule never applies
    other = facts(direction="out" if direction == "in" else "in", **kw)
    assert rule not in [h.rule_name for h in decide(listed, other, "u@example.local").hits]
    # 4. several recipients with different outcomes: the starter set has none ("to" is empty);
    #    test_ad_group_rule_touches_only_members and test_spam_split_by_recipient cover a split


def test_envelope_not_header_from(listed):
    f = facts(sender="someone@example.org", subject="x")
    f = F.build(b"From: bad@example.org\nSubject: x\n\nhi\n", "in", "someone@example.org", "192.0.2.7", f.verdicts)
    assert decide(listed, f).final == "accept"  # the blocklist matches the envelope, not From:


def test_import_replaces_the_whole_set(starter):
    text = "rules: [{name: Only, direction: in, priority: 1, actions: [{type: accept}]}]"
    from gw.db.models_rules import ObjectGroup

    # 12 groups and the action objects the starter set made of its side actions (ADR-0019)
    kinds = {g.name: g.kind for g in starter.scalars(select(ObjectGroup))}
    rep = store.import_rules(starter, text, "test", apply=True)
    assert len(rep.rules_removed) == 18 and len(rep.groups_removed) == len(kinds)
    assert sum(k != "action" for k in kinds.values()) == 17 and "action" in kinds.values()
    assert [r.name for r in starter.scalars(select(Rule))] == ["Only"]


def test_if_empty_never_touches_existing_rules(starter, monkeypatch, capsys):
    from argparse import Namespace

    from gw import cli_rules

    class S:
        def __enter__(self):
            return starter

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(cli_rules, "_session", lambda cfg: S())
    store.import_rules(starter, "rules: [{name: Mine, direction: in, priority: 1, actions: [{type: accept}]}]",
                       "test", apply=True)
    args = Namespace(file=None, starter=True, apply=True, if_empty=True, actor="t")
    assert cli_rules.cmd_rules_import(None, args) == 0
    assert "already exist" in capsys.readouterr().out
    assert [r.name for r in starter.scalars(select(Rule))] == ["Mine"]


# --- stage 6 (ADR-0014): outbound starter rules that start switched off; PLAN §5.6 for each -------------------
def _ours(session) -> None:
    SettingsService(session).set("mail.relay_domains", "example.local", "test")


def test_outbound_leak_rule(starter):
    _ours(starter)
    _with_items(starter, {}, enable=("Outbound leak",))
    big = facts(direction="out", sender="u@example.local")
    big = replace(big, size=26 * 1024 * 1024)
    hits = lambda d: [h.rule_name for h in d.hits]  # noqa: E731
    d = decide(starter, big, "partner@example.org")
    assert "Outbound leak" in hits(d) and (d.final, d.kind) == ("quarantine", "attachment")
    assert "Outbound leak" not in hits(decide(starter, big, "colleague@example.local"))  # internal recipient
    assert "Outbound leak" not in hits(decide(starter, replace(big, size=1000), "partner@example.org"))
    assert "Outbound leak" not in hits(decide(starter, replace(big, direction="in"), "partner@example.org"))


def test_disclaimer_rule_only_for_listed_senders_to_outside(starter):
    _ours(starter)
    _with_items(starter, {"disclaimer-senders": [{"type": "domain", "value": "example.local"}]},
                enable=("Disclaimer",))
    f = facts(direction="out", sender="u@example.local")
    d = decide(starter, f, "partner@example.org")
    assert d.final == "accept" and [c.type for c in d.changes] == ["disclaimer"]
    assert not decide(starter, f, "colleague@example.local").changes  # internal recipient
    assert not decide(starter, replace(f, sender="x@other.org"), "partner@example.org").changes
    assert not decide(starter, replace(f, direction="in"), "partner@example.org").changes


def test_new_starter_rules_are_off_and_outbound_virus_notifies(starter):
    rows = {r.name: r for r in starter.scalars(select(Rule))}
    assert not rows["Outbound leak"].enabled and not rows["Disclaimer"].enabled
    d = decide(starter, facts(direction="out", sender="u@example.local", av="virus"), "partner@example.org")
    assert d.final == "block" and [dict(c.params)["to"] for c in d.side] == ["__SENDER__", "__ADMIN__"]


def test_add_missing_adds_switched_off_and_keeps_existing(session):
    text = "rules: [{name: Mine, direction: in, priority: 50, actions: [{type: accept}]}]"
    store.import_rules(session, text, "test", apply=True)
    rep = store.add_missing(session, store.starter_text(), "test", apply=True)
    rows = {r.name: r for r in session.scalars(select(Rule))}
    assert "Mine" in rows and len(rep.rules_added) == 18 and not rep.rules_removed
    assert all(not r.enabled for n, r in rows.items() if n != "Mine")
    again = store.add_missing(session, store.starter_text(), "test", apply=True)
    assert not again.changed


def test_the_installer_gives_a_new_host_working_rules_and_changes_no_other(session, factory, monkeypatch):
    """The very command of install.sh: on an empty table the set works at once, Virus included."""
    from gw import cli_rules
    from gw.cli import build_parser

    monkeypatch.setattr(cli_rules, "_session", lambda _cfg: factory())
    args = build_parser().parse_args(["rules", "import", "--starter", "--apply", "--if-empty", "--add-missing",
                                      "--actor", "install"])
    enabled = lambda: {r.name: r.enabled for r in session.scalars(  # noqa: E731
        select(Rule).execution_options(populate_existing=True))}
    assert cli_rules.cmd_rules_import(None, args) == 0
    first = enabled()
    assert first["Virus"] and first["Broken MIME"] and first["Spam high"] and first["Outbound virus"]
    assert not first["DMARC"] and not first["Office macros"]  # off in the set itself
    session.scalars(select(Rule).where(Rule.name == "Virus")).one().enabled = False
    session.delete(session.scalars(select(Rule).where(Rule.name == "Spam high")).one())
    session.commit()
    assert cli_rules.cmd_rules_import(None, args) == 0  # an update: the choice of the administrator stays
    second = enabled()
    assert not second["Virus"] and second["Spam high"] is False and second["Broken MIME"]


@pytest.mark.parametrize("left", ["group", "audit"])
def test_an_update_switches_nothing_on_where_the_rules_were_removed(session, factory, monkeypatch, left):
    from gw import cli_rules
    from gw.cli import build_parser
    from gw.db.models import Audit
    from gw.db.models_rules import ObjectGroup

    monkeypatch.setattr(cli_rules, "_session", lambda _cfg: factory())
    session.add(ObjectGroup(name="my-vip", kind="who") if left == "group"
                else Audit(actor="web:admin", action="rule.delete", object="Virus"))
    session.commit()
    args = build_parser().parse_args(["rules", "import", "--starter", "--apply", "--if-empty", "--add-missing"])
    assert cli_rules.cmd_rules_import(None, args) == 0
    rules = session.scalars(select(Rule)).all()
    assert rules and not any(r.enabled for r in rules)
    assert ("my-vip" in session.scalars(select(ObjectGroup.name)).all()) == (left == "group")


@pytest.mark.parametrize("address, inside", [
    ("u@example.local", True), ("U@Example.Local", True), ("u@sub.example.local", True),
    ("u@other.example.local", False), ("u@example.org", False)])
def test_ours_are_exactly_the_accepted_domains(address, inside):
    """As Postfix routes: mail for a subdomain that is not listed goes outside, so the outbound rules see it."""
    from gw.rules import objects

    def setting(_key):
        return "example.local sub.example.local"

    for type_, want in (("internal", inside), ("external", not inside)):
        assert objects.match_address(objects.prepare("who", type_, None, setting), address, None, None) is want


# --- one action "Quarantine" (owner 25.12.2026) -----------------------------------------------------------------
@pytest.mark.parametrize("what,av,kind", [
    ("", "clean", "spam"), ("spam", "clean", "spam"), ("big", "clean", "attachment"), ("spam, big", "clean", "attachment"),
    ("", "virus", "virus"), ("spam", "virus", "virus")])
def test_the_kind_follows_from_the_message_and_the_rule(session, what, av, kind):
    store.import_rules(session, f"""
groups:
  - {{name: spam, kind: what, items: [{{type: spam_score, value: {{min: 5}}}}]}}
  - {{name: big, kind: what, items: [{{type: size_over, value: {{mb: 0.00001}}}}]}}
rules:
  - {{name: Q, direction: in, priority: 1, what: [{what}], actions: [{{type: quarantine}}]}}
""", "test", apply=True)
    d = decide(session, facts(score=9.0, av=av))
    assert (d.final, d.kind) == ("quarantine", kind)


@pytest.mark.parametrize("old", ["{type: quarantine, kind: virus}", "quarantine-attachment", "quarantine-spam", "quarantine"])
def test_files_with_the_three_old_actions_still_load(session, old):
    store.import_rules(session, f"rules: [{{name: Q, direction: in, priority: 1, actions: [{old}]}}]", "test", apply=True)
    assert session.scalars(select(Rule)).one().body["actions"] == ["quarantine"]
    assert decide(session, facts()).kind == "spam"
