"""Import of a backup of another gateway (ADR-0034): reading the file, translation, preview, import, the page."""

from __future__ import annotations

import io
import json
import re
import tarfile
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw import rootreq
from gw.db.models import Audit
from gw.db.models_console import UserList
from gw.db.models_rules import ObjectGroup, Rule
from gw.rules import store
from gw.settings import SettingsService
from gw.settings.registry import REGISTRY
from gw.transfer import backup, config, plan, rules
from gw.web import auth
from transfer_support import FILES, Ruledb, make, office, tar


def source(db: Ruledb | None = None, files=None) -> plan.Source:
    return plan.translate(backup.read(io.BytesIO(make(db or office(), files))))


def converted(db: Ruledb) -> rules.Converted:
    return source(db, {}).rules


def notes(x) -> set[str]:
    return {n[0] for n in x.notes}


def all_ids(session, src, mode="add") -> set[str]:
    return {r.id for s in plan.preview(session, src, mode) for r in s.changes}


# --- the file ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("prefix", ["./", ""])
def test_the_backup_is_read_without_secrets(prefix):
    b = backup.read(io.BytesIO(make(office(), prefix=prefix)))
    assert b.version == "8.2.0/abc" and len(b.tables["rule"]) == 5
    assert set(b.files) == set(FILES) - {"etc/pmg/pmg-api.key", "etc/shadow"}
    assert "Y2xhdWRl" not in repr(b) and "claude-private-key" not in repr(b)


def test_statistics_are_skipped():
    data = make(office(), **{"Proxmox_statdb.sql": b"x" * 5_000_000})
    assert len(backup.read(io.BytesIO(data)).tables["rule"]) == 5


@pytest.mark.parametrize("data, message", [
    (b"claude", backup.NOT_A_BACKUP),
    (b"", backup.NOT_A_BACKUP),
    (tar({"other.txt": b"1"}, "w:gz"), backup.NOT_A_BACKUP),
    (tar({"Proxmox_ruledb.sql": b"x"}, "w:gz"), backup.DAMAGED),
    (make(office())[:-900], backup.DAMAGED),
], ids=["text", "empty", "another-archive", "half", "cut"])
def test_a_wrong_file_is_named_as_such(data, message):
    with pytest.raises(backup.BackupError) as exc:
        backup.read(io.BytesIO(data))
    assert exc.value.ui == message


def test_a_dump_cut_in_the_middle_of_a_table_is_damaged():
    with pytest.raises(backup.BackupError) as exc:
        backup.parse_dump(b"COPY rule (id, name) FROM stdin;\n1\tclaude\n")
    assert exc.value.ui == backup.DAMAGED


def test_sizes_are_limited(monkeypatch):
    monkeypatch.setattr(backup, "MAX_UNPACKED", 1_000_000)
    data = make(office(), **{"Proxmox_statdb.sql": b"\0" * 3_000_000})
    data = tar({"Proxmox_statdb.sql": b"\0" * 3_000_000, "version.txt": b"1"}, "w:gz")
    with pytest.raises(backup.BackupError) as exc:
        backup.read(io.BytesIO(data))
    assert exc.value.ui == backup.TOO_LARGE


def test_a_huge_header_is_not_read_into_memory():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as t:
        t.addfile(tarfile.TarInfo("claude" * 20_000))
    with pytest.raises(backup.BackupError) as exc:
        backup.read(io.BytesIO(buf.getvalue()))
    assert exc.value.ui == backup.DAMAGED


def test_a_link_in_the_archive_is_not_followed():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name in ("Proxmox_ruledb.sql", "config_backup.tar"):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            t.addfile(info)
    with pytest.raises(backup.BackupError):
        backup.read(io.BytesIO(buf.getvalue()))


def test_copy_cells():
    rows = backup.parse_dump(
        b"COPY rule (id, name) FROM stdin;\n1\ta\\tb\\\\c\\n\n2\t\\N\n\\.\n"
        b"COPY object (id) FROM stdin;\n\\.\nCOPY objectgroup (id) FROM stdin;\n\\.\n")["rule"]
    assert rows == [{"id": b"1", "name": b"a\tb\\c\n"}, {"id": b"2", "name": None}]
    assert backup.bytea(rb"\x2e2a5c2e657865") == r".*\.exe"
    assert backup.bytea(rb".*\\.exe\303\251") == ".*\\.exe\u00e9"


# --- rules -------------------------------------------------------------------------------------------------
def test_the_stock_like_rules():
    c = converted(office())
    by = {r.name: r for r in c.rules}
    assert [r.name for r in c.rules] == ["Blacklist", "Block Viruses", "Block Dangerous Files", "Quarantine Spam",
                                         "Outgoing"]
    assert [r.name for r in c.rules if not r.enabled] == ["Block Dangerous Files"]
    assert not any(r.broken for r in c.rules)
    assert by["Block Viruses"].actions == [{"type": "notify", "to": "__ADMIN__"},
                                           {"type": "quarantine"}]
    assert by["Quarantine Spam"].actions == [{"type": "subject_tag", "tag": "SPAM:", "position": "prefix"},
                                             {"type": "quarantine"}]
    assert by["Quarantine Spam"].modes == {"from": "none"}
    assert by["Outgoing"].direction == "out" and rules.NETWORK_TO in notes(by["Outgoing"])
    groups = {g.name: g for g in c.groups}
    assert groups["Partners (To)"].items == [{"type": "domain", "value": "partner.example.net"}]
    assert groups["Office Hours"].items[0]["value"]["start"] == "08:00"
    assert groups["Office Hours"].items[0]["value"]["end"] == "16:01"  # the other gateway takes 16:00 in
    assert c.skip_networks == ["10.4.0.0/16"] and c.skip_senders == ["grey.example.org"] and not c.skip_other


@pytest.mark.parametrize("all_, invert, mode", [(0, 0, "any"), (1, 0, "all"), (0, 1, "none"), (1, 1, "not_all")])
def test_and_and_invert_become_modes(all_, invert, mode):
    db = Ruledb()
    a = db.group("a", "who", (1001, "a@example.org"), (1001, "b@example.org"), all_=all_, invert=invert)
    b = db.group("b", "who", (1001, "c@example.org"))
    attrs = [f"from-{k}" for k, on in (("and", all_), ("invert", invert)) if on]
    db.rule("r", 5, from_=[a, b], attrs=attrs)
    c = converted(db)
    assert c.groups[0].mode == mode and c.rules[0].modes.get("from", "any") == mode


def test_round_the_clock():
    db = Ruledb()
    db.group("w", "when", (2000, "08:00-07:59"), (2000, "00:00-23:59"))
    (g,) = converted(db).groups
    assert [(i["value"]["start"], i["value"]["end"]) for i in g.items] == [("00:00", "24:00")]


def test_one_object_with_all_is_any():
    db = Ruledb()
    db.group("a", "who", (1001, "a@example.org"), all_=True)
    db.group("b", "who", (1001, "a@example.org"), all_=True, invert=True)
    assert [g.mode for g in converted(db).groups] == ["any", "none"]


@pytest.mark.parametrize("perl, python", [
    (r".*\.exe", r".*\.exe"), (r"[[:digit:]]+", r"[0-9]+"), (r"a\z", r"a\Z"), (r"\Qa.b\E", None),
    (r"(?|a|b)", None), (r"(", None), (r"\\Q", r"\\Q"), (r"\p{L}", None),
])
def test_regular_expressions(perl, python):
    assert rules.regex(perl) == python


def test_known_and_unknown_addresses_of_ldap():
    db = Ruledb()
    block = db.group("block", "action", (4001, ""))
    db.rule("unknown", 9, to=[db.group("u", "who", (1005, "office:-"))], action=[block])
    db.rule("known", 8, to=[db.group("k", "who", (1005, "office:"))], action=[block])
    c = converted(db)
    assert {g.name: g.items for g in c.groups if g.kind == "who"} == {
        "u": [{"type": "ad_unknown", "value": None}], "k": [{"type": "ad_known", "value": None}]}
    assert not any(r.broken or notes(r) for r in c.rules)


def test_a_lost_object_makes_the_rule_incomplete():
    db = Ruledb()
    g = db.group("a", "who", (1000, r"\Qx\E"), (1007, "office:"), (1001, "a@example.org"))
    x = db.group("x", "action", (4003, "X-Claude:__HOSTNAME__"), (4000, ""))
    db.rule("r", 5, from_=[g], action=[x])
    r = converted(db).rules[0]
    assert r.broken and {rules.LOST_OBJECT, rules.LOST_ACTION} <= notes(r)
    assert r.actions == [{"type": "accept"}]


def test_alternatives_keep_the_anchors():
    from gw.rules import objects

    db = Ruledb()
    db.group("a", "who", (1000, "a@example.org|b@example.org"))
    item = converted(db).groups[0].items[0]
    prepared = objects.prepare("who", item["type"], item["value"], lambda _k: "")
    hit = [a for a in ("a@example.org", "xb@example.org", "xa@example.org", "a@example.orgx", "c@example.org")
           if objects.match_address(prepared, a, None, None)]
    want = [a for a in ("a@example.org", "xb@example.org", "xa@example.org", "a@example.orgx", "c@example.org")
            if re.search("^a@example.org|b@example.org$", a)]
    assert hit == want


def test_archive_objects():
    db = Ruledb()
    db.group("any", "what", (3006, r".*\.js"))
    db.group("all", "what", (3006, r".*\.js"), (3001, ""), all_=True)
    a, b = converted(db).groups
    assert [i["type"] for i in a.items] == ["filename", "archive_filename"]
    assert [i["type"] for i in b.items] == ["archive_filename", "virus"] and rules.OWN_NAME in notes(b)


def test_every_action_is_carried_over():
    db = Ruledb()
    x = db.group("x", "action", (4007, "1,1:removed"), (4005, "0:a@example.org,b@example.org"),
                 (4009, "Hello<br>world", {"top": "1"}), (4003, "X-Spam:__SPAMLEVEL__"), (4001, ""), (4000, ""))
    db.rule("r", 5, action=[x])
    r = converted(db).rules[0]
    assert {rules.REMOVED_TEXT, rules.ON_TOP, rules.HTML, rules.ONE_FINAL} == notes(r) and not r.broken
    assert r.actions == [
        {"type": "remove_attachments", "quarantine": True, "all": True},
        {"type": "bcc", "to": "a@example.org", "original": False},
        {"type": "bcc", "to": "b@example.org", "original": False},
        {"type": "disclaimer", "text": "Hello\nworld", "separator": True},
        {"type": "header", "field": "X-Spam", "value": "__SCORE__"}, {"type": "block"}]


def test_an_empty_group_with_and_keeps_its_meaning():
    db = Ruledb()
    db.group("a", "who", all_=True)
    db.group("b", "who", all_=True, invert=True)
    db.group("c", "what", all_=True)
    assert [g.mode for g in converted(db).groups] == ["none", "any", "all"]


def test_a_missing_group_does_not_widen_a_rule(starter):
    db = Ruledb()
    who = db.group("w", "who", (1001, "a@example.org"))
    block = db.group("Block", "action", (4001, ""))
    db.rule("gone", 9, from_=[77], action=[block])
    db.rule("wrong kind", 8, what=[who], action=[block])
    db.rule("no action", 7, from_=[who], action=[78])
    src = source(db, {})
    assert all(r.broken and r.notes for r in src.rules.rules)
    plan.apply(starter, src, all_ids(starter, src, "replace"), "replace", "test")
    assert not any(r.enabled for r in store_order(starter))


@pytest.mark.parametrize("pattern", [r"setup|run\.exe", r".*\.js", r"a|b|c\.txt", r"(a|b)\.exe", r"[|]x|y", r"^.*\.js$",
                                     r"^a\.exe$|^b\.exe$", r"^(a|b)\.exe", r"a|^b", r"\Aa\.js", r"[^a]\.js"])
def test_names_in_archives_match(pattern):
    from gw.transfer.rules import _in_archive

    ours = re.compile(_in_archive(pattern), re.IGNORECASE)
    for base in ("setup.exe", "run.exe", "xrun.exe", "run.exe.txt", "a.js", "b", "c.txt", "a.exe", "xb.exe", "|x1",
                 "zy", "q"):
        want = bool(re.search(f"^{pattern}$", base, re.IGNORECASE))
        for path in (base, f"dir/{base}", f"a/b/{base}"):
            assert bool(ours.search(path)) == want, (pattern, path)
        assert not ours.search(f"{base}/other.q"), (pattern, base)


def test_the_quarantine_is_carried_over():
    db = Ruledb()
    virus, spam = db.group("v", "what", (3001, "")), db.group("s", "what", (3000, "5"))
    clean = db.group("clean", "what", (3001, ""), invert=True)
    q = db.group("q", "action", (4006, ""))
    db.rule("virus", 9, what=[virus], action=[q])
    db.rule("both", 8, what=[virus, spam], action=[q])
    db.rule("spam", 7, what=[spam], action=[q])
    db.rule("clean", 6, what=[clean, spam], action=[q])
    # a found virus goes to the virus quarantine by itself, there and here: nothing to say about it
    got = {r.name: (r.actions, notes(r)) for r in converted(db).rules}
    assert got == dict.fromkeys(("virus", "both", "spam", "clean"), ([{"type": "quarantine"}], set()))


# --- settings ----------------------------------------------------------------------------------------------
def test_settings_of_the_files():
    s = source().settings
    single = {x.key: x.value for x in s.settings if x.rows is None}
    assert single["mail.message_size_limit_mb"] == "21"  # rounded up: mail the other gateway took is still taken
    assert single["mail.inbound_next_hop"] == "[10.0.0.5]:2525"
    assert single["quarantine.retention_days"] == "21" and single["archive.max_depth"] == "7"
    assert single["spf.check"] == "off" and single["dkim.selector"] == "claude"
    assert single["ad.servers"] == "10.0.0.7" and single["ad.security"] == "ldaps"
    assert "dkim.sign" not in single
    lists = {x.key: x.rows for x in s.settings if x.rows is not None}
    assert lists["mail.relay_domains"] == [["example.local", "Head office"], ["branch.example.local", ""]]
    assert lists["mail.trusted_networks"] == [["10.1.0.0/16", "Branch"], ["10.2.0.0/16", ""]]
    assert lists["mail.transports"] == [["partner.example.net", "10.0.0.9", "25", "", "Partner"],
                                        ["mx.example.net", "mail.example.net", "25", "1", ""]]
    assert lists["spam.custom_scores"] == [["CLAUDE_RULE", "1.5", "too strict"]]
    assert lists["tls.domains"] == [["example.org", "encrypt", "none", ""]]
    assert lists["smtp.skip_senders"] == [["grey.example.org", ""]]
    left = " ".join(f"{x.name} {x.value}" for x in s.skipped)
    for word in ("lmtp.example.net", "Greylisting", "second", "bad*@example.org",
                 "objectClass"):
        assert word in left, word
    assert "Y2xhdWRl" not in left
    assert s.lists == {"welcome": [("user@example.local", "friend@example.org"),
                                   ("user@example.local", "example.net")],
                       "block": [("user@example.local", "worse.example.org")]}


def test_a_parameter_out_of_range_is_told_not_carried():
    s = source(Ruledb(), {"etc/pmg/pmg.conf": "section: mail\n\tmaxsize claude\n\tconn_count_limit 99999999\n"})
    assert s.settings.settings == []
    assert [x.reason[0] for x in s.settings.skipped] == [config.NOT_ACCEPTED] * 2


@pytest.mark.parametrize(("mode", "by_link"), [("ldap", "off"), ("ticket", "on"), ("ldapticket", "on")])
def test_sign_in_to_the_quarantine(mode, by_link):
    conf = f"section: spamquar\n\tauthmode {mode}\n\tquarantinelink 1\n"
    got = {x.key: x.value for x in source(Ruledb(), {"etc/pmg/pmg.conf": conf}).settings.settings}
    assert got["quarantine.link_login"] == by_link and got["quarantine.link_request"] == "on"


@pytest.mark.parametrize("entry", ["a?@x.example", "a*@x.example"], ids=["one", "any"])
def test_masks_of_personal_lists_are_not_carried_over(entry):
    with pytest.raises(config.userlists.ListError):
        config._entry(entry)


def test_every_parameter_leads_to_a_setting_that_exists():
    sections = {s[0] for s in plan.SECTIONS}
    for page, key, _change in config.DIRECT.values():
        assert key in REGISTRY and page in sections, key
    assert not set(config.DIRECT) & set(config.OTHER) and not set(config.OTHER) & config.QUIET


def test_no_secret_of_a_parameter_is_kept():
    s = source(Ruledb(), {"etc/pmg/pmg.conf": "section: admin\n\thttp_proxy http://user:claude-pw@10.0.0.1:3128\n"
                          "\tnew_secret_token claude-pw\n\tstatlifetime 30\n\tdkim-use-domain header\n\n"
                          "section: clamav\n\tdbmirror http://user:x/claude-pw@mirror.example.org\n"})
    assert "claude-pw" not in repr(s)
    told = {x.value for x in s.settings.skipped}
    assert {"admin: new_secret_token", "admin: statlifetime 30", "header", "http://mirror.example.org"} <= told


def test_blank_lines_and_brackets_take_no_time():
    import time

    t = time.monotonic()
    files = {"etc/pmg/ldap.conf": "\n" * 3_000_000}
    assert backup.read(io.BytesIO(make(Ruledb(), files))).files
    rules._plain("<" * 200_000)
    assert time.monotonic() - t < 10


def test_a_dump_with_too_many_columns_or_unknown_tables():
    names = ", ".join(f"c{i}" for i in range(200))
    with pytest.raises(backup.BackupError):
        backup.parse_dump(f"COPY rule ({names}) FROM stdin;\n\\.\n".encode())
    head = b"COPY rule (id) FROM stdin;\n\\.\nCOPY object (id) FROM stdin;\n\\.\nCOPY objectgroup (id) FROM stdin;\n\\.\n"
    assert "cgreylist" not in backup.parse_dump(head + b"COPY cgreylist (a, b) FROM stdin;\n1\n\\.\n")


def test_the_threshold_goes_with_the_blocklists(session):
    svc = SettingsService(session)
    assert not svc.set_many({"dnsbl.threshold": 5, "dnsbl.mark_threshold": 3}, "test")
    src = source(Ruledb(), {"etc/pmg/pmg.conf": "section: mail\n\tdnsbl_sites bl.example.org\n"})
    rows = {r.id: r for s in plan.preview(session, src) for r in s.rows}
    assert plan.MARK_TOO in {n[0] for n in rows["set:dnsbl.sites"].notes}
    plan.apply(session, src, all_ids(session, src), "add", "test")
    assert (svc.get("dnsbl.sites"), svc.get("dnsbl.threshold"), svc.get("dnsbl.mark_threshold")) == \
        ("bl.example.org", 1, 1)


@pytest.mark.parametrize("lines", ["dnsbl_sites bad_zone.example.org", "dnsbl_threshold 1",
                                   "dnsbl_sites bl.example.org\n\tdnsbl_threshold 100000"])
def test_no_threshold_without_its_blocklists(session, lines):
    svc = SettingsService(session)
    assert not svc.set_many({"dnsbl.sites": "zen.example.org*3", "dnsbl.threshold": 3}, "test")
    src = source(Ruledb(), {"etc/pmg/pmg.conf": f"section: mail\n\t{lines}\n"})
    assert src.settings.skipped and not src.settings.settings


def test_a_threshold_alone_is_a_change_too(session):
    svc = SettingsService(session)
    assert not svc.set_many({"dnsbl.sites": "bl.example.org", "dnsbl.threshold": 3}, "test")
    src = source(Ruledb(), {"etc/pmg/pmg.conf": "section: mail\n\tdnsbl_sites bl.example.org\n"})
    rep = plan.apply(session, src, all_ids(session, src), "add", "test")
    assert rep.settings == 1 and svc.get("dnsbl.threshold") == 1


def test_a_trial_changes_nothing(starter):
    src = source()
    was = store.export_rules(starter)
    rep = plan.apply(starter, src, all_ids(starter, src), "add", "test", write=False)
    starter.expire_all()
    assert rep.rules == 5 and store.export_rules(starter) == was
    assert not starter.scalars(select(Audit).where(Audit.action == "import.run")).all()


# --- the import --------------------------------------------------------------------------------------------
def test_added_rules_are_off_and_below(starter):
    src = source()
    before = {r.name: (r.version, r.enabled, r.body) for r in starter.scalars(select(Rule))}
    order = [r.name for r in store_order(starter)]
    rep = plan.apply(starter, src, all_ids(starter, src), "add", "test")
    names = [r.name for r in store_order(starter)]
    assert names[:len(order)] == order and rep.rules == rep.off == 5
    new = names[len(order):]
    assert [n.removesuffix(" (imported)") for n in new] == [r.name for r in src.rules.rules]
    rows = {r.name: r for r in starter.scalars(select(Rule))}
    assert not any(rows[n].enabled for n in new)
    assert {n: (rows[n].version, rows[n].enabled, rows[n].body) for n in before} == before
    assert SettingsService(starter).get("mail.inbound_next_hop") == "[10.0.0.5]:2525"
    assert len(starter.scalars(select(UserList)).all()) == 3
    line = starter.scalars(select(Audit).where(Audit.action == "import.run")).one()
    assert json.loads(line.new_value)["rules"] == 5


def store_order(session):
    from gw.rules import edit

    return edit.ordered(session)


def test_a_second_import_finds_nothing_new(starter):
    src = source()
    plan.apply(starter, src, all_ids(starter, src), "add", "test")
    assert all_ids(starter, source()) == set()


def test_only_the_chosen_rows_are_written(starter):
    src = source()
    was = store.export_rules(starter)
    rep = plan.apply(starter, src, {"set:mail.relay_domains"}, "add", "test")
    assert rep.counts() == {"settings": 1} and store.export_rules(starter) == was
    svc = SettingsService(starter)
    assert "branch.example.local" in svc.get("mail.relay_domains")
    assert "Head office" in svc.get("mail.relay_domains.comments")
    assert svc.get("mail.inbound_next_hop") != "[10.0.0.5]:2525"


def test_lists_are_added_to_ours_and_keep_our_comment(session):
    svc = SettingsService(session)
    svc.set_many({"mail.relay_domains": "ours.example.local example.local",
                  "mail.relay_domains.comments": '{"ours.example.local": "Ours", "branch.example.local": "x"}'},
                 "test")
    src = source()
    plan.apply(session, src, {"set:mail.relay_domains"}, "add", "test")
    assert svc.get("mail.relay_domains").split() == ["ours.example.local", "example.local", "branch.example.local"]
    assert json.loads(svc.get("mail.relay_domains.comments"))["ours.example.local"] == "Ours"


def test_replace_keeps_on_and_off_but_an_incomplete_rule_is_off(starter):
    db = office()
    odd = db.group("Odd", "who", (1000, r"\Qx\E"), (1001, "a@example.org"))
    db.rule("Odd", 10, from_=[odd])
    src = source(db)
    rep = plan.apply(starter, src, all_ids(starter, src, "replace"), "replace", "test")
    on = {r.name: r.enabled for r in store_order(starter)}
    assert on == {"Blacklist": True, "Block Viruses": True, "Block Dangerous Files": False,
                  "Quarantine Spam": True, "Outgoing": True, "Odd": False}
    assert list(on)[0] == "Blacklist" and list(on)[-1] == "Odd" and rep.off == 2
    assert "Partners" in {g.name for g in starter.scalars(select(ObjectGroup))}


def test_replace_without_a_chosen_rule_removes_nothing(starter):
    src = source()
    n = len(store_order(starter))
    plan.apply(starter, src, {"group:12"}, "replace", "test")
    assert len(store_order(starter)) == n
    assert starter.scalars(select(ObjectGroup).where(ObjectGroup.name == "Unused")).one()


def test_an_error_leaves_everything_as_it_was(starter, monkeypatch):
    src = source()
    was = store.export_rules(starter)
    ids = all_ids(starter, src)
    monkeypatch.setattr(plan.edit, "MAX_ORDERED", 3)
    with pytest.raises(plan.PlanError):
        plan.apply(starter, src, ids, "add", "test")
    monkeypatch.undo()
    monkeypatch.setattr(SettingsService, "set_many", lambda *_a, **_k: {"x": ValueError("claude")})
    with pytest.raises(ValueError):
        plan.apply(starter, src, ids, "add", "test")
    starter.expire_all()
    assert store.export_rules(starter) == was and not starter.scalars(select(UserList)).all()


def test_a_hundred_rules_are_replaced_in_order(starter):
    db = Ruledb()
    for i in range(101):
        db.rule(f"claude-{i:03}", 100 - i if i < 100 else 0)
    src = source(db, {})
    plan.apply(starter, src, all_ids(starter, src, "replace"), "replace", "test")
    assert [r.name for r in store_order(starter)] == [r.name for r in src.rules.rules]


# --- the page ---------------------------------------------------------------------------------------------
PATH = "/config/import"


@pytest.fixture()
def client(engine, starter, vault, tmp_path):
    add_users(starter)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    return c


def test_the_import_is_a_tab_of_configuration_and_not_in_the_menu(client):
    page = client.get(PATH).text
    assert page.count(f'href="{PATH}"') == 1  # the tab; the menu has none
    for path in ("/config", "/config?tab=options", "/config/backup"):
        assert f'href="{PATH}"' in client.get(path).text
    login(client, "claude-audit")
    assert f'href="{PATH}"' not in client.get("/config/backup").text
    assert client.get(PATH).status_code == 403


def upload(client, data=None, **kw):
    return client.post(PATH, data={"csrf": csrf(client, PATH)},
                       files={"file": ("claude.tgz", data or make(office()))}, follow_redirects=False, **kw)


def job_of(resp) -> str:
    assert resp.status_code == 303, resp.text[:2000]
    return resp.headers["location"].split("job=")[1]


def ticked(page: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"section[]": [], "row[]": []}
    for tag in re.findall(r"<input[^>]*>", page):
        name = re.search(r'name="([^"]*)"', tag)
        if name and name[1] in out and " checked" in tag:
            out[name[1]].append(re.search(r'value="([^"]*)"', tag)[1])
    return out


def finish_backup(tmp_path, rc=0, age=timedelta(0)) -> dict:
    todo, done = rootreq.dirs(str(tmp_path / "data"))
    (path,) = todo.glob("*.json")
    req = json.loads(path.read_text(encoding="utf-8"))
    assert req["kind"] == "backup"
    done.mkdir(parents=True, exist_ok=True)
    at = datetime.now(UTC) - age
    (done / path.name).write_text(json.dumps({**req, "rc": rc, "state": "done", "done_at": at.isoformat(),
                                              "output": "claude-out"}), encoding="utf-8")
    path.unlink()
    return req


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_from_the_file_to_the_import(client, starter, tmp_path, lang):
    login(client, "claude-admin", lang=lang)
    rules_before = len(starter.scalars(select(Rule)).all())
    job = job_of(upload(client))
    page = client.get(f"{PATH}?job={job}").text
    for code in ("set:mail", "not_all", "__SCORE__"):
        assert code not in re.sub(r'(?:value|name)="[^"]*"', "", page), code
    assert "Y2xhdWRl" not in page
    form = ticked(page)
    assert "rules" in form["section[]"] and "path" not in form["section[]"] and "ldap" not in form["section[]"]
    data = {"csrf": csrf(client, PATH), "job": job, "mode": "add", **form, "go": "1"}
    assert client.post(PATH + "/choose", data=data, follow_redirects=False).status_code == 303
    assert client.get(f"{PATH}/state?job={job}").json() == {"state": "wait"}
    run = {"csrf": data["csrf"], "job": job}
    client.post(PATH + "/run", data=run)
    starter.expire_all()
    assert len(starter.scalars(select(Rule)).all()) == rules_before
    assert not starter.scalars(select(Audit).where(Audit.action == "import.run")).all()  # no backup yet
    finish_backup(tmp_path)
    assert client.get(f"{PATH}/state?job={job}").json() == {"state": "ready"}
    done = client.post(PATH + "/run", data=run).text
    assert ("Импорт выполнен." if lang == "ru" else "The import is done.") in done
    starter.expire_all()
    svc = SettingsService(starter)
    assert svc.get("quarantine.retention_days") == 21
    assert svc.get("mail.inbound_next_hop") != "[10.0.0.5]:2525"  # its section was not ticked
    todo, _done = rootreq.dirs(str(tmp_path / "data"))
    assert [json.loads(p.read_text())["kind"] for p in todo.glob("*.json")] == ["apply"]
    client.post(PATH + "/run", data=run)  # pressed twice
    assert len(starter.scalars(select(Audit).where(Audit.action == "import.run")).all()) == 1


def test_a_section_without_its_tick_is_not_written(client, starter, tmp_path):
    job = job_of(upload(client))
    data = {"csrf": csrf(client, PATH), "job": job, "mode": "add", "go": "1", "section[]": ["quarantine"],
            "row[]": ["set:quarantine.retention_days", "set:mail.inbound_next_hop", "rule:100"]}
    client.post(PATH + "/choose", data=data)
    finish_backup(tmp_path)
    client.post(PATH + "/run", data={"csrf": data["csrf"], "job": job})
    line = starter.scalars(select(Audit).where(Audit.action == "import.run")).one()
    assert json.loads(line.new_value) == {"settings": 1}


@pytest.mark.parametrize("rc, age", [(1, timedelta(0)), (0, timedelta(hours=1))])
def test_without_a_good_fresh_backup_nothing_is_imported(client, starter, tmp_path, rc, age):
    job = job_of(upload(client))
    form = ticked(client.get(f"{PATH}?job={job}").text)
    token = csrf(client, PATH)
    client.post(PATH + "/choose", data={"csrf": token, "job": job, "mode": "add", **form})
    finish_backup(tmp_path, rc, age)
    page = client.post(PATH + "/run", data={"csrf": token, "job": job}).text
    assert "The backup of the gateway failed, nothing was imported." in page
    assert ticked(page) == form  # the choice is kept
    assert not starter.scalars(select(Audit).where(Audit.action == "import.run")).all()


def test_what_cannot_be_written_is_told_before_the_backup(client, monkeypatch, tmp_path):
    job = job_of(upload(client))
    form = ticked(client.get(f"{PATH}?job={job}").text)
    monkeypatch.setattr(plan.edit, "MAX_ORDERED", 3)
    r = client.post(PATH + "/choose", data={"csrf": csrf(client, PATH), "job": job, "mode": "add", **form})
    assert r.status_code == 400 and "There would be more than 3 rules" in r.text
    todo, _done = rootreq.dirs(str(tmp_path / "data"))
    assert not list(todo.glob("*.json"))


def test_pressed_twice_makes_one_backup(client, monkeypatch, tmp_path):
    from gw.web import pages_transfer

    job = job_of(upload(client))
    form = ticked(client.get(f"{PATH}?job={job}").text)
    data = {"csrf": csrf(client, PATH), "job": job, "mode": "add", **form}
    first = pages_transfer._write

    def slow(w, j, *args):  # the other request gets through while this one tries the import
        out = first(w, j, *args)
        j.backup = "20261223000000-00000000"
        return out

    monkeypatch.setattr(pages_transfer, "_write", slow)
    assert client.post(PATH + "/choose", data=data, follow_redirects=False).status_code == 303
    todo, _done = rootreq.dirs(str(tmp_path / "data"))
    assert not list(todo.glob("*.json"))


def test_switching_the_mode_keeps_the_other_ticks(client):
    job = job_of(upload(client))
    form = ticked(client.get(f"{PATH}?job={job}").text)
    form["row[]"].remove("set:quarantine.retention_days")
    data = {"csrf": csrf(client, PATH), "job": job, "mode": "replace", "switch": "1", **form}
    page = client.post(PATH + "/choose", data=data).text
    now = ticked(page)
    assert "set:quarantine.retention_days" not in now["row[]"] and "rule:100" in now["row[]"]
    assert re.search(r'value="replace"[^>]* checked', page) and 'data-danger="1"' in page


def test_nothing_chosen_and_wrong_files(client):
    job = job_of(upload(client))
    r = client.post(PATH + "/choose", data={"csrf": csrf(client, PATH), "job": job, "mode": "add"})
    assert r.status_code == 400 and "Nothing is chosen." in r.text
    r = upload(client, b"claude")
    assert r.status_code == 400 and "This is not a backup of another gateway" in r.text
    r = client.post(PATH, headers={"content-length": str(300 << 20)}, content=b"x")
    assert r.status_code == 413


def test_who_may_import(client):
    job = job_of(upload(client))
    for role in set(auth.ROLES) - {"admin"}:
        assert login(client, f"claude-{role}").status_code == 303
        may = "edit_config" in auth.PERMS[role]
        assert client.get(PATH).status_code == (200 if may else 403), role
        # a job belongs to the one who uploaded it
        state = client.get(f"{PATH}/state?job={job}")
        assert state.status_code == 403 or state.json() == {"state": "gone"}, role
    login(client, "claude-admin")
    assert client.post(PATH + "/choose", data={"csrf": "x", "job": job}).status_code in (400, 403)
    assert client.get(f"{PATH}?job={'0' * 32}").status_code == 404


def test_audit_line_of_an_earlier_version_has_the_same_words():
    from gw.web.labels import audit_action
    assert audit_action("old.import", "en") == audit_action("import.run", "en") == "Import from another gateway"
    assert audit_action("rule.set", "en") == "Rule saved"
