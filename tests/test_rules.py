"""Stages 3–4: rule engine (PLAN.md §5.6), starter set, YAML import, per-recipient delivery, quarantine."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from gw.db.models import AdAddress, Audit, Message, Recipient
from gw.db.models_rules import ActionLog, AdGroupMember, AdOwner, QuarantineItem, Rule, RuleHit, RuleVersion
from gw.mail import checks
from gw.mail import filter as mfilter
from gw.mail.scanners import Result
from gw.quarantine import report
from gw.quarantine import store as qstore
from gw.rules import engine, store
from gw.rules import facts as F
from gw.rules.engine import RuleError
from gw.settings import SettingsService
from gw.web.app import create_app

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SALES_DN = "cn=sales,ou=groups,dc=example,dc=local"


@pytest.fixture()
def factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture()
def starter(session):
    store.import_rules(session, store.starter_text(), "test", apply=True)
    return session


@pytest.fixture()
def vault(tmp_path):
    return qstore.Vault(tmp_path / "quarantine", os.urandom(32))


def facts(direction="in", score=None, av="clean", mime="ok", sender="a@example.org", body=b"hello\n",
          ctype="text/plain", filename=None, ip="192.0.2.7", subject="hi", at=None):
    disp = f'Content-Disposition: attachment; filename="{filename}"\n' if filename else ""
    raw = f"Subject: {subject}\nMIME-Version: 1.0\nContent-Type: {ctype}\n{disp}\n".encode() + body
    v = {"mime": F.Verdict(mime), "antivirus": F.Verdict(av),
         "spam": F.Verdict("scored", score) if score is not None else F.Verdict("not_checked")}
    return F.build(raw, direction, sender, ip, v, received_at=at)


def decide(session, f, rcpt="u@example.local"):
    return engine.evaluate(store.load(session), f, rcpt, store.DbDirectory(session))


def add_owner(session, address, dn, groups=()):
    session.add(AdAddress(address=address, synced_at=datetime.now(UTC), owner_dn=dn))
    session.merge(AdOwner(dn=dn, sam=dn.split(",")[0][3:], upn=address))
    for g in groups:
        session.add(AdGroupMember(group_dn=g, owner_dn=dn, group_name=g.split(",")[0][3:]))
    session.commit()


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
SALES_RULES = """
groups:
  - {name: sales, kind: who, items: [{type: ad_group, value: sales}]}
  - {name: boss, kind: who, items: [{type: ad_user, value: boss}]}
  - {name: spam-low, kind: what, items: [{type: spam_score, value: {setting: spam.threshold_low}}]}
rules:
  - {name: Sales spam, direction: in, priority: 50, to: [sales], what: [spam-low], actions: [{type: quarantine, kind: spam}]}
  - {name: Boss tag, direction: both, priority: 40, to: [boss], actions: [{type: header, field: X-Boss, value: "yes __SCORE__"}]}
"""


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
    assert len(rep.rules_added) == 10 and not store.has_rules(session)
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
    ("rules: [{name: x, direction: in, priority: 1, actions: [{type: quarantine}]}]", "kind"),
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


# --- filter: per-recipient delivery, quarantine, retry ------------------------------------------------------
class Sendmail:
    def __init__(self, fail_on: int | None = None):
        self.calls: list[tuple[list[str], bytes]] = []
        self.fail_on = fail_on

    def __call__(self, cmd, input, **_):  # noqa: A002 — mirrors subprocess.run
        self.calls.append((cmd, input))
        rc = 75 if self.fail_on is not None and len(self.calls) == self.fail_on else 0
        return type("R", (), {"returncode": rc, "stderr": b"", "stdout": b""})()

    def rcpts(self):
        return [c[c.index("--") + 1:] for c, _ in self.calls]


def services(av="clean", score=0.5):
    return checks.Services(
        clamav=lambda raw, t: Result("antivirus", av, detail="Eicar-Signature" if av == "virus" else None),
        spamassassin=lambda raw, t, m: Result("spam", "scored", score, "TEST"))


def env(*rcpts, direction="in", sender="a@example.org"):
    return mfilter.Envelope(direction=direction, queue_id="QX1", client_ip="192.0.2.7", sender=sender,
                            recipients=tuple(rcpts) or ("u@example.local",))


def run(factory, monkeypatch, vault, raw, e, sm=None, **kw):
    sm = sm or Sendmail()
    monkeypatch.setattr(mfilter.subprocess, "run", sm)
    rc = mfilter.run(factory, e, raw, emit=lambda _: None, services=services(**kw), vault=lambda: vault)
    return rc, sm


def test_virus_goes_to_encrypted_quarantine_not_delivered(factory, starter, monkeypatch, vault):
    raw = b"Subject: v\n\n" + EICAR + b"\n"
    rc, sm = run(factory, monkeypatch, vault, raw, env(), av="virus")
    assert rc == 0 and sm.calls == []
    with factory() as s:
        item = s.scalars(select(QuarantineItem)).one()
        assert (item.kind, item.state, item.recipient) == ("virus", "held", "u@example.local")
        with open(item.path, "rb") as fh:
            data = fh.read()
        assert EICAR not in data and data.startswith(qstore.MAGIC)
        assert s.get(Message, item.gw_id).outcome == "quarantined"
        assert s.scalars(select(RuleHit)).one().rule_name == "Virus"


def test_spam_split_by_recipient(factory, session, monkeypatch, vault):
    store.import_rules(session, SALES_RULES, "test", apply=True)
    add_owner(session, "ann@example.local", "cn=ann,ou=u,dc=example,dc=local", [SALES_DN])
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nbuy\n", env("ann@example.local", "ivan@example.local"),
                 score=4.0)
    assert rc == 0 and sm.rcpts() == [["ivan@example.local"]]
    with factory() as s:
        st = {r.address: r.status for r in s.scalars(select(Recipient))}
        assert st == {"ann@example.local": "quarantined", "ivan@example.local": "delivered"}
        assert s.scalars(select(Message)).one().outcome == "split"


def test_retry_does_not_deliver_twice(factory, session, monkeypatch, vault):
    store.import_rules(session, SALES_RULES, "test", apply=True)
    add_owner(session, "boss@example.local", "cn=boss,ou=u,dc=example,dc=local")
    e = env("boss@example.local", "ivan@example.local")
    rc, first = run(factory, monkeypatch, vault, b"Subject: s\n\nhello\n", e, sm=Sendmail(fail_on=2))
    assert rc == 75 and len(first.calls) == 2  # one group delivered, the second failed
    rc, second = run(factory, monkeypatch, vault, b"Subject: s\n\nhello\n", e)
    assert rc == 0 and len(second.calls) == 1
    delivered = [r for c in first.rcpts()[:1] + second.rcpts() for r in c]
    assert sorted(delivered) == ["boss@example.local", "ivan@example.local"]
    boss_copy = next(body for c, body in first.calls + second.calls if "boss@example.local" in c)
    assert b"X-Boss: yes 0.5" in boss_copy


def test_dangerous_attachment_removed_original_quarantined(factory, starter, monkeypatch, vault):
    raw = (b"Subject: inv\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\n"
           b"Content-Type: text/plain\n\nsee attached\n--b\nContent-Type: application/octet-stream; name=x.exe\n"
           b"Content-Disposition: attachment; filename=x.exe\nContent-Transfer-Encoding: base64\n\nTVo=\n--b--\n")
    rc, sm = run(factory, monkeypatch, vault, raw, env())
    assert rc == 0 and len(sm.calls) == 1
    out = sm.calls[0][1]
    assert b"x.exe" in out and b"TVo=" not in out and b"was removed by the mail gateway" in out
    assert b"see attached" in out
    with factory() as s:
        item = s.scalars(select(QuarantineItem)).one()
        assert item.kind == "attachment" and qstore.original(s, vault, item.id) == raw


def test_block_without_and_with_ndr(factory, starter, monkeypatch, vault):
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n", env(), score=20.0)
    assert rc == 0 and sm.calls == []
    SettingsService(starter).set("rules.ndr_on_block", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s2\n\nx\n", env(), score=20.0)
    assert rc == 0 and len(sm.calls) == 1
    cmd, body = sm.calls[0]
    assert cmd[cmd.index("-f") + 1] == "" and cmd[-1] == "a@example.org" and b"u@example.local" in body
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s3\n\nx\n", env(sender=""), score=20.0)
    assert sm.calls == []  # never a report to the null sender


def test_broken_rule_defers(factory, starter, monkeypatch, vault):
    with factory() as s:
        r = s.scalars(select(Rule).where(Rule.name == "Virus")).one()
        r.body = {**r.body, "what": ["missing-group"]}
        s.commit()
    rc, sm = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n", env())
    assert rc == 75 and sm.calls == []


def test_no_rules_keeps_stage2_hold(factory, monkeypatch, vault):
    rc, sm = run(factory, monkeypatch, vault, b"Subject: v\n\n" + EICAR, env(), av="virus")
    assert rc == 0 and b"X-MKMG-Hold: virus" in sm.calls[0][1]


def test_quarantine_needs_the_key(factory, starter, monkeypatch):
    sm = Sendmail()
    monkeypatch.setattr(mfilter.subprocess, "run", sm)
    rc = mfilter.run(factory, env(), b"Subject: v\n\n" + EICAR, emit=lambda _: None, services=services(av="virus"))
    assert rc == 75 and sm.calls == []


# --- release, delete, expiry, links --------------------------------------------------------------------------
def held(factory, monkeypatch, vault, av="clean", score=6.0):
    raw = b"Subject: q\nFrom: a@example.org\n\nbody\n"
    run(factory, monkeypatch, vault, raw, env(), av=av, score=score)
    with factory() as s:
        return s.scalars(select(QuarantineItem)).one().id, raw


def test_release_delete_and_log(factory, starter, monkeypatch, vault):
    item_id, raw = held(factory, monkeypatch, vault)
    sm = Sendmail()
    with factory() as s:
        qstore.release(s, vault, item_id, "admin", run=sm)
        item = s.get(QuarantineItem, item_id)
        assert item.state == "released" and not os.path.exists(item.path)
        cmd, body = sm.calls[0]
        assert cmd[-1] == "u@example.local" and body.endswith(raw) and b"X-MKMG-Released:" in body
        with pytest.raises(qstore.QuarantineError, match="already released"):
            qstore.delete(s, item_id, "admin")
        assert [a.action for a in s.scalars(select(ActionLog))] == ["release"]


def test_virus_release_needs_flag(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault, av="virus")
    with factory() as s:
        with pytest.raises(qstore.QuarantineError, match="virus"):
            qstore.release(s, vault, item_id, "user", run=Sendmail())
        qstore.release(s, vault, item_id, "admin", allow_virus=True, run=Sendmail())


def test_purge_expires(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    with factory() as s:
        assert qstore.purge(s, datetime.now(UTC) + timedelta(days=6)) == 0
        assert qstore.purge(s, datetime.now(UTC) + timedelta(days=8)) == 1
        item = s.get(QuarantineItem, item_id)
        assert item.state == "expired" and not os.path.exists(item.path)


def test_wrong_key_cannot_read(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    with factory() as s, pytest.raises(qstore.QuarantineError, match="decrypted"):
        qstore.original(s, qstore.Vault(vault.directory, os.urandom(32)), item_id)


def test_tokens():
    key = os.urandom(32)
    exp = datetime.now(UTC) + timedelta(days=1)
    tok = report.make_token(key, 7, exp)
    assert report.check_token(key, tok) == 7
    assert report.check_token(os.urandom(32), tok) is None
    assert report.check_token(key, tok.replace("7.", "8.", 1)) is None
    assert report.check_token(key, report.make_token(key, 7, datetime.now(UTC) - timedelta(seconds=1))) is None
    assert report.check_token(key, "garbage") is None


def test_daily_report_and_link_page(factory, engine, starter, monkeypatch, vault):
    SettingsService(starter).set("quarantine.public_url", "https://mail.example.local", "test")
    item_id, _ = held(factory, monkeypatch, vault)
    sm = Sendmail()
    with factory() as s:
        assert report.send_daily(s, vault.key, run=sm) == 1
        assert report.send_daily(s, vault.key, run=sm) == 0  # already reported
    body = sm.calls[0][1].decode()
    token = body.split("/quarantine/")[1].split()[0]
    client = TestClient(create_app(engine, vault=lambda: vault))
    page = client.get(f"/quarantine/{token}")
    assert page.status_code == 200 and "u@example.local" in page.text
    with factory() as s:
        assert s.get(QuarantineItem, item_id).state == "held"  # GET never acts
    monkeypatch.setattr(qstore, "release", lambda s, v, i, actor, **k: _mark_released(s, i, actor))
    assert client.post(f"/quarantine/{token}", data={"action": "release"}).status_code == 200
    assert client.get("/quarantine/1.1.AAAA").status_code == 404


def _mark_released(s, item_id, actor):
    item = s.get(QuarantineItem, item_id)
    item.state = "released"
    s.commit()
    assert actor == "link:u@example.local"
    return item


def test_virus_never_in_report_or_link(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault, av="virus")
    with factory() as s:
        item = s.get(QuarantineItem, item_id)
        assert report.send_daily(s, vault.key, run=Sendmail()) == 0
        token = report.make_token(vault.key, item.id, item.expires_at)
    from gw.web.app import create_app as mk

    with factory() as s:
        client = TestClient(mk(s.get_bind(), vault=lambda: vault))
    assert client.get(f"/quarantine/{token}").status_code == 404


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
