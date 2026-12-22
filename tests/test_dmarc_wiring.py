"""ADR-0021: the DMARC verdict in the filter, rules, settings, console and the model."""

from __future__ import annotations

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from console_support import add_users, csrf, login, make_client
from gw.db.models import Message, Verdict
from gw.db.models_rules import ObjectGroup, Rule
from gw.mail import checks, dmarc
from gw.mail import filter as mfilter
from gw.model import features
from gw.rules import facts as F
from gw.rules import objects, store
from gw.settings import SettingsService
from rules_support import Sendmail, decide, env, services

RAW = (b"Received-SPF: pass (gw: ok) client-ip=192.0.2.7; envelope-from=<b@evil.example>; helo=evil.example;\r\n"
       b"X-MKMG-DMARC: pass\r\nFrom: Bank <a@bank.example>\r\nSubject: x\r\n\r\nhello\r\n")


def zone(name, _timeout):
    return [b"v=DMARC1; p=reject"] if name == "_dmarc.bank.example" else []


def cfg(**kw):
    base = dict(antivirus=False, spam=False, spam_max_bytes=1, timeout=1, spf=True, spf_skip=("10.0.0.0/8",),
                dmarc=True)
    return checks.CheckConfig(**{**base, **kw})


def verdict(direction="in", ip="192.0.2.7", raw=RAW, **kw):
    res = checks.run_checks(raw, direction, ip, cfg(**kw), checks.Services(dns_txt=zone))
    return next(r for r in res if r.source == "dmarc")


def test_when_the_check_runs():
    assert verdict().result == "fail_reject"
    assert verdict(raw=RAW.replace(b"<b@evil", b"<b@bank")).result == "pass"
    assert verdict(dmarc=False).result == "not_checked"
    assert verdict(direction="out").result == "not_checked"
    assert verdict(ip="10.1.2.3").result == "skipped"
    assert verdict(ip=None).result == "skipped"  # the learning port and tests without a client
    assert verdict(spf=False).result == "not_checked"


def test_settings_switch_and_time_limit(session):
    s = SettingsService(session)
    c = checks.CheckConfig.load(session)
    assert c.dmarc and c.dmarc_timeout == 10.0
    s.set("dmarc.check", "off", "test")
    s.set("dmarc.timeout_seconds", 3, "test")
    c = checks.CheckConfig.load(session)
    assert not c.dmarc and c.dmarc_timeout == 3.0


def run_filter(engine, monkeypatch, vault, resolve=zone):
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sm = Sendmail()
    monkeypatch.setattr(mfilter.subprocess, "run", sm)
    monkeypatch.setattr(dmarc, "dns_txt", resolve)
    rc = mfilter.run(factory, env(sender="b@evil.example"), RAW, emit=lambda _: None, services=services(),
                     vault=lambda: vault)
    with factory() as s:
        v = s.scalars(select(Verdict).where(Verdict.source == "dmarc")).one()
        return rc, sm, v, s.scalars(select(Message)).one().outcome


def test_filter_records_replaces_the_header_and_delivers_while_the_rule_is_off(engine, starter, monkeypatch, vault):
    rc, sm, v, outcome = run_filter(engine, monkeypatch, vault)
    assert rc == 0 and v.result == "fail_reject" and "policy reject at bank.example" in v.detail
    head = sm.calls[0][1].split(b"\n\n", 1)[0]
    assert b"X-MKMG-DMARC: fail_reject" in head and b"X-MKMG-DMARC: pass" not in head
    assert outcome == "delivered"


def test_filter_quarantines_when_the_rule_is_on(engine, starter, monkeypatch, vault):
    starter.scalars(select(Rule).where(Rule.name == "DMARC")).one().enabled = True
    starter.commit()
    rc, sm, _v, outcome = run_filter(engine, monkeypatch, vault)
    assert rc == 0 and not sm.calls and outcome == "quarantined"


def test_dns_down_never_holds_a_message(engine, starter, monkeypatch, vault):
    starter.scalars(select(Rule).where(Rule.name == "DMARC")).one().enabled = True
    starter.commit()

    def down(_name, _timeout):
        raise dmarc.DnsTrouble("timeout")

    rc, sm, v, outcome = run_filter(engine, monkeypatch, vault, down)
    assert rc == 0 and v.result == "temperror" and len(sm.calls) == 1 and outcome == "delivered"


# --- rules --------------------------------------------------------------------------------------------------
def facts(**v):
    base = {"mime": F.Verdict("ok"), "antivirus": F.Verdict("clean"), "spam": F.Verdict("scored", 0.0)}
    return F.build(b"Subject: x\n\nx\n", "in", "b@evil.example", "192.0.2.7",
                   {**base, **{k: F.Verdict(r) for k, r in v.items()}})


def test_what_object():
    item = objects.prepare("what", "dmarc", {"results": ["fail_reject", "bad_from"]}, {}.get)
    assert objects.match_what(item, facts(dmarc="fail_reject")) and objects.match_what(item, facts(dmarc="bad_from"))
    assert not objects.match_what(item, facts(dmarc="pass")) and not objects.match_what(item, facts())
    for bad in ({}, {"results": []}, {"results": "fail_reject"}, {"results": ["skipped"]}):
        with pytest.raises(objects.ObjectError):
            objects.prepare("what", "dmarc", bad, {}.get)


def test_starter_rules_are_off_and_work_when_switched_on(starter):
    rules = {r.name: r for r in starter.scalars(select(Rule))}
    assert not rules["DMARC"].enabled and not rules["SPF fail"].enabled
    assert decide(starter, facts(dmarc="fail_reject", spf="fail")).final == "accept"
    rules["DMARC"].enabled = rules["SPF fail"].enabled = True
    starter.commit()
    for v, rule in (({"dmarc": "fail_reject"}, "DMARC"), ({"dmarc": "bad_from"}, "DMARC"),
                    ({"dmarc": "fail_quarantine"}, "DMARC"), ({"spf": "fail"}, "SPF fail")):
        d = decide(starter, facts(**v))
        assert (d.final, d.kind, d.hits[-1].rule_name) == ("quarantine", "spam", rule)
    for v in ({"dmarc": "fail_none"}, {"dmarc": "temperror"}, {"dmarc": "none"}, {"spf": "softfail"}):
        assert decide(starter, facts(**v)).final == "accept"


def test_object_survives_export_and_import(starter):
    text = store.export_rules(starter)
    changed = text.replace("- fail_quarantine\n", "- fail_none\n")
    assert changed != text
    store.import_rules(starter, changed, "test", apply=True)
    assert "- fail_none\n" in store.export_rules(starter)
    store.import_rules(starter, text, "test", apply=True)
    assert store.export_rules(starter) == text
    group = next(g for g in yaml.safe_load(text)["groups"] if g["name"] == "dmarc-fail")
    assert group["items"] == [{"type": "dmarc", "value": {"results": ["fail_quarantine", "fail_reject", "bad_from"]}}]


def test_model_feature_without_new_version():
    assert features.build([("dmarc", "fail_reject", None, "x")], 1, "in")["dmarc:fail_reject"] == 1.0
    assert features.VERSION == 1


# --- console ------------------------------------------------------------------------------------------------
@pytest.fixture()
def client(engine, starter, vault, tmp_path):
    add_users(starter)
    c, _ = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    return c


def test_console_adds_the_object_with_checkboxes(client, starter):
    gid = starter.scalars(select(ObjectGroup.id).where(ObjectGroup.name == "leak")).one()
    url = f"/objects/what/{gid}"
    page = client.get(url).text
    assert 'data-for-type="dmarc"' in page and 'value="fail_reject" checked' in page
    data = {"csrf": csrf(client), "action": "add_item", "type": "dmarc"}
    r = client.post(url, data={**data, "dmarc[]": ["bad_from", "fail_reject"]})
    assert r.status_code == 200 and "fail, the domain asks to reject; From is missing or ambiguous" in r.text
    r = client.post(url, data=data)
    assert r.status_code == 400 and "choose at least one DMARC result" in r.text


def test_console_shows_settings(client):
    page = client.get("/config/mailproxy?tab=options").text
    assert "DMARC check" in page and "DMARC lookup time limit" in page
