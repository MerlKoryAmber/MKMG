"""ADR-0031: the model learns from normal mail: the second learning port and the list of senders."""

from __future__ import annotations

import io
import json
import sys
import types
from datetime import timedelta

import pytest
from sqlalchemy import select

from gw.db.models import Audit, Message, Verdict, utcnow
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.model import features as feat
from gw.model import labels, learn, senders
from gw.settings import SettingError, SettingsService
from rules_support import services

NOW = utcnow().replace(hour=12, minute=0, second=0, microsecond=0)
SPF = ("spf", "pass", "")


def message(session, gw_id, sender, *verdicts, at=None, direction="in", virus="clean"):
    session.add(Message(gw_id=gw_id, port=25, direction=direction, size=2000, env_from=sender,
                        received_at=at or NOW - timedelta(days=1)))
    session.flush()
    session.add(Verdict(gw_id=gw_id, source="antivirus", result=virus))
    session.add(Verdict(gw_id=gw_id, source="spam", result="scored", score=1.0, detail="HTML_MESSAGE,SPF_PASS"))
    for source, result, detail in verdicts:
        session.add(Verdict(gw_id=gw_id, source=source, result=result, detail=detail))
    session.commit()


def taught(session) -> dict[str, tuple[str, str]]:
    session.expire_all()
    return {x.gw_id: (x.label, x.source) for x in session.scalars(select(Label))}


def listed(session, value):
    SettingsService(session).set("learn.senders", value, "test")


# --- the list
@pytest.mark.parametrize(("address", "entries", "want"), [
    ("Ann@Example.org", {"ann@example.org"}, True),
    ("bob@example.org", {"ann@example.org"}, False),
    ("bob@example.org", {"example.org"}, True),
    ("bob@mail.example.org", {"example.org"}, False),
    ("bob@mail.example.org", {"*.example.org"}, True),
    ("bob@example.org", {"*.example.org"}, True),
    ("bob@badexample.org", {"*.example.org", "example.org"}, False),
    ("", {"example.org"}, False),
])
def test_sender_matches_the_list(address, entries, want):
    assert senders.matches(address, frozenset(entries)) is want


def test_empty_list_teaches_nothing(session):
    message(session, "gw-1", "ann@example.org", SPF)
    assert labels.collect(session).added == 0 and taught(session) == {}


def test_list_teaches_only_confirmed_clean_inbound_mail(session):
    listed(session, "example.org *.example.net")
    message(session, "gw-spf", "ann@example.org", SPF)
    message(session, "gw-dmarc", "bob@example.org", ("dmarc", "pass", "example.org: policy reject"))
    message(session, "gw-sub", "carl@a.b.example.net", SPF)
    message(session, "gw-forged", "ann@example.org", ("spf", "fail", ""))
    message(session, "gw-none", "ann@example.org")
    message(session, "gw-dkim", "ann@example.org", ("dkim", "pass", "signature valid"))
    message(session, "gw-other", "ann@example.org", ("dmarc", "pass", "evil.example: policy none"))
    message(session, "gw-virus", "ann@example.org", SPF, virus="virus")
    message(session, "gw-out", "ann@example.org", SPF, direction="out")
    message(session, "gw-foreign", "ann@badexample.org", SPF)
    message(session, "gw-old", "ann@example.org", SPF, at=NOW - timedelta(days=40))
    assert labels.collect(session).added == 3
    assert taught(session) == {k: ("ham", "senders") for k in ("gw-spf", "gw-dmarc", "gw-sub")}
    assert labels.collect(session).added == 0  # idempotent


def test_wildcards_of_like_are_plain_text(session):
    listed(session, "a_b@example.org")
    message(session, "gw-1", "axb@example.org", SPF)
    message(session, "gw-2", "a_b@example.org", SPF)
    labels.collect(session)
    assert set(taught(session)) == {"gw-2"}


def test_daily_limit_of_one_sender_holds_over_runs(session):
    listed(session, "example.org")
    SettingsService(session).set("learn.senders_per_day", 2, "test")
    day = NOW - timedelta(days=2)
    for n in range(4):
        message(session, f"gw-a{n}", "ann@example.org", SPF, at=day + timedelta(minutes=n))
    message(session, "gw-b", "bob@example.org", SPF, at=day)
    message(session, "gw-next", "ann@example.org", SPF, at=day + timedelta(days=1))
    assert labels.collect(session).added == 4
    assert labels.collect(session).added == 0
    assert set(taught(session)) == {"gw-a0", "gw-a1", "gw-b", "gw-next"}


def test_a_person_outranks_the_list(session):
    listed(session, "example.org")
    message(session, "gw-before", "ann@example.org", SPF)
    session.add(ActionLog(actor="admin", action="delete", gw_id="gw-before", detail="spam; item 1"))
    message(session, "gw-after", "ann@example.org", SPF)
    session.commit()
    labels.collect(session)
    assert taught(session)["gw-before"][0] == "spam" and taught(session)["gw-after"] == ("ham", "senders")
    session.add(ActionLog(actor="admin", action="delete", gw_id="gw-after", detail="spam; item 2"))
    session.commit()
    labels.collect(session)
    assert taught(session)["gw-after"][0] == "spam"


def test_sender_removed_from_the_list_takes_its_labels_along(session):
    listed(session, "example.org other.example")
    message(session, "gw-1", "ann@example.org", SPF)
    message(session, "gw-2", "bob@other.example", SPF)
    session.add(Label(gw_id="gw-3", label="ham", source="cli", features="{}", features_version=1, at=NOW,
                      received_at=NOW))
    session.commit()
    labels.collect(session)
    listed(session, "other.example")
    labels.collect(session)
    assert set(taught(session)) == {"gw-2", "gw-3"}
    listed(session, "")
    labels.collect(session)
    assert set(taught(session)) == {"gw-3"}


def test_deleted_labels_of_the_list_do_not_come_back(session):
    listed(session, "example.org")
    message(session, "gw-1", "ann@example.org", SPF)
    session.add(Audit(actor="admin", action="model.forget", object="senders", at=NOW))
    session.commit()
    message(session, "gw-2", "ann@example.org", SPF, at=NOW + timedelta(minutes=1))
    labels.collect(session)
    assert set(taught(session)) == {"gw-2"}


def test_list_refuses_what_is_not_a_sender(session):
    for bad in ("not a domain!", "*.", "@example.org", "*@example.org"):
        with pytest.raises(SettingError):
            listed(session, bad)
    listed(session, "ann@example.org example.org *.example.net")


# --- the second port
def test_ham_sample_becomes_a_ham_label(session):
    gw_id = learn.learn(session, b"Subject: claude\r\n\r\nhello\r\n", services(score=0.1), kind="ham")
    assert taught(session) == {gw_id: ("ham", "hamport")}


def test_infected_normal_mail_is_not_learnt_but_infected_spam_is(session, monkeypatch):
    from gw.mail.scanners import Result

    real = learn.checks.run_checks

    def infected(*a, **k):
        got = real(*a, **k)
        return [Result("antivirus", "virus", None, "EICAR") if r.source == "antivirus" else r for r in got]

    monkeypatch.setattr(learn.checks, "run_checks", infected)
    raw = b"Subject: claude\r\n\r\nhello\r\n"
    assert learn.learn(session, raw, services(score=0.1), kind="ham") == "" and taught(session) == {}
    assert learn.learn(session, raw, services(score=9.0), kind="spam") and len(taught(session)) == 1


@pytest.mark.parametrize(("nexthop", "on", "learnt"), [
    ("ham", "learn.ham_enabled", "ham"), ("spam", "learn.enabled", "spam"), ("learn", "learn.enabled", "spam"),
    ("ham", "learn.enabled", None), ("spam", "learn.ham_enabled", None),
])
def test_each_port_learns_only_its_kind_and_only_while_on(monkeypatch, nexthop, on, learnt):
    from gw import cli_model

    lines, got = [], []
    monkeypatch.setitem(sys.modules, "syslog", types.SimpleNamespace(syslog=lambda *a: lines.append(a[-1])))
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b"Subject: x\r\n\r\ny\r\n")))

    class S:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(cli_model, "_session", lambda _cfg: S())
    monkeypatch.setattr("gw.settings.SettingsService",
                        lambda _s: types.SimpleNamespace(get=lambda k: "on" if k == on else "off"))
    monkeypatch.setattr(learn, "learn", lambda _s, _raw, kind: got.append(kind) or "learn-1")
    args = types.SimpleNamespace(queue_id="Q1", client="127.0.0.1", kind=nexthop)
    assert cli_model.cmd_learn(None, args) == 0
    assert got == ([learnt] if learnt else [])


# --- the same features for every row
def test_path_features_are_left_out_only_with_port_samples(session):
    f = {"bias": 1.0, "sa_score": 0.1, "spf:pass": 1.0, "dkim:pass": 1.0, "dmarc:pass": 1.0, "dnsbl_score": 0.2,
         "dnsbl:zen.example.org": 1.0, "sa:SPF_PASS": 1.0, "sa:T_SPF_PERMERROR": 1.0, "sa:DKIM_VALID": 1.0,
         "sa:RCVD_IN_XBL": 1.0, "sa:RDNS_NONE": 1.0, "sa:HTML_MESSAGE": 1.0, "sa:BAYES_99": 1.0, "mime:ok": 1.0,
         "antivirus:clean": 1.0, "size_log": 3.0}
    kept = {"bias", "sa_score", "sa:HTML_MESSAGE", "sa:BAYES_99", "mime:ok", "antivirus:clean", "size_log"}
    assert set(feat.without_path(f)) == kept
    session.add(Label(gw_id="gw-1", label="ham", source="console", features=json.dumps(f), features_version=1,
                      at=NOW, received_at=NOW))
    session.commit()
    assert set(labels.rows_by_time(session)[0][0]) == set(f)
    session.add(Label(gw_id="learn-1", label="ham", source="hamport", features='{"bias": 1.0}',
                      features_version=1, at=NOW,
                      received_at=NOW))
    session.commit()
    assert kept in [set(r[0]) for r in labels.rows_by_time(session)]


def test_labels_go_with_the_sender_even_when_the_message_record_is_gone(session):
    listed(session, "example.org")
    message(session, "gw-1", "ann@example.org", SPF)
    labels.collect(session)
    session.delete(session.get(Message, "gw-1"))
    session.commit()
    listed(session, "")
    labels.collect(session)
    assert taught(session) == {}


@pytest.mark.parametrize(("kind", "forgotten"), [("virus", False), ("spam", True)])
def test_a_message_a_person_acted_on_is_left_to_the_person(session, kind, forgotten):
    listed(session, "example.org")
    message(session, "gw-1", "ann@example.org", SPF)
    session.add(ActionLog(actor="admin", action="delete", gw_id="gw-1", detail=f"{kind}; item 1", at=NOW))
    if forgotten:  # "delete these labels": the deed is still known
        session.add(Audit(actor="admin", action="model.forget", object="console", at=NOW + timedelta(hours=1)))
    session.commit()
    labels.collect(session)
    assert taught(session) == {}
