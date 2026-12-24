"""Stages 3–4: per-recipient delivery and retry, quarantine store, release, expiry, links, report."""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from gw.db.models import Message, Recipient
from gw.db.models_rules import ActionLog, QuarantineItem, Rule, RuleHit
from gw.mail import filter as mfilter
from gw.mail.scanners import Result
from gw.quarantine import report
from gw.quarantine import store as qstore
from gw.rules import store
from gw.settings import SettingsService
from gw.web.app import create_app
from rules_support import EICAR, SALES_DN, SALES_RULES, Sendmail, add_owner, env, run, services

# --- filter: per-recipient delivery, quarantine, retry ------------------------------------------------------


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
    with factory() as s:  # the recipient is a mailbox behind this gateway
        SettingsService(s).set("mail.relay_domains", "example.local", "test")
        SettingsService(s).set("ad.recipient_check", "off", "test")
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
        assert report.send_reports(s, vault.key, run=sm) == 1
        assert report.send_reports(s, vault.key, run=sm) == 0  # already reported
    body = sm.calls[0][1].decode()
    token = re.search(r"/quarantine/(\d+\.[^?\s]+)\?do=release", body)[1]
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
        assert report.send_reports(s, vault.key, run=Sendmail()) == 0
        token = report.make_token(vault.key, item.id, item.expires_at)
    from gw.web.app import create_app as mk

    with factory() as s:
        client = TestClient(mk(s.get_bind(), vault=lambda: vault))
    assert client.get(f"/quarantine/{token}").status_code == 404


# --- review round 1 -----------------------------------------------------------------------------------------
def test_when_uses_time_of_receipt_not_of_retry(factory, session, monkeypatch, vault):
    # the frame is built away from "now" (two hours ahead, one hour long): never contains the wall clock
    msk = timezone(timedelta(hours=3))
    start = (datetime.now(msk) + timedelta(hours=2)).replace(minute=0, second=0, microsecond=0)
    frame = f'{{start: "{start:%H}:00", end: "{(start + timedelta(hours=1)):%H}:00"}}'
    text = f"""
groups:
  - {{name: frame, kind: when, items: [{{type: timeframe, value: {frame}}}]}}
rules:
  - {{name: Frame, direction: in, priority: 10, when: [frame], actions: [{{type: block}}]}}
"""
    store.import_rules(session, text, "test", apply=True)
    sm = Sendmail(fail_on=1)
    rc, _ = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n", env(), sm=sm)
    assert rc == 75 and len(sm.calls) == 1  # received now (outside the frame): delivery tried, failed
    with factory() as s:  # say it was received inside the frame; the retry happens now (outside it)
        msg = s.scalars(select(Message)).one()
        msg.received_at = (start + timedelta(minutes=30)).astimezone(UTC)
        s.commit()
    rc, sm2 = run(factory, monkeypatch, vault, b"Subject: s\n\nx\n", env())
    assert rc == 0 and sm2.calls == []  # blocked by the night rule: the time of receipt counts


def test_one_file_for_two_recipients_and_delete_log(factory, starter, monkeypatch, vault):
    raw = b"Subject: q\n\nbody\n"
    run(factory, monkeypatch, vault, raw, env("a@example.local", "b@example.local"), score=6.0)
    with factory() as s:
        items = s.scalars(select(QuarantineItem).order_by(QuarantineItem.id)).all()
        assert len(items) == 2 and items[0].path == items[1].path
        qstore.delete(s, items[0].id, "admin")
        assert os.path.exists(items[1].path)  # b still holds the file
        qstore.delete(s, items[1].id, "admin")
        assert not os.path.exists(items[1].path)
        assert [a.action for a in s.scalars(select(ActionLog))] == ["delete", "delete"]


def test_link_post_shows_a_page_when_release_fails(factory, engine, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    with factory() as s:
        item = s.get(QuarantineItem, item_id)
        token = report.make_token(vault.key, item.id, item.expires_at)

    def broken(*a, **k):
        raise qstore.QuarantineError("sendmail exit 75")

    monkeypatch.setattr(qstore, "release", broken)
    resp = TestClient(create_app(engine, vault=lambda: vault)).post(f"/quarantine/{token}", data={"action": "release"})
    assert resp.status_code == 503 and "stays in the quarantine" in resp.text and "sendmail" not in resp.text
    with factory() as s:
        assert s.get(QuarantineItem, item_id).state == "held"


def test_page_escapes_subject_and_sender(factory, engine, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    with factory() as s:
        item = s.get(QuarantineItem, item_id)
        item.subject, item.sender = "<script>alert(1)</script>", "x\"><img src=x>@example.org"
        s.commit()
        token = report.make_token(vault.key, item.id, item.expires_at)
    page = TestClient(create_app(engine, vault=lambda: vault)).get(f"/quarantine/{token}").text
    assert "<script>" not in page and "<img" not in page and "&lt;script&gt;" in page


# --- review round 3 -----------------------------------------------------------------------------------------
def test_quarantine_dates_count_from_receipt(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    received = datetime.now(UTC) - timedelta(days=5)
    with factory() as s:
        item = s.get(QuarantineItem, item_id)
        gw_id = item.gw_id
        s.delete(item)
        s.get(Message, gw_id).received_at = received
        s.commit()
        qstore.put(s, vault, gw_id, b"Subject: q\n\nbody\n", [("u@example.local", "spam")], "a@example.org", "q", 6.0)
        item = s.scalars(select(QuarantineItem)).one()
        created = item.created_at.replace(tzinfo=UTC) if item.created_at.tzinfo is None else item.created_at
        assert abs((created - received).total_seconds()) < 1
        assert qstore.purge(s, datetime.now(UTC) + timedelta(days=3)) == 1  # 5 + 3 > 7 days after receipt


def test_report_shows_moscow_time(factory, starter, monkeypatch, vault):
    item_id, _ = held(factory, monkeypatch, vault)
    with factory() as s:
        item = s.get(QuarantineItem, item_id)
        item.created_at = datetime(2026, 12, 19, 22, 16)  # naive UTC, as SQLite returns it
        s.commit()
        body = report.compose("u@example.local", [s.get(QuarantineItem, item_id)], SettingsService(s), vault.key)
    assert b"20.12.2026 01:16" in body


def test_rules_test_cli_at(starter, monkeypatch, capsys, tmp_path):
    from argparse import Namespace

    from gw import cli_rules
    from gw.mail import checks as mchecks

    text = """
groups:
  - {name: night, kind: when, items: [{type: timeframe, value: {start: "01:00", end: "02:00"}}]}
rules:
  - {name: Night, direction: in, priority: 10, when: [night], actions: [{type: block}]}
"""
    store.import_rules(starter, text, "test", apply=True)

    class S:
        def __enter__(self):
            return starter

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(cli_rules, "_session", lambda cfg: S())
    monkeypatch.setattr(mchecks, "run_checks", lambda raw, d, ip, cc, sv=None: [Result("mime", "ok")])
    eml = tmp_path / "m.eml"
    eml.write_bytes(b"Subject: x\n\nhi\n")
    base = dict(file=str(eml), to=["u@example.local"], sender="", direction="in", client="")
    cli_rules.cmd_rules_test(None, Namespace(**base, at="2026-12-21T01:30+03:00"))
    cli_rules.cmd_rules_test(None, Namespace(**base, at="2026-12-21T03:30+03:00"))
    out = capsys.readouterr().out.splitlines()
    rows = [line for line in out if line.startswith("u@example.local")]
    assert rows[0].startswith("u@example.local: block") and rows[1].startswith("u@example.local: accept")
    with pytest.raises(ValueError, match="time zone"):
        cli_rules.cmd_rules_test(None, Namespace(**base, at="2026-12-21T01:30"))
