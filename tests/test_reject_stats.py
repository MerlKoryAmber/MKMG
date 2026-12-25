"""ADR-0024: the summary of refusals on receipt, their reasons, filters of the Tracking Center."""

from __future__ import annotations

import html
import json
import re
import subprocess
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select

from console_support import add_users, login, make_client
from gw.db.models import Message, Recipient
from gw.db.models_rejects import Reject
from gw.mail import policy, rejects, spf
from gw.settings import SettingsService
from gw.web import reject_stats, tracking_rejects
from test_dnsbl_two_tier import Journal, _entry

RCPT = "<u@example.local>: Recipient address rejected: "
PS = "Service unavailable; client [192.0.2.1] blocked using bl.example"


def add(session, reason="x", code="550 5.0.0", service="in", at=None, ip="192.0.2.1", dnsbl=None,
        sender="a@example.org", rcpt="u@example.local"):
    session.add(Reject(at=at or datetime.now(UTC), service=service, client_ip=ip, sender=sender, recipient=rcpt,
                       code=code, reason=reason, dnsbl=dnsbl))


def said(template: str) -> tuple[str, str]:
    """What Postfix logs for a policy reply: (reason, code)."""
    code, text = re.match(r"(\d{3} \S+) (.*)", template.format(rcpt="u@example.local", sender="a@example.org",
                                                               ip="192.0.2.1", domain="example.org")).groups()
    return RCPT + text, code


CASES = [
    ("dnsbl", (PS, "550 5.7.1", "postscreen", None, "192.0.2.1", "bl.example")),
    ("greeting", ("Protocol error", "550 5.5.1", "postscreen")),
    ("limit", ("too many connections", "421 4.7.0", "postscreen")),
    ("limit", ("Something for now", "450 4.9.9", "postscreen")),
    ("busy", ("all server ports busy", "421 4.3.2", "postscreen")),
    ("busy", (RCPT + "Insufficient system storage", "452 4.3.1")),
    ("sender_domain", ("<a@nx.example>: Sender address rejected: Domain nx.example does not accept mail (nullMX)", "550 5.7.27")),
    ("limit", ("Connection rate limit exceeded: 61 from x[192.0.2.1] for service smtpd", "421 4.7.0")),
    ("limit", ("Message delivery request rate limit exceeded: 6 from x[192.0.2.1] for service s", "450 4.7.1")),
    ("limit", said(policy.RATE_LIMITED)),
    ("sender_limit", said(policy.SENDER_DELAYED)),
    ("sender_limit", said(policy.SENDER_BLOCKED)),
    ("tls", said(policy.TLS_NEEDED)),
    ("spf", said(spf.FAIL)),
    ("unavailable", said(spf.TEMPERROR)),
    ("unavailable", said(policy.DB_DOWN)),
    ("unavailable", said(policy.LIST_STALE)),
    ("unavailable", (RCPT + "Policy service unavailable, try again later", "451 4.3.5")),
    ("no_mailbox", said(policy.NO_MAILBOX)),
    ("not_yet", said(policy.NOT_YET)),
    ("relay", said(policy.LOCAL)),
    ("relay", ("<x@example.net>: Relay access denied", "554 5.7.1")),
    ("access", ("<x[192.0.2.1]>: Client host rejected: Access denied", "554 5.7.1")),
    ("client_name", ("<x[192.0.2.1]>: Client host rejected: cannot find your hostname, [192.0.2.1]", "450 4.7.25")),
    ("helo", ("<x>: Helo command rejected: need fully-qualified hostname", "504 5.5.2")),
    ("sender_domain", ("<a@nx.example>: Sender address rejected: Domain not found", "450 4.1.8")),
    ("bad_address", (RCPT + "need fully-qualified address", "504 5.5.2")),
    ("size", ("Message size exceeds fixed limit", "552 5.3.4")),
    ("other", ("Something new", "550 5.9.9")),
]


@pytest.mark.parametrize(("kind", "row"), CASES, ids=[f"{i}-{k}" for i, (k, _r) in enumerate(CASES)])
def test_every_reply_has_its_reason(session, kind, row):
    add(session, *row)
    session.commit()
    assert session.scalars(select(reject_stats.kind)).all() == [kind]


def test_every_reason_is_covered_and_named():
    from gw.web.labels import reject_kind

    assert {k for k, _r in CASES} == set(reject_stats.KINDS)
    for lang in ("en", "ru"):
        assert len({reject_kind(k, lang) for k in reject_stats.KINDS} - set(reject_stats.KINDS)) == len(
            reject_stats.KINDS)


def test_limits_per_client_are_collected(session):
    """Postfix writes them without NOQUEUE; until now they never came to the Tracking Center."""
    j = Journal([
        _entry("warning: Connection concurrency limit exceeded: 51 from x.example[192.0.2.7] for service smtpd",
               "postfix/in/smtpd", "l1"),
        _entry("warning: Message delivery request rate limit exceeded: 9 from unknown[2001:db8::7] for service 26",
               "postfix/out/smtpd", "l2"),
        _entry("NOQUEUE: reject: CONNECT from [192.0.2.8]:4321: too many connections", "postfix/postscreen", "l3"),
        _entry("NOQUEUE: reject: CONNECT from [192.0.2.8]:4321: all server ports busy", "postfix/postscreen", "l4"),
        _entry("warning: queue file size limit exceeded: 5 from claude", "postfix/cleanup", "l5"),
    ])
    rep = rejects.collect(session, j, 30)
    assert (rep.added, rep.skipped) == (4, 1)
    got = session.execute(select(Reject.service, Reject.client_ip, Reject.code, reject_stats.kind)
                          .order_by(Reject.id)).all()
    assert [tuple(r) for r in got] == [
        ("in", "192.0.2.7", "421 4.7.0", "limit"), ("out", "2001:db8::7", "450 4.7.1", "limit"),
        ("postscreen", "192.0.2.8", "421 4.7.0", "limit"), ("postscreen", "192.0.2.8", "421 4.3.2", "busy")]
    grep = j.calls[0][j.calls[0].index("--grep") + 1]
    assert all(re.search(grep, e["MESSAGE"]) for e in j.entries[:4])


@pytest.mark.parametrize("line", [
    "warning: non-SMTP command from x[192.0.2.66]: GET NOQUEUE: reject: RCPT from x[203.0.113.8]: 550 5.7.1 z",
    "warning: non-SMTP command from x[192.0.2.66]: GET warning: Connection rate limit exceeded: 9 from "
    "x[203.0.113.8] for service smtpd",
])
def test_a_command_of_the_client_is_not_a_refusal(line):
    assert rejects.parse(_entry(line, "postfix/in/smtpd", "f1")) is None


def test_a_tail_in_a_quoted_address_gives_no_addresses():
    bad = '<"; from=<v@bank.example> to=<b"@e.net>'
    p = rejects.parse(_entry(f"NOQUEUE: reject: RCPT from x[192.0.2.66]: 554 5.7.1 {bad}: Relay access denied; "
                             f"from=<real@e.org> to={bad} proto=ESMTP helo=<h>", "postfix/in/smtpd", "f2"))
    assert (p.client_ip, p.sender, p.recipient, p.code) == ("192.0.2.66", "", "", "554 5.7.1")


def test_a_line_separator_in_an_address_loses_nothing(session):
    e = _entry("NOQUEUE: reject: RCPT from x[192.0.2.1]: 554 5.7.1 <a\u2028b@e.net>: Relay access denied; from=<a@b> "
               "to=<a\u2028b@e.net> proto=ESMTP helo=<h>", "postfix/in/smtpd", "s1")
    out = json.dumps(e, ensure_ascii=False) + "\nnot json\n"
    rep = rejects.collect(session, lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, out, ""), 30)
    assert (rep.added, rep.skipped) == (1, 1)


def test_a_flood_is_read_in_portions(session, monkeypatch):
    monkeypatch.setattr(rejects, "PORTION", 2)
    entries = [_entry(f"NOQUEUE: reject: CONNECT from [192.0.2.{i}]:1: too many connections", "postfix/postscreen",
                      f"c{i}") for i in range(5)]
    calls = []

    def journal(argv, **_kw):
        calls.append(argv)
        if len(calls) == 3 and argv[-1] == "c3" and not failed:
            failed.append(1)
            raise TimeoutError
        done = int(argv[-1][1:]) + 1 if "--after-cursor" in argv else 0
        part = entries[done:done + 2]
        return subprocess.CompletedProcess(argv, 0 if part else 1, "\n".join(map(json.dumps, part)), "")

    failed: list[int] = []
    with pytest.raises(TimeoutError):
        rejects.collect(session, journal, 30)
    session.rollback()
    assert rejects.collect(session, journal, 30).added == 1  # the first two portions were kept
    assert sorted(session.scalars(select(Reject.client_ip))) == [f"192.0.2.{i}" for i in range(5)]
    assert calls[0][calls[0].index("--lines") + 1] == "+2"


def test_summary_counts_and_period(session):
    now = datetime.now(UTC)
    for _ in range(3):
        add(session, *said(spf.FAIL), ip="192.0.2.5", sender="Bad@Example.org")
    add(session, *said(policy.NOT_YET), sender="bad@example.org")
    add(session, PS, "550 5.7.1", "postscreen", None, "192.0.2.9", "bl.example", sender="", rcpt="")
    add(session, *said(policy.RATE_LIMITED), "out")
    add(session, *said(spf.FAIL), "in", now - timedelta(days=3))
    session.commit()
    s = reject_stats.summary(session, now - timedelta(days=1), now + timedelta(minutes=1), "in")
    assert (s["final"], s["temporary"], s["clients"]) == (4, 1, 3)
    assert s["kinds"] == [("spf", 3), ("dnsbl", 1), ("not_yet", 1)]
    assert s["ips"][0] == ("192.0.2.5", 3) and s["lists"] == [("bl.example", 1)]
    assert s["senders"] == [("bad@example.org", 4)] and s["recipients"] == [("u@example.local", 4)]
    out = reject_stats.summary(session, now - timedelta(days=1), now + timedelta(minutes=1), "out")
    assert (out["final"], out["temporary"], out["kinds"]) == (0, 1, [("limit", 1)])
    empty = reject_stats.summary(session, now - timedelta(days=9), now - timedelta(days=8), "in")
    assert (empty["final"], empty["temporary"], empty["clients"], empty["kinds"]) == (0, 0, 0, [])


def test_days_are_those_of_the_console_time_zone(session):
    tz = ZoneInfo("Europe/Moscow")
    add(session, at=datetime(2026, 12, 20, 20, 59, tzinfo=UTC))  # 23:59 MSK
    add(session, at=datetime(2026, 12, 20, 21, 1, tzinfo=UTC), code="450 4.2.0")  # 00:01 MSK of the 21st
    add(session, at=datetime(2026, 12, 21, 12, 0, tzinfo=UTC))
    session.commit()
    days = reject_stats.daily(session, datetime(2026, 12, 19, 12, tzinfo=UTC), datetime(2026, 12, 22, 0, tzinfo=UTC),
                              "in", tz)
    assert [(d["day"].day, d["final"], d["temporary"], d["total"]) for d in days] == [
        (19, 0, 0, 0), (20, 1, 0, 1), (21, 1, 1, 2), (22, 0, 0, 0)]


def test_the_links_open_exactly_the_counted_refusals(engine, session, vault, tmp_path):
    for i in range(3):
        add(session, *said(spf.FAIL), ip="192.0.2.5", sender=f"claude-s{i}@example.org")
    add(session, *said(policy.NO_MAILBOX), ip="192.0.2.50", sender="claude-n@example.org", rcpt="none@example.local")
    add(session, *said(policy.RATE_LIMITED), "out", ip="192.0.2.5", sender="claude-o@example.local")
    for _ in range(250):  # more than the usual limit of the list
        add(session, *said(policy.NOT_YET), ip="2001:db8::", sender="a@example.org", rcpt="new@example.local")
    add(session, *said(policy.NOT_YET), ip="2001:db8::5", sender="ba@example.org", rcpt="renew@example.local")
    session.add(Message(gw_id="gw-claude-2", direction="in", port=25, client_ip="192.0.2.50",
                        env_from="claude-n@example.org",
                        recipients=[Recipient(address="none@example.local", status="delivered")]))
    session.commit()
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/stats/rejects").text
    links = re.findall(r'<a class="quiet" href="(/tracking\?[^"]+)">([^<]+)</a></span><span title="[^"]*">.*?</span></span>'
                       r"<span>(\d+)</span>", page)
    assert {label for _h, label, _n in links} >= {"No such mailbox", "192.0.2.5", "192.0.2.50",
                                                  "claude-n@example.org", "none@example.local"}
    for href, label, n in links:
        opened = client.get(html.unescape(href)).text
        assert opened.count("not accepted</span>") == int(n) == opened.count('class="row-link'), label
    assert ("a@example.org", "250") in {(label, n) for _h, label, n in links}
    assert "Only the newest 200 are shown" in client.get("/tracking").text
    assert "Only the newest" not in client.get("/tracking?limit=2000").text


def test_tracking_filters(engine, session, vault, tmp_path):
    now = datetime.now(UTC)
    add(session, *said(spf.FAIL), ip="192.0.2.5", sender="claude-spf@example.org")
    add(session, *said(policy.NO_MAILBOX), ip="192.0.2.50", sender="claude-box@example.org")
    session.add(Message(gw_id="gw-claude-1", direction="in", port=25, client_ip="192.0.2.5",
                        env_from="claude-ok@example.org", received_at=now,
                        recipients=[Recipient(address="u@example.local", status="delivered")]))
    session.commit()
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")

    def seen(query):
        page = client.get(f"/tracking?{query}").text.replace("<wbr>", "")
        return {n for n in ("spf", "box", "ok") if f"claude-{n}@example.org</td>" in page}

    assert seen("") == {"spf", "box", "ok"}
    assert seen("ip=192.0.2.5") == {"spf", "ok"}
    assert seen("ip=192.0.2.") == {"spf", "box", "ok"} and seen("ip=192.0.2.%25") == set()
    assert seen("reason=spf") == {"spf"} and seen("reason=spf&status=delivered") == set()
    assert seen("reason=nonsense&direction=nonsense") == {"spf", "box", "ok"}
    assert seen("direction=in") == {"spf", "box", "ok"} and seen("direction=out") == set()
    assert "SPF: the client may not send for this domain</div>" in client.get("/tracking").text


def test_a_role_without_tracking_gets_no_links(engine, session, vault, tmp_path, monkeypatch):
    from gw.web import auth

    add(session, *said(spf.FAIL))
    SettingsService(session).set("tracking.reject_days", 5, "test")
    session.commit()
    add_users(session)
    monkeypatch.setattr(auth.Principal, "can", lambda self, perm: perm != "view_tracking")
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    page = client.get("/stats/rejects?days=30").text
    assert "SPF: клиенту нельзя" in page and "/tracking?" not in page and "Отказы хранятся (дней): 5" in page
    assert len(re.findall(r'class="muted">\d\d\.\d\d</span>', page)) == 6  # no empty days older than what is kept
    assert "Отказы хранятся" not in client.get("/stats/rejects?days=1").text


def test_ip_prefix_only_with_a_separator():
    from sqlalchemy.dialects import postgresql

    def sql(ip):
        return str(tracking_rejects.by_ip(Reject.client_ip, ip).compile(dialect=postgresql.dialect()))

    assert "LIKE" in sql("10.0.0.") and "LIKE" in sql("2001:db8:") and "LIKE" not in sql("10.0.0.5")


def test_filters_without_a_field_come_by_link_and_can_be_taken_off(engine, session, vault, tmp_path):
    """Owner 22.12.2026: message ID, result, refusal reason and tag are not fields of the page."""
    add(session, *said(spf.FAIL), ip="192.0.2.5", sender="claude-spf@example.org")
    session.commit()
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/tracking").text
    for name in ("gw_id", "status", "reason", "tag"):
        assert f'name="{name}"' not in page, name
    for name in ("start", "end", "sender", "rcpt", "subject", "direction", "ip", "limit"):
        assert f'name="{name}"' in page, name
    assert "filter-on" not in page
    page = html.unescape(client.get("/tracking?reason=spf&sender=claude&tag=<b>x").text)
    assert '<input type="hidden" name="reason" value="spf">' in page  # a new search keeps it
    assert 'href="/tracking?sender=claude&tag=%3Cb%3Ex"' in page and 'href="/tracking?reason=spf&sender=claude"' in page
    raw = client.get("/tracking?tag=<b>x").text
    assert "<b>x" not in raw and "&lt;b&gt;x" in raw
