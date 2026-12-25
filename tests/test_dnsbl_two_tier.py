"""ADR-0020: DNSBL in two thresholds — the filter's own lookup, verdict, What object, model feature,
refusals on receipt from the Postfix journal into the Tracking Center."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from gw.db.models_rejects import JournalCursor, Reject
from gw.mail import checks, dnsbl, rejects
from gw.model import features
from gw.rules import objects
from gw.rules.facts import Facts, Verdict
from gw.settings import SettingError, SettingsService

SITES = "zen.spamhaus.org=127.0.0.[2..11]*3 bl.spamcop.net*2 list.dnswl.org=127.0.[0..255].[1..3]*-5"
IP = "192.0.2.10"


def fake_dns(table: dict[str, list[str] | Exception]):
    asked: list[str] = []

    def resolve(name: str, _timeout: float) -> list[str]:
        asked.append(name)
        for zone, answer in table.items():
            if name.endswith("." + zone):
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return []

    resolve.asked = asked  # type: ignore[attr-defined]
    return resolve


def test_parse_sites_keeps_codes_and_weights():
    s = dnsbl.parse_sites(SITES)
    assert [x.label for x in s] == ["zen.spamhaus.org*3", "bl.spamcop.net*2", "list.dnswl.org*-5"]
    assert s[0].codes[3] == frozenset(range(2, 12)) and s[1].codes is None


def test_query_names_ipv4_and_ipv6():
    assert dnsbl.query_name("192.0.2.10", "z.org") == "10.2.0.192.z.org"
    assert dnsbl.query_name("2001:db8::1", "z.org").startswith("1.0.0.0.") and dnsbl.query_name("bad", "z") is None


@pytest.mark.parametrize(("answers", "expected"), [
    (["127.0.0.2"], True),
    (["127.0.0.12"], False),  # outside the codes
    (["127.255.255.254"], None),  # the list refuses the resolver: not a listing
    (["10.0.0.5"], False),  # not 127/8
    ([], False),
])
def test_counts_respects_codes_and_refusal(answers, expected):
    zen = dnsbl.parse_sites(SITES)[0]
    assert dnsbl.counts(zen, answers) is expected


def test_lookup_sums_weights_and_names_the_lists():
    r = dnsbl.lookup(IP, dnsbl.parse_sites(SITES), 3,
                     1, fake_dns({"zen.spamhaus.org": ["127.0.0.2"], "bl.spamcop.net": ["127.0.0.2"]}))
    assert (r.source, r.result, r.score) == ("dnsbl", "listed", 5.0)
    assert dnsbl.zones_of(r.detail) == ["zen.spamhaus.org", "bl.spamcop.net"]


def test_allowlist_subtracts_and_clean_below_threshold():
    r = dnsbl.lookup(IP, dnsbl.parse_sites(SITES), 3, 1,
                     fake_dns({"zen.spamhaus.org": ["127.0.0.2"], "list.dnswl.org": ["127.0.10.2"]}))
    assert (r.result, r.score) == ("clean", -2.0)


def test_dns_failure_is_error_unless_the_answered_lists_already_reach_the_threshold():
    sites = dnsbl.parse_sites(SITES)
    err = dnsbl.lookup(IP, sites, 3, 1, fake_dns({"zen.spamhaus.org": OSError("timeout"),
                                                   "bl.spamcop.net": ["127.0.0.2"]}))
    assert err.result == "error" and "no answer: zen.spamhaus.org" in err.detail and err.score == 2.0
    refused = dnsbl.lookup(IP, sites, 3, 1, fake_dns({"zen.spamhaus.org": ["127.255.255.254"]}))
    assert refused.result == "error"
    hit = dnsbl.lookup(IP, sites, 2, 1, fake_dns({"zen.spamhaus.org": OSError("x"), "bl.spamcop.net": ["127.0.0.2"]}))
    assert hit.result == "listed"


def _cfg(mark=3, sites=SITES, skip=("10.0.0.0/8",)):
    return checks.CheckConfig(antivirus=False, spam=False, spam_max_bytes=1, timeout=1, spf=False,
                              spf_skip=skip, dnsbl_sites=tuple(dnsbl.parse_sites(sites)), dnsbl_mark=mark)


RAW = b"From: a@example.org\r\nTo: u@example.local\r\nSubject: claude-test\r\n\r\nhello\r\n"


def _bl(results):
    return next(r for r in results if r.source == "dnsbl")


def test_checks_switch_skip_and_direction():
    listed = fake_dns({"zen.spamhaus.org": ["127.0.0.2"]})
    sv = checks.Services(dns_resolve=listed)
    assert _bl(checks.run_checks(RAW, "in", IP, _cfg(mark=0), sv)).result == "not_checked"
    assert _bl(checks.run_checks(RAW, "in", IP, _cfg(sites=""), sv)).result == "not_checked"
    assert _bl(checks.run_checks(RAW, "in", "10.1.2.3", _cfg(), sv)).result == "skipped"
    assert _bl(checks.run_checks(RAW, "out", IP, _cfg(), sv)).result == "not_checked"
    assert not listed.asked  # nothing above asked the lists
    res = checks.run_checks(RAW, "in", IP, _cfg(), sv)
    assert _bl(res).result == "listed" and listed.asked
    head = dict(checks.headers(res, None))
    assert head["X-MKMG-DNSBL"] == "listed 3 zen.spamhaus.org*3"


def _facts(result="listed", score=5.0):
    return Facts(direction="in", sender="a@example.org", client_ip=IP,
                 verdicts={"dnsbl": Verdict(result, score, "zen.spamhaus.org*3 bl.spamcop.net*2")},
                 headers=(), attachments=())


def test_what_object_dnsbl_score():
    setting = {"dnsbl.mark_threshold": 3}.get
    by_number = objects.prepare("what", "dnsbl_score", {"min": 4}, setting)
    by_setting = objects.prepare("what", "dnsbl_score", {"setting": "dnsbl.mark_threshold"}, setting)
    assert objects.match_what(by_number, _facts()) and objects.match_what(by_setting, _facts())
    assert not objects.match_what(by_number, _facts(score=3.0))
    off = objects.prepare("what", "dnsbl_score", {"setting": "dnsbl.mark_threshold"}, {"dnsbl.mark_threshold": 0}.get)
    assert not objects.match_what(off, _facts(result="clean", score=0.0))  # threshold 0: never
    none = Facts(direction="in", sender="", client_ip=IP, verdicts={"dnsbl": Verdict("not_checked")},
                 headers=(), attachments=())
    assert not objects.match_what(by_number, none)
    with pytest.raises(objects.ObjectError):
        objects.prepare("what", "dnsbl_score", {"min": "x"}, setting)


def test_model_features_without_new_version():
    f = features.build([("dnsbl", "listed", 5.0, "zen.spamhaus.org*3 bl.spamcop.net*2; no answer: x.org")], 100, "in")
    assert f["dnsbl_score"] == 0.5 and f["dnsbl:listed"] == 1.0 and f["dnsbl:zen.spamhaus.org"] == 1.0
    assert "dnsbl:x.org" not in f and features.VERSION == 1
    assert "dnsbl_score" not in features.build([("dnsbl", "not_checked", None, None)], 100, "in")


def test_lower_threshold_not_above_the_refusal(session):
    svc = SettingsService(session)
    svc.set("dnsbl.threshold", 3, "test")
    assert svc.set_many({"dnsbl.mark_threshold": "4"}, "test")
    assert not svc.set_many({"dnsbl.mark_threshold": "2"}, "test")
    with pytest.raises(SettingError):
        svc.set("dnsbl.threshold", 1, "test")


def test_starter_rule_dnsbl_quarantines_only_when_switched_on(starter):
    from gw.rules import facts as F
    from rules_support import decide

    v = {"mime": Verdict("ok"), "antivirus": Verdict("clean"), "spam": Verdict("scored", 1.0),
         "dnsbl": Verdict("listed", 3.0, "bl.spamcop.net*3")}
    f = F.build(b"Subject: hi\n\nhello\n", "in", "a@example.org", IP, v)
    SettingsService(starter).set("dnsbl.threshold", 5, "test")
    assert decide(starter, f).final == "accept"  # lower threshold 0: the DNSBL rule never matches
    SettingsService(starter).set("dnsbl.mark_threshold", 3, "test")
    d = decide(starter, f)
    assert (d.final, d.kind, d.hits[-1].rule_name) == ("quarantine", "spam", "DNSBL")


# --- refusals on receipt ------------------------------------------------------------------------------------
PS = ("NOQUEUE: reject: RCPT from [192.0.2.10]:41234: 550 5.7.1 Service unavailable; client [192.0.2.10] "
      "blocked using zen.spamhaus.org; from=<a@example.org>, to=<u@example.local>, proto=ESMTP, helo=<x>")
SM = ("NOQUEUE: reject: RCPT from unknown[192.0.2.11]: 550 5.1.1 <nobody@example.local>: Recipient address "
      "rejected: no such mailbox; from=<b@example.org> to=<nobody@example.local> proto=ESMTP helo=<y>")
RATE = ("NOQUEUE: reject: RCPT from localhost[127.0.0.1]: 450 4.7.1 <x@example.org>: Recipient address rejected: "
        "Too many messages from example.local this minute, try again later; from=<s@example.local> "
        "to=<x@example.org> proto=ESMTP helo=<z>")


def _entry(msg: str, ident: str, cursor: str, at: datetime | None = None) -> dict:
    at = at or datetime.now(UTC)
    return {"MESSAGE": msg, "SYSLOG_IDENTIFIER": ident, "__CURSOR": cursor,
            "__REALTIME_TIMESTAMP": str(int(at.timestamp() * 1_000_000))}


def test_parse_postscreen_smtpd_and_other_lines():
    p = rejects.parse(_entry(PS, "postfix/postscreen", "c1"))
    assert (p.service, p.client_ip, p.code, p.sender, p.recipient, p.dnsbl) == (
        "postscreen", "192.0.2.10", "550 5.7.1", "a@example.org", "u@example.local", "zen.spamhaus.org")
    assert p.reason.startswith("Service unavailable; client")
    s = rejects.parse(_entry(SM, "postfix/in/smtpd", "c2"))
    assert (s.service, s.code, s.recipient, s.dnsbl) == ("in", "550 5.1.1", "nobody@example.local", None)
    assert rejects.parse(_entry(RATE, "postfix/out/smtpd", "c3")).service == "out"
    assert rejects.parse(_entry("connect from x[1.2.3.4]", "postfix/in/smtpd", "c4")) is None
    assert rejects.parse(_entry(PS, "claude-not-postfix", "c5")) is None
    assert rejects.parse({**_entry(PS, "postfix/postscreen", "c6"), "MESSAGE": list(PS.encode())}).dnsbl


class Journal:
    def __init__(self, entries, fail_cursor=False):
        self.entries, self.fail_cursor, self.calls = entries, fail_cursor, []

    def __call__(self, argv, **_kw):
        self.calls.append(argv)
        if "--after-cursor" in argv and self.fail_cursor:
            return subprocess.CompletedProcess(argv, 1, "", "Failed to seek to cursor")
        out = "\n".join(json.dumps(e) for e in self.entries)
        return subprocess.CompletedProcess(argv, 0 if self.entries else 1, out, "")


def test_collect_stores_rows_cursor_and_purges(session):
    old = datetime.now(UTC) - timedelta(days=40)
    session.add(Reject(at=old, service="in", client_ip="192.0.2.1", sender="", recipient="", code="550",
                       reason="claude-old"))
    session.commit()
    j = Journal([_entry(PS, "postfix/postscreen", "c1"), _entry("garbled NOQUEUE: reject", "postfix/x", "c2"),
                 _entry(SM, "postfix/in/smtpd", "c3")])
    rep = rejects.collect(session, j, 30)
    assert (rep.added, rep.skipped, rep.purged) == (2, 1, 1)
    assert "--since" in j.calls[0] and session.get(JournalCursor, rejects.CURSOR).cursor == "c3"
    j.entries = []
    assert rejects.collect(session, j, 30).added == 0  # journalctl exit 1: nothing new, not an error
    assert j.calls[-1][j.calls[-1].index("--after-cursor") + 1] == "c3"
    assert session.get(JournalCursor, rejects.CURSOR).cursor == "c3"


def test_collect_starts_again_when_the_cursor_is_gone(session):
    session.add(JournalCursor(name=rejects.CURSOR, cursor="gone", updated_at=datetime.now(UTC)))
    session.commit()
    j = Journal([_entry(SM, "postfix/in/smtpd", "c9")], fail_cursor=True)
    assert rejects.collect(session, j, 30).added == 1
    assert "--since" in j.calls[-1]


def test_collect_raises_on_a_broken_journal(session):
    def broken(argv, **_kw):
        return subprocess.CompletedProcess(argv, 2, "", "permission denied")

    with pytest.raises(RuntimeError):
        rejects.collect(session, broken, 30)


def test_tracking_center_shows_and_opens_refusals(engine, session, vault, tmp_path):
    from console_support import add_users, login, make_client

    now = datetime.now(UTC)
    session.add_all([
        Reject(at=now, service="postscreen", client_ip="192.0.2.10", sender="claude-bl@example.org",
               recipient="u@example.local", code="550 5.7.1", reason="Service unavailable", dnsbl="zen.spamhaus.org"),
        Reject(at=now, service="out", client_ip="127.0.0.1", sender="claude-rate@example.local",
               recipient="x@example.org", code="450 4.7.1", reason="Too many messages"),
    ])
    session.commit()
    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-helpdesk")
    page = client.get("/tracking").text.replace("<wbr>", "")
    assert "claude-bl@example.org" in page and "claude-rate@example.local" in page and "Refused on receipt" in page
    only = client.get("/tracking?status=tempfailed").text.replace("<wbr>", "")
    assert "claude-rate@example.local" in only and "claude-bl@example.org" not in only
    rid = session.scalars(select(Reject.id).where(Reject.dnsbl.is_not(None))).one()
    assert f'data-expand="/tracking/r{rid}/log"' in client.get("/tracking").text.replace("<wbr>", "")
    card = client.get(f"/tracking/r{rid}/log").text
    assert "zen.spamhaus.org" in card and "550 5.7.1" in card
    assert "claude-bl@example.org" not in client.get("/tracking?gw_id=claude-none").text.replace("<wbr>", "")
    login(client, "claude-admin", lang="ru")
    assert "Отказано при приёме" in client.get("/tracking").text.replace("<wbr>", "")


def test_filter_records_the_dnsbl_verdict(factory, session, monkeypatch):
    from gw.db.models import Verdict as V
    from gw.mail import filter as mfilter

    s = SettingsService(session)
    s.set("dnsbl.sites", "bl.spamcop.net*2", "test")
    s.set("dnsbl.mark_threshold", 1, "test")
    s.set("checks.antivirus", "off", "test")
    s.set("checks.spam", "off", "test")
    env = mfilter.Envelope("in", "CLAUDE1", IP, "a@example.org", ("u@example.local",))
    rc = mfilter.run(factory, env, RAW, sendmail="/bin/true", emit=lambda _t: None,
                     services=checks.Services(dns_resolve=fake_dns({"bl.spamcop.net": ["127.0.0.2"]})))
    assert rc in (0, 75)
    with factory() as x:
        v = x.scalars(select(V).where(V.source == "dnsbl")).one()
    assert (v.result, v.score) == ("listed", 2.0)


# --- reviewer findings (ADR-0020 review) --------------------------------------------------------------------
def test_forged_tail_inside_an_address_is_not_taken():
    forged = ('NOQUEUE: reject: RCPT from host[192.0.2.12]: 550 5.1.1 <"x; from=<evil@x>, to=<boss@corp>"@d>: '
              'Recipient address rejected: no such mailbox; from=<a@b> to=<"x; from=<evil@x>, to=<boss@corp>"@d> '
              'proto=ESMTP helo=<h>')
    p = rejects.parse(_entry(forged, "postfix/in/smtpd", "f1"))
    assert p is not None and p.sender != "evil@x" and p.recipient != "boss@corp" and p.code == "550 5.1.1"


def test_list_named_only_by_postscreen_own_reply():
    fake = ("NOQUEUE: reject: RCPT from host[192.0.2.13]: 550 5.1.1 <blocked using evil.example>: Recipient address "
            "rejected: no; from=<a@b> to=<c@d> proto=ESMTP helo=<h>")
    assert rejects.parse(_entry(fake, "postfix/in/smtpd", "f2")).dnsbl is None


def test_refusal_at_mail_from_keeps_the_sender():
    line = ("NOQUEUE: reject: MAIL from host[192.0.2.14]: 450 4.1.8 <a@nx.example>: Sender address rejected: "
            "Domain not found; from=<a@nx.example> proto=ESMTP helo=<h>")
    p = rejects.parse(_entry(line, "postfix/in/smtpd", "f3"))
    assert (p.sender, p.recipient, p.reason) == ("a@nx.example", "", "<a@nx.example>: Sender address rejected: "
                                                  "Domain not found")


@pytest.mark.parametrize("err", ["No journal files were opened due to insufficient permissions.", "bad option"])
def test_collect_fails_loudly_when_the_journal_cannot_be_read(session, err):
    def denied(argv, **_kw):
        return subprocess.CompletedProcess(argv, 1, "", err)

    with pytest.raises(RuntimeError):
        rejects.collect(session, denied, 30)


def test_tracking_ignores_an_absurd_refusal_id(engine, session, vault, tmp_path):
    from console_support import add_users, login, make_client

    add_users(session)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    assert client.get("/tracking/r99999999999999999999/log").status_code == 404


def test_dnsbl_time_limit_is_its_own_setting(session):
    s = SettingsService(session)
    assert checks.CheckConfig.load(session).dnsbl_timeout == 10.0
    s.set("dnsbl.timeout_seconds", 3, "test")
    assert checks.CheckConfig.load(session).dnsbl_timeout == 3.0
