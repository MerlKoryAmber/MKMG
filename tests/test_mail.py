"""Stage 1b: filter, AD lookup, policy decisions, settings validators, Postfix rendering."""

from __future__ import annotations

import re
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from gw.db.models import Message
from gw.gwid import is_gw_id
from gw.mail import ad, postfix
from gw.mail import filter as mfilter
from gw.mail.policy import DB_DOWN, DUNNO, LIST_STALE, NO_MAILBOX, NOT_YET, Policy
from gw.rules import store
from gw.settings import SettingError, SettingsService
from gw.settings.registry import get_def


@pytest.fixture(autouse=True)
def fake_scanners(monkeypatch):
    """Unit tests never talk to clamd/spamd; stage 2 tests replace these explicitly."""
    from gw.mail import scanners

    monkeypatch.setattr(scanners, "clamav", lambda raw, timeout: scanners.Result("antivirus", "clean"))
    monkeypatch.setattr(scanners, "spamassassin",
                        lambda raw, timeout, max_size: scanners.Result("spam", "scored", 0.5, "ALL_TRUSTED"))


RAW = b"Subject: hi\nX-MKMG-ID: forged\n  continued\nFrom: a@example.org\n\nbody X-MKMG-ID: stays\n"


@pytest.fixture()
def factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


def env(**kw):
    base = dict(direction="in", queue_id="ABC123DEF", client_ip="192.0.2.7", sender="a@example.org",
                recipients=("u@example.local",))
    base.update(kw)
    return mfilter.Envelope(**base)


# --- filter ----------------------------------------------------------------------------------------
def test_add_header_replaces_forged_and_keeps_body():
    out = mfilter.add_header(RAW, "gw-x")
    head, body = out.split(b"\n\n", 1)
    assert head.startswith(b"X-MKMG-ID: gw-x\n")
    assert b"forged" not in head and b"continued" not in head
    assert b"Subject: hi" in head and body == b"body X-MKMG-ID: stays\n"


def test_filter_records_and_reinjects(factory, tmp_path):
    sent = {}
    with factory() as s:
        SettingsService(s).set("mail.port_in", 2025, "test")

    def fake_sendmail(cmd, input, **_):  # noqa: A002 — mirrors subprocess.run
        sent["cmd"], sent["raw"] = cmd, input
        return type("R", (), {"returncode": 0, "stderr": b""})()

    logs = []
    mp = pytest.MonkeyPatch()
    mp.setattr(mfilter.subprocess, "run", fake_sendmail)
    try:
        rc = mfilter.run(factory, env(), RAW, emit=logs.append)
    finally:
        mp.undo()
    assert rc == mfilter.EX_OK
    with factory() as s:
        msg = s.scalars(select(Message)).one()
        assert is_gw_id(msg.gw_id) and msg.direction == "in" and msg.port == 2025
        assert msg.outcome == "delivered" and [r.status for r in msg.recipients] == ["delivered"]
    assert sent["cmd"][:5] == ["/usr/sbin/sendmail", "-G", "-i", "-f", "a@example.org"]
    assert sent["cmd"][-2:] == ["--", "u@example.local"]
    assert sent["raw"].startswith(f"X-MKMG-ID: {msg.gw_id}\n".encode())
    assert "result=delivered" in logs[0] and msg.gw_id in logs[0]


def test_filter_defers_when_sendmail_fails_and_reuses_gw_id(factory):
    mp = pytest.MonkeyPatch()
    mp.setattr(mfilter.subprocess, "run",
               lambda *a, **k: type("R", (), {"returncode": 75, "stderr": b"queue full"})())
    try:
        assert mfilter.run(factory, env(), RAW, emit=lambda _: None) == mfilter.EX_TEMPFAIL
        assert mfilter.run(factory, env(), RAW, emit=lambda _: None) == mfilter.EX_TEMPFAIL
    finally:
        mp.undo()
    with factory() as s:
        rows = s.scalars(select(Message)).all()
    assert len(rows) == 1 and rows[0].outcome == "deferred"  # the retry kept the same gw_id


def test_filter_defers_when_database_is_down(tmp_path):
    dead = create_engine(f"sqlite:///{tmp_path / 'missing' / 'x.db'}")  # directory does not exist
    logs = []
    rc = mfilter.run(sessionmaker(bind=dead), env(), RAW, emit=logs.append)
    assert rc == mfilter.EX_TEMPFAIL and "result=defer" in logs[0]


def test_filter_defers_on_bad_invocation(factory):
    assert mfilter.run(factory, env(direction="x"), RAW, emit=lambda _: None) == mfilter.EX_TEMPFAIL
    assert mfilter.run(factory, env(recipients=()), RAW, emit=lambda _: None) == mfilter.EX_TEMPFAIL


# --- AD list download ------------------------------------------------------------------------------
CFG = ad.AdConfig(servers=("dc1.example.local",), security="ldaps", base_dn="DC=example,DC=local",
                  bind_user="svc@example.local", password="x", sync_filter="(mail=*)", timeout=5)
DOMAINS = frozenset({"example.local"})
T0 = datetime(2026, 12, 19, 10, 0, tzinfo=UTC)


def test_addresses_of_takes_smtp_proxies_and_our_domains_only():
    entry = {"mail": ["Boss@Example.local"], "userPrincipalName": ["boss@corp.internal"],
             "proxyAddresses": ["SMTP:boss@example.local", "smtp:alias@example.local", "X500:/o=x", "sip:b@example.local"]}
    assert ad.addresses_of(entry, DOMAINS) == {"boss@example.local", "alias@example.local"}


def test_sync_replaces_list_and_refuses_bad_downloads(session):
    ok, _ = ad.sync(session, CFG, DOMAINS, 50, fetch=lambda _c: [{"mail": [f"u{i}@example.local"]} for i in range(10)], now=T0)
    assert ok and ad.count(session) == 10
    ok, msg = ad.sync(session, CFG, DOMAINS, 50, fetch=lambda _c: [], now=T0)
    assert not ok and "no addresses" in msg and ad.count(session) == 10
    ok, msg = ad.sync(session, CFG, DOMAINS, 50, fetch=lambda _c: [{"mail": ["u1@example.local"]}], now=T0)
    assert not ok and "fell from 10 to 1" in msg and ad.count(session) == 10

    def down(_c):
        raise ad.AdError("LDAPSocketOpenError: unreachable")

    ok, msg = ad.sync(session, CFG, DOMAINS, 50, fetch=down, now=T0)
    assert not ok and ad.count(session) == 10 and "unreachable" in ad.state(session).last_error
    ok, _ = ad.sync(session, CFG, DOMAINS, 50, fetch=lambda _c: [{"mail": [f"u{i}@example.local"]} for i in range(8)], now=T0)
    assert ok and ad.count(session) == 8 and ad.state(session).last_error is None


def test_sync_without_configuration_keeps_list(session):
    incomplete = ad.AdConfig((), "ldaps", "", "", "", "(mail=*)", 5)
    ok, msg = ad.sync(session, incomplete, DOMAINS, 50, fetch=lambda _c: [{"mail": ["a@example.local"]}])
    assert not ok and "not configured" in msg and ad.count(session) == 0


# --- policy -------------------------------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def _policy(factory, tmp_path, mailboxes=("in@example.local",), secret="pw"):
    (tmp_path / "secret").write_text(secret + "\n")
    with factory() as s:
        svc = SettingsService(s)
        for k, val in {"mail.relay_domains": "example.local", "ad.servers": "dc1.example.local",
                       "ad.base_dn": "DC=example,DC=local", "ad.bind_user": "svc@example.local"}.items():
            svc.set(k, val, "test")
        store.import_rules(s, "groups: [{name: u, kind: who, items: [{type: ad_unknown, value: null}]}]\n"
                              "rules: [{name: U, direction: in, priority: 9, to: [u], actions: [{type: block}]}]",
                           "test", apply=True)
    clock = Clock()
    box = {"list": list(mailboxes)}
    p = Policy(factory, str(tmp_path / "secret"), fetch=lambda _c: [{"mail": box["list"]}], now=clock)
    return p, clock, box


def rcpt(addr, port="25"):
    return {"protocol_state": "RCPT", "recipient": addr, "server_port": port}


def test_policy_before_first_download_accepts(factory, tmp_path):
    p, _, _ = _policy(factory, tmp_path)
    assert p.decide(rcpt("in@example.local")) == DUNNO  # ADR-0043: no list, nobody is refused


def test_policy_550_only_after_a_later_download(factory, tmp_path):
    p, clock, box = _policy(factory, tmp_path)
    assert p.sync_once()[0]
    assert p.decide(rcpt("IN@example.local")) == DUNNO
    assert p.decide(rcpt("in@example.local.")) == DUNNO  # the same mailbox
    clock.t += timedelta(minutes=1)
    assert p.decide(rcpt("no@example.local")) == NOT_YET.format(rcpt="no@example.local")  # first time: 450
    assert p.decide(rcpt("no@example.local")).startswith("450 ")  # same list: still 450
    clock.t += timedelta(minutes=15)
    assert p.sync_once()[0]
    assert p.decide(rcpt("no@example.local")) == NO_MAILBOX.format(rcpt="no@example.local")


def test_policy_new_mailbox_gets_450_then_accepted(factory, tmp_path):
    p, clock, box = _policy(factory, tmp_path)
    p.sync_once()
    clock.t += timedelta(minutes=1)
    assert p.decide(rcpt("new@example.local")).startswith("450 ")
    box["list"] = ["in@example.local", "new@example.local"]
    clock.t += timedelta(minutes=15)
    p.sync_once()
    assert p.decide(rcpt("new@example.local")) == DUNNO


def test_policy_ad_down_keeps_serving_previous_list(factory, tmp_path):
    p, clock, box = _policy(factory, tmp_path, mailboxes=("in@example.local", "b@example.local"))
    p.sync_once()
    p.fetch = lambda _c: (_ for _ in ()).throw(ad.AdError("down"))
    clock.t += timedelta(hours=2)
    assert not p.sync_once()[0]
    assert p.decide(rcpt("in@example.local")) == DUNNO
    clock.t += timedelta(hours=23)  # last good list now older than ad.max_list_age_hours (24)
    assert p.decide(rcpt("in@example.local")) == DUNNO  # known addresses still accepted
    assert p.decide(rcpt("zz@example.local")) == LIST_STALE.format(rcpt="zz@example.local")


def test_policy_foreign_domain_and_outbound_port_skip_check(factory, tmp_path):
    p, _, _ = _policy(factory, tmp_path)
    assert p.decide(rcpt("x@other.org")) == DUNNO
    for local in ("postmaster", "root@localhost", "root@LOCALHOST.", "root@[10.0.0.5]", "root%localhost", "root@"):
        assert p.decide(rcpt(local)).startswith("550 5.7.1"), local
        assert p.decide(rcpt(local, port="26")) == DUNNO  # the hosts inside may write to it
    assert p.decide(rcpt("someone@example.local", port="26")) == DUNNO
    assert p.decide({"protocol_state": "DATA"}) == DUNNO


def test_policy_database_down_is_450_on_both_ports(tmp_path):
    dead = sessionmaker(bind=create_engine(f"sqlite:///{tmp_path / 'missing' / 'x.db'}"))
    p = Policy(dead, str(tmp_path / "none"))
    assert p.decide(rcpt("a@example.local")) == DB_DOWN
    assert p.decide(rcpt("a@example.local", port="26")) == DB_DOWN
    assert DB_DOWN.startswith("450 ") and not p.sync_once()[0]

# --- validators ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(("key", "good", "bad"), [
    ("mail.relay_domains", "example.local, sub.example.local", "example.local bad_domain"),
    ("mail.trusted_networks", "10.0.0.0/8 192.0.2.5", "10.0.0.0/8 nonsense"),
    ("mail.inbound_next_hop", "[10.0.0.5]:25", "10.0.0.5:25"),
    ("mail.inbound_next_hop", "", "[10.0.0.5]:99999"),
    ("dnsbl.sites", "bl.example.org*2 list.example.net=127.0.0.2", "bl.example.org;reject"),
    ("ad.servers", "dc1.example.local dc2.example.local:636", "dc1 example:abc"),
    ("ad.base_dn", "DC=example,DC=local", "example.local"),
    ("ad.sync_filter", "(|(mail=*)(userPrincipalName=*))", "(mail=*"),
    ("mail.hostname", "mx.example.local", "mx"),
])
def test_validators(key, good, bad):
    d = get_def(key)
    assert d.coerce(good) == good.strip()
    with pytest.raises(SettingError):
        d.coerce(bad)


# --- Postfix rendering --------------------------------------------------------------------------------
def _ms(**kw):
    base = dict(hostname="mx.example.local", relay_domains=("example.local",), trusted_networks=("10.0.0.0/8",),
                inbound_next_hop="", outbound_next_hop="", message_size_limit_mb=10, conn_count_limit=50,
                conn_rate_limit=60, message_rate_limit=0, dnsbl_sites=(), dnsbl_threshold=1)
    base.update(kw)
    return postfix.MailSettings(**base)


def _params(text):
    return dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line and not line.startswith("#"))


def test_render_without_next_hops_parks_mail_in_queue():
    p = _params(postfix.render_main(_ms(), "mx.example.local"))
    assert p["defer_transports"] == "relay smtp"
    assert p["relay_transport"] == "relay" and p["default_transport"] == "smtp"
    assert p["message_size_limit"] == str(10 * 1024 * 1024)
    assert "check_policy_service { inet:127.0.0.1:10040," in p["mkmg_in_recipient_restrictions"]
    assert "permit_mynetworks" not in p["mkmg_in_recipient_restrictions"]  # port 25 is never an open relay


def test_render_with_next_hops_and_dnsbl():
    p = _params(postfix.render_main(
        _ms(inbound_next_hop="[10.0.0.5]:25", outbound_next_hop="[10.0.0.6]", dnsbl_sites=("a.example", "b*2")),
        "mx.example.local"))
    assert p["defer_transports"] == ""
    assert p["relay_transport"] == "relay:[10.0.0.5]:25" and p["default_transport"] == "smtp:[10.0.0.6]"
    assert p["postscreen_dnsbl_sites"] == "a.example, b*2"


def test_master_has_both_ports_and_filters():
    files = postfix.render(_ms(), "mx.example.local")
    master = files["master.cf"]
    assert "\n25        inet" in master and "\n26        inet" in master
    assert "content_filter=mkmg-in:filter" in master and "content_filter=mkmg-out:filter" in master
    assert "--direction in" in master and "--direction out" in master
    assert "${recipient}" in master and "${queue_id}" in master
    assert "-o cleanup_service_name=mkmg-reinject" in master and "mkmg-reinject unix" in master
    assert files[postfix.HEADER_CHECKS].index("/^X-MKMG-Hold:/ HOLD") >= 0
    assert _params(files["main.cf"])["header_checks"] == ""  # mail from outside: no header actions


def test_resolve_hostname_requires_fqdn():
    assert postfix.resolve_hostname("mx.example.local") == "mx.example.local"
    with pytest.raises(ValueError):
        postfix.resolve_hostname("mx")


def test_apply_restores_backup_when_check_fails(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "main.cf").write_text("old main\n")

    def run(cmd, **_):
        assert cmd[0] != "postalias"  # rejected files: nothing else is touched
        return type("R", (), {"returncode": 1 if cmd[:2] == ["postfix", "check"] else 0, "stderr": "bad"})()

    ok, text = postfix.apply({"main.cf": "new\n", "master.cf": "m\n", postfix.HEADER_CHECKS: "h\n"},
                             etc, tmp_path / "bk", run=run)
    assert not ok and "restored" in text
    assert (etc / "main.cf").read_text() == "old main\n"
    assert not (etc / postfix.HEADER_CHECKS).exists()


# --- round 1 review fixes and the other gateway options ---------------------------------------------------------
def test_add_header_crlf_keeps_body():
    raw = b"Subject: a\r\nX-MKMG-ID: forged\r\n\r\nX-MKMG-ID: body line\r\n"
    out = mfilter.add_header(raw, "gw-y")
    assert out == b"X-MKMG-ID: gw-y\nSubject: a\r\n\r\nX-MKMG-ID: body line\r\n"


def test_filter_null_sender_and_two_recipients(factory):
    sent = {}

    def fake(cmd, input, **_):  # noqa: A002
        sent["cmd"] = cmd
        return type("R", (), {"returncode": 0, "stderr": b""})()

    mp = pytest.MonkeyPatch()
    mp.setattr(mfilter.subprocess, "run", fake)
    try:
        rc = mfilter.run(factory, env(sender="", recipients=("a@example.local", "b@example.local")), RAW,
                         emit=lambda _: None)
    finally:
        mp.undo()
    assert rc == mfilter.EX_OK
    assert sent["cmd"][3:] == ["-f", "", "--", "a@example.local", "b@example.local"]
    with factory() as s:
        assert sorted(r.address for r in s.scalars(select(Message)).one().recipients) == [
            "a@example.local", "b@example.local"]


def test_filter_does_not_reuse_gw_id_of_a_finished_message(factory):
    mp = pytest.MonkeyPatch()
    mp.setattr(mfilter.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0, "stderr": b""})())
    try:
        mfilter.run(factory, env(), RAW, emit=lambda _: None)
        mfilter.run(factory, env(), RAW, emit=lambda _: None)  # same queue id reused by Postfix later
    finally:
        mp.undo()
    with factory() as s:
        assert len(s.scalars(select(Message)).all()) == 2


def test_cli_parses_null_sender():
    from gw.cli import build_parser

    a = build_parser().parse_args(["filter", "--direction", "in", "--queue-id", "Q1", "-f", "", "--",
                                   "a@example.local", "b@example.local"])
    assert a.sender == "" and a.recipients == ["a@example.local", "b@example.local"]


@pytest.mark.parametrize("key", ["mail.relay_domains", "ad.base_dn", "ad.sync_filter", "smtp.banner"])
def test_line_breaks_refused_in_string_settings(key):
    with pytest.raises(SettingError, match="line breaks"):
        get_def(key).coerce("(a=b)\n(c=d)" if key == "ad.sync_filter" else "DC=a,DC=b\nx")


def test_render_session_options():
    ms = _ms(helo_checks=True, reject_unknown_client=True, reject_unknown_sender_domain=True, smtputf8=False,
             max_processes_in=20, max_processes_out=7, tls_received_header=True, tls_log=True, delay_warning_hours=0,
             queue_lifetime_days=3, dnsbl_skip_networks=("192.0.2.0/24",), banner="ESMTP MK")
    files = postfix.render(ms, "mx.example.local")
    p = _params(files["main.cf"])
    assert p["smtpd_banner"] == "$myhostname ESMTP MK" and p["smtp_helo_name"] == "$myhostname"
    assert "reject_non_fqdn_helo_hostname" in p["smtpd_helo_restrictions"]
    assert "reject_unknown_client_hostname" in p["smtpd_client_restrictions"]
    assert p["smtpd_sender_restrictions"] == "permit_mynetworks, reject_unknown_sender_domain"
    assert p["smtpd_helo_required"] == "yes" and p["smtpd_tls_loglevel"] == p["smtp_tls_loglevel"] == "1"
    assert p["smtputf8_enable"] == "no" and p["delay_warning_time"] == "0h"
    assert p["maximal_queue_lifetime"] == p["bounce_queue_lifetime"] == "3d"
    assert p["postscreen_access_list"].endswith(postfix.DNSBL_SKIP)
    assert files[postfix.DNSBL_SKIP].splitlines()[-1] == "192.0.2.0/24 permit"
    assert "-       20       smtpd" in files["master.cf"] and "-       7       smtpd" in files["master.cf"]
    off = _params(postfix.render_main(_ms(), "mx.example.local"))
    assert off["smtpd_helo_restrictions"] == "" and off["smtpd_client_restrictions"] == ""
    assert off["smtpd_sender_restrictions"] == "" and off["smtpd_tls_loglevel"] == off["smtp_tls_loglevel"] == "0"
    assert off["smtpd_helo_required"] == "no"


def test_only_table_types_that_el10_has():
    for body in postfix.render(_ms(), "mx.example.local").values():
        assert not re.search(r"\b(hash|btree|dbm):", body)
    main = _params(postfix.render_main(_ms(), "mx.example.local"))
    assert main["postscreen_cache_map"].startswith("lmdb:") and main["address_verify_map"].startswith("lmdb:")
    assert main["alias_maps"] == main["alias_database"] == "lmdb:/etc/aliases"
    assert main["default_database_type"] == "lmdb"
    assert "relay_domains" not in main["parent_domain_matches_subdomains"]
    assert int(main["mailbox_size_limit"]) > int(main["message_size_limit"])  # else local(8) is fatal


@pytest.mark.parametrize("rc", [0, 1])
def test_apply_builds_the_aliases_and_goes_on_without_them(tmp_path, rc):
    etc = tmp_path / "etc"
    etc.mkdir()
    calls = []

    def run(cmd, **_):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, rc if cmd[0] == "postalias" else 0, "", "claude broken")

    ok, text = postfix.apply({"main.cf": "new\n"}, etc, tmp_path / "b", run=run)
    names = [c[0] if c[0] != "systemctl" else c[1] for c in calls]
    assert ok and names.index("postalias") < names.index("reload")  # reload: the services open it then
    assert ("NOT read: claude broken" in text) is bool(rc)


def test_bare_postmaster_becomes_an_address_the_policy_refuses():
    files = postfix.render(_ms(), "mx.example.local")
    port25, port26 = files["master.cf"].split("\n26 ")[0], files["master.cf"].split("\n26 ")[1]
    assert f"smtpd_command_filter=regexp:/etc/postfix/{postfix.COMMANDS_IN}" in port25
    assert "smtpd_command_filter" not in port26 and postfix.COMMANDS_IN in postfix.FILES
    pattern, new = re.fullmatch(r"/(.*)/ (.*)", files[postfix.COMMANDS_IN].splitlines()[1]).groups()
    rx = re.compile(pattern.replace("[[:space:]]", r"\s"), re.I)
    for cmd in ("RCPT TO:<postmaster>", "rcpt to: <PostMaster>", 'RCPT TO:<"postmaster">', "RCPT TO:postmaster",
                "RCPT TO:<@a.example:postmaster>", "RCPT TO:<postmaster> NOTIFY=NEVER"):
        assert rx.search(cmd), cmd
    for cmd in ("RCPT TO:<postmaster@example.local>", "RCPT TO:<postmaster2>", "MAIL FROM:<postmaster>",
                "RCPT TO:<in@example.local>", "RCPT TO:<@a.example:postmaster@example.local>"):
        assert not rx.search(cmd), cmd
    assert new == "RCPT TO:<postmaster@[127.0.0.1]>"


def test_apply_restores_when_reload_fails(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "main.cf").write_text("old\n")

    def run(cmd, **_):
        rc = 1 if cmd[:2] == ["systemctl", "reload"] else 0
        return type("R", (), {"returncode": rc, "stderr": "reload failed"})()

    ok, text = postfix.apply({"main.cf": "new\n", "master.cf": "m\n", postfix.HEADER_CHECKS: "h\n"},
                             etc, tmp_path / "bk", run=run)
    assert not ok and "reload failed" in text and (etc / "main.cf").read_text() == "old\n"


def test_policy_spf_after_recipient_check(factory, tmp_path):
    from gw.mail.spf import SpfChecker

    p, _, _ = _policy(factory, tmp_path)
    p.spf = SpfChecker(check=lambda ip, s, h, t: ("fail", "not allowed"))
    p.sync_once()
    a = {**rcpt("in@example.local"), "instance": "t1", "client_address": "192.0.2.9", "sender": "x@example.com"}
    assert p.decide(a).startswith("550 5.7.23")
    a2 = {**rcpt("no@example.local"), "instance": "t2", "client_address": "192.0.2.9", "sender": "x@example.com"}
    assert p.decide(a2).startswith("450 4.2.0")  # recipient decision first, SPF not reached
    trusted = {**rcpt("in@example.local"), "instance": "t3", "client_address": "127.0.0.1", "sender": "x@example.com"}
    assert p.decide(trusted) == DUNNO


def test_policy_passes_check_timeout_to_spf(factory, tmp_path):
    from gw.mail.spf import SpfChecker

    p, _, _ = _policy(factory, tmp_path)
    with factory() as s:
        SettingsService(s).set("check.timeout_seconds", "13", "test")
    p.refresh(force=True)
    seen = {}
    p.spf = SpfChecker(check=lambda ip, s, h, t: seen.update(t=t) or ("pass", ""))
    p.sync_once()
    p.decide({**rcpt("in@example.local"), "instance": "t9", "client_address": "192.0.2.9", "sender": "x@example.com"})
    assert seen["t"] == 13.0


def test_greeting_and_helo_names_per_port_and_direction():
    from dataclasses import replace

    from gw.mail import postfix

    base = postfix.MailSettings(
        hostname="", relay_domains=("example.local",), trusted_networks=("10.0.0.0/8",),
        inbound_next_hop="[10.0.0.5]:25", outbound_next_hop="", message_size_limit_mb=10,
        conn_count_limit=50, conn_rate_limit=100, message_rate_limit=100, dnsbl_sites=(), dnsbl_threshold=1)
    files = postfix.render(base, "gw.example.local")
    assert "smtpd_banner = $myhostname ESMTP\n" in files["main.cf"]
    assert "smtp_helo_name = $myhostname\n" in files["main.cf"]
    assert "-o { smtpd_banner = $myhostname ESMTP }" in files["master.cf"]
    assert "-o smtp_helo_name=$myhostname" in files["master.cf"]
    ms = replace(base, greeting_name_in="mx.example.local", banner="ESMTP ready",
                 greeting_name_out="gw.example.local", banner_out="ESMTP inside",
                 helo_name_in="gw-in.example.local", helo_name_out="mx.example.local")
    files = postfix.render(ms, "gw.example.local")
    assert "smtpd_banner = mx.example.local ESMTP ready\n" in files["main.cf"]
    assert "smtp_helo_name = mx.example.local\n" in files["main.cf"]
    assert "-o { smtpd_banner = gw.example.local ESMTP inside }" in files["master.cf"]
    relay = files["master.cf"].split("relay     unix")[1].split("showq")[0]
    assert "-o smtp_helo_name=gw-in.example.local" in relay
