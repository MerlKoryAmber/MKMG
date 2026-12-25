"""TLS per domain, senders without checks on receipt, the limit for one sender (ADR-0044, 0045, 0046)."""

from __future__ import annotations

import re
import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from gw import admin_mail
from gw.db.models import Audit
from gw.db.models_senders import SenderBlock
from gw.mail import policy, postfix, sender_limit
from gw.mail.spf import SpfChecker
from gw.settings import SettingsService
from gw.settings import validators as v
from gw.web import setting_forms as sf

BOX = "claude-u@example.local"


def put(session, **values):
    for key, value in values.items():
        SettingsService(session).set(key.replace("__", "."), value, "test")


def files(session) -> dict[str, str]:
    return postfix.render(postfix.MailSettings.from_service(SettingsService(session)), "gw.example.local")


def table(session) -> list[str]:
    return [x for x in files(session)[postfix.TRANSPORT].splitlines() if not x.startswith("#")]


# --- TLS ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("value", "ok"), [
    ("a.example=encrypt/none b.example=verify/encrypt", True), ("a.example=none/encrypt", True), ("", True),
    ("a.example=none/none", False), ("a.example", False), ("a.example=may/none", False),
    ("a.example=encrypt/verify", False), ("a_b=encrypt/none", False),
    ("a.example=encrypt/none A.example=verify/none", False)])
def test_tls_domains_are_checked(value, ok):
    assert (v.tls_domains(value) is None) is ok


def test_mail_goes_the_same_way_by_a_transport_that_needs_tls(session):
    put(session, mail__relay_domains="example.local other.local", mail__inbound_next_hop="[10.0.0.5]:25",
        mail__outbound_next_hop="[10.0.0.6]:26",
        mail__transports="other.local=[10.0.0.7]:25 partner.example=partner.example plain.example=[10.0.0.8]:25",
        tls__domains="a.example=encrypt/none b.example=verify/none example.local=encrypt/none "
                     "other.local=verify/none partner.example=verify/none in.example=none/encrypt")
    assert sorted(table(session)) == [
        "a.example mkmg-tls:[10.0.0.6]:26", "b.example mkmg-tlsv:[10.0.0.6]:26",
        "example.local mkmg-relay-tls:[10.0.0.5]:25", "other.local mkmg-relay-tlsv:[10.0.0.7]:25",
        "partner.example mkmg-relay-tlsv:partner.example", "plain.example relay:[10.0.0.8]:25"]
    out = files(session)
    assert "transport_maps = texthash:/etc/postfix/mkmg_transport" in out["main.cf"]
    services = dict(re.findall(r"^(mkmg-(?:relay-)?tlsv?) unix.*\n((?:  .*\n)+)", out["master.cf"], re.M))
    assert set(services) == set(postfix.TLS_TRANSPORTS.values())
    for name, options in services.items():
        level = "verify" if name.endswith("v") else "encrypt"
        assert f"-o smtp_tls_security_level={level}\n" in options
        assert (postfix.CA_BUNDLE in options) is (level == "verify")


def test_without_a_next_hop_the_mail_waits_and_an_empty_list_changes_nothing(session):
    put(session, tls__domains="a.example=encrypt/none")
    assert table(session) == []
    parked = "defer_transports = relay mkmg-relay-tls mkmg-relay-tlsv"
    assert f"{parked} smtp mkmg-tls mkmg-tlsv\n" in files(session)["main.cf"]
    put(session, mail__outbound_next_hop="[10.0.0.6]:26")
    assert f"{parked}\n" in files(session)["main.cf"]
    put(session, tls__domains="")
    assert re.search(r"^transport_maps = *$", files(session)["main.cf"], re.M)


def ask(pol, sender, port="25", rcpt="u@example.local", **more):
    return pol.decide({"protocol_state": "RCPT", "server_port": port, "sender": sender, "recipient": rcpt,
                       "client_address": "192.0.2.9", "helo_name": "x.example", "instance": "i", **more})


def test_a_domain_that_needs_tls_is_asked_to_come_again_without_it(session, factory):
    put(session, mail__relay_domains="example.local", spf__check="off",
        tls__domains="a.example=none/encrypt out.example=encrypt/none", smtp__skip_senders="a.example")
    pol = policy.Policy(factory, "/nonexistent")
    refused = ask(pol, "x@A.example")
    assert refused.startswith("450 4.7.10") and "a.example" in refused  # an exception does not lift it
    assert ask(pol, "x@a.example", encryption_protocol="TLSv1.3") == policy.DUNNO
    assert ask(pol, "x@sub.a.example") == policy.DUNNO and ask(pol, "x@out.example") == policy.DUNNO
    assert ask(pol, "") == policy.DUNNO


# --- senders without checks ---------------------------------------------------------------------------
def test_senders_without_checks_are_let_past_the_access_checks(session):
    assert postfix.SKIP_SENDERS not in files(session)["main.cf"]
    put(session, smtp__skip_senders="Boss+x@a.example b.example *.c.example", smtp__helo_checks="on",
        smtp__reject_unknown_client="on", smtp__reject_unknown_sender_domain="on")
    out = files(session)
    rules = [re.compile(m[1], re.I) for m in re.finditer(r"^/(.*)/ OK$", out[postfix.SKIP_SENDERS], re.M)]

    def known(address):
        return any(r.search(address) for r in rules)

    assert len(rules) == 3
    assert all(known(a) for a in ("boss+x@a.example", "u@B.example", "u@c.example", "u@x.y.c.example"))
    assert not any(known(a) for a in ("bosss+x@a.example", "u@a.example", "u@sub.b.example", "u@bxexample",
                                      "u@b.example.org", "u@xc.example", "c.example@evil.example", ""))
    main = out["main.cf"]
    assert main.count(f"permit_mynetworks, check_sender_access regexp:/etc/postfix/{postfix.SKIP_SENDERS}, ") == 3
    # an OK there must not open the relay: the recipient restrictions know nothing of the list
    lines = [x for x in main.splitlines() if x.startswith(("mkmg_in_recipient", "smtpd_relay"))]
    assert lines and not any(postfix.SKIP_SENDERS in x for x in lines)


def test_spf_is_not_asked_for_them(session, factory):
    put(session, mail__relay_domains="example.local", smtp__skip_senders="a.example")
    pol = policy.Policy(factory, "/nonexistent")
    pol.spf = SpfChecker(check=lambda *_a: ("fail", "no"))
    assert ask(pol, "x@a.example") == policy.DUNNO
    assert ask(pol, "x@b.example", instance="j").startswith("550 5.7.23")


# --- the limit ----------------------------------------------------------------------------------------
class Office:
    def __init__(self, factory):
        self.t, self.now = 1000.0, datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
        self.pol = policy.Policy(factory, "/nonexistent", clock=lambda: self.t, now=lambda: self.now)

    def wait(self, seconds):
        self.t += seconds
        self.now += timedelta(seconds=seconds)

    def send(self, sender=BOX, rcpt="x@example.org"):
        return ask(self.pol, sender, port="26", rcpt=rcpt)


@pytest.fixture()
def office(session, factory):
    put(session, out__sender_limit=3, out__sender_limit_minutes=10)
    return Office(factory)


def test_recipients_are_counted_in_a_window(office, session):
    assert [office.send(rcpt=f"r{i}@example.org") for i in range(3)] == [policy.DUNNO] * 3  # one message
    assert office.send(BOX.upper()) == policy.SENDER_DELAYED
    assert office.send("claude-other@example.local") == policy.DUNNO and office.send("") == policy.DUNNO
    office.wait(599)
    assert office.send() == policy.SENDER_DELAYED
    office.wait(2)
    assert office.send() == policy.DUNNO
    (row,) = sender_limit.rows(session)
    assert (row.sender, row.action, row.recipients, row.minutes) == (BOX, "delay", 3, 10)
    assert session.query(Audit).filter_by(action="sender.delay", object=BOX).count() == 1


def test_off_by_default_and_not_for_the_listed(session, factory):
    o = Office(factory)
    assert {o.send() for _ in range(50)} == {policy.DUNNO}
    put(session, out__sender_limit=1, out__sender_limit_skip="example.local")
    o.wait(10)
    assert {o.send() for _ in range(5)} == {policy.DUNNO}
    assert not sender_limit.rows(session)


def test_a_block_stays_until_somebody_unblocks(office, session, factory):
    put(session, out__sender_limit_action="block")
    assert [office.send() for _ in range(4)][-1] == policy.SENDER_BLOCKED
    office.wait(3600)
    assert office.send() == policy.SENDER_BLOCKED
    put(session, out__sender_limit=0)  # the limit is off, the block is not
    assert Office(factory).send() == policy.SENDER_BLOCKED  # and a restart does not lift it
    put(session, out__sender_limit=3)
    assert sender_limit.unblock(session, BOX, "admin") and not sender_limit.unblock(session, BOX, "admin")
    office.wait(10)
    assert [office.send() for _ in range(3)] == [policy.DUNNO] * 3  # counted from nothing


def test_after_unblocking_the_old_recipients_do_not_count(office, session):
    put(session, out__sender_limit_action="block")
    assert [office.send() for _ in range(4)][-1] == policy.SENDER_BLOCKED
    office.wait(6)  # nobody has sent anything since: the service has not read the block from the database
    sender_limit.unblock(session, BOX, "admin")
    office.wait(6)
    assert [office.send() for _ in range(3)] == [policy.DUNNO] * 3


def test_quiet_senders_are_forgotten():
    c = sender_limit.Counter()
    for i in range(50):
        assert c.take(f"u{i}", 2, 600.0, 1000.0 + i)
    assert c.take("new", 2, 600.0, 1700.0) and list(c._times) == ["new"]


def test_a_block_that_cannot_be_written_down_is_only_a_delay(office, monkeypatch):
    def broken(*_a):
        raise RuntimeError("claude")

    office.pol.refresh(force=True)
    office.pol.state.values["out.sender_limit_action"] = "block"
    monkeypatch.setattr(sender_limit, "note", broken)
    assert [office.send() for _ in range(4)][-1] == policy.SENDER_DELAYED


# --- the administrator --------------------------------------------------------------------------------
def test_one_message_for_each_case(office, session):
    sent = []

    def run(argv, input=None, **_kw):  # noqa: A002
        sent.append(input.decode())
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def tell():
        session.expire_all()
        return admin_mail.senders(session, run, now=office.now)

    put(session, notify__admin_address="admin@example.local", notify__language="en")
    for _ in range(5):
        office.send()
    assert tell() == "1 sent, 1 new" and tell() == "0 sent, 0 new"
    assert BOX in sent[0] and "is over the limit" in sent[0]
    office.wait(120)
    office.send()
    assert tell() == "0 sent, 0 new"  # the same case
    put(session, out__sender_limit_action="block")
    office.wait(10)
    office.send()
    assert tell() == "1 sent, 1 new" and "is blocked" in sent[1]
    office.wait(5 * 86400)
    assert tell() == "0 sent, 0 new" and len(sender_limit.rows(session)) == 1  # a block is not forgotten


def test_a_delayed_sender_is_forgotten_and_reported_again_a_day_later(office, session):
    for _ in range(4):
        office.send()
    assert admin_mail.senders(session, now=office.now) == "0 sent, 1 new"  # no address: nothing to send
    office.wait(86401)
    for _ in range(4):
        office.send()
    session.expire_all()
    assert session.query(SenderBlock).one().notified_at is None
    office.wait(3 * 86400)
    admin_mail.senders(session, now=office.now)
    assert not sender_limit.rows(session)


# --- the console --------------------------------------------------------------------------------------
def test_the_table_of_domains_round_trips():
    value, notes = "a.example=encrypt/none b.example=verify/encrypt", '{"b.example": "bank"}'
    rows = sf.rows(sf.TLS, value, notes)
    assert rows == [["a.example", "encrypt", "none", ""], ["b.example", "verify", "encrypt", "bank"]]
    assert sf.join_rows(sf.TLS, rows) == (value, notes)


def test_pages(engine, session, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client

    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    put(session, mail__outbound_next_hop="[10.0.0.6]:26")
    tab = "/config/mailproxy?tab=tls"
    r = c.post(tab, data={
        "csrf": csrf(c, tab), "__key": "tls.domains", "__op": "add", "c0": "Bank.example",
        "c1": "verify", "c2": "encrypt", "c3": "the bank"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    session.expire_all()
    assert SettingsService(session).get("tls.domains") == "bank.example=verify/encrypt"
    page = c.get(tab).text
    assert "Encryption and a valid certificate" in page and "the bank" in page
    assert "up to that server only" in page and "10.0.0.6" in page  # both warnings
    sender_limit.note(session, "claude-<b>@example.local", "block", 3, 10, datetime.now(UTC))
    page = c.get("/config/mailproxy?tab=senders").text
    assert "claude-&lt;b&gt;@example.local" in page and "Unblock" in page
    data = {"csrf": csrf(c, "/config/mailproxy?tab=senders"), "sender": "claude-<b>@example.local"}
    login(c, "claude-audit")
    assert "/config/mailproxy/unblock" not in c.get("/config/mailproxy?tab=senders").text
    data["csrf"] = csrf(c)
    assert c.post("/config/mailproxy/unblock", data=data).status_code == 403
    login(c, "claude-admin")
    data["csrf"] = csrf(c)
    assert c.post("/config/mailproxy/unblock", data=data, follow_redirects=False).status_code == 303
    session.expire_all()
    assert not sender_limit.rows(session)
    assert session.query(Audit).filter_by(action="sender.unblock").count() == 1


def test_imported_lists_become_ours():
    from gw.transfer import config
    from gw.transfer.backup import Backup
    from gw.transfer.rules import Converted
    from transfer_support import FILES

    text = {**FILES, "etc/pmg/tls_policy": "a.example\tencrypt\nb.example secure\nc.example may\n",
            "etc/pmg/tls_inbound_domains": "b.example reject_plaintext_session\nd.example\treject_plaintext_session\n"}
    b = Backup.__new__(Backup)
    b.files, b.templates = text, []
    out = config.Settings()
    config._tls(b, out)
    (s,) = out.settings
    assert s.note == (config.AS_VERIFY, {})
    assert sf.join_rows(s.key, s.rows)[0] == (
        "a.example=encrypt/none b.example=verify/encrypt d.example=none/encrypt")
    assert [x.value for x in out.skipped] == ["c.example may"]
    out = config.Settings()
    config._dnsbl({}, Converted(skip_senders=["x@a.example", "b.example"]), out)
    assert sf.join_rows(out.settings[0].key, out.settings[0].rows)[0] == "x@a.example b.example"


# --- direct delivery (ADR-0048) -----------------------------------------------------------------------

def test_direct_delivery_by_mx(session, monkeypatch):
    monkeypatch.setattr(postfix, "is_lab", lambda: False)
    put(session, mail__outbound_mode="direct", mail__outbound_next_hop="[10.0.0.6]:26",
        mail__relay_domains="example.local", mail__inbound_next_hop="[10.0.0.5]:25",
        mail__transports="r.example=[10.0.0.7]:25",
        tls__domains="a.example=encrypt/none r.example=encrypt/none example.local=verify/none")
    main = files(session)["main.cf"]
    assert "\ndefault_transport = smtp\n" in main and "10.0.0.6" not in main
    assert "\ndefer_transports = \n" in main  # nothing waits
    assert sorted(table(session)) == ["a.example mkmg-tls:", "example.local mkmg-relay-tlsv:[10.0.0.5]:25",
                                      "r.example mkmg-relay-tls:[10.0.0.7]:25"]
    put(session, mail__inbound_next_hop="")  # inbound mail without a next hop never goes by MX
    main = files(session)["main.cf"]
    assert "\ndefer_transports = relay mkmg-relay-tls mkmg-relay-tlsv\n" in main
    assert "example.local" not in "".join(table(session))


def test_a_lab_never_delivers_directly(session, monkeypatch):
    monkeypatch.setattr(postfix, "is_lab", lambda: True)
    put(session, mail__outbound_mode="direct", tls__domains="a.example=encrypt/none")
    main = files(session)["main.cf"]
    assert "smtp mkmg-tls mkmg-tlsv" in main.split("defer_transports = ")[1].split("\n")[0]
    assert table(session) == []
    put(session, mail__outbound_next_hop="[127.0.0.1]:2526")
    assert "\ndefault_transport = smtp:[127.0.0.1]:2526\n" in files(session)["main.cf"]


@pytest.mark.parametrize("lab", [False, True])
def test_direct_delivery_in_the_console(engine, session, vault, tmp_path, monkeypatch, lab):
    from console_support import add_users, login, make_client

    monkeypatch.setattr(postfix, "is_lab", lambda: lab)
    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    put(session, mail__outbound_mode="direct", tls__domains="a.example=encrypt/none")
    page = c.get("/config/mailproxy?tab=relaying").text
    assert "Directly to the internet" in page and ("lab with the test receiver" in page) is lab
    assert ("up to that server only" in c.get("/config/mailproxy?tab=tls").text) is lab


def test_import_without_a_smarthost_delivers_itself():
    from gw.transfer import config

    def route(mail):
        out = config.Settings()
        config._route(mail, out)
        return {s.key: s.value for s in out.settings}

    assert route({}) == {}
    assert route({"relay": "10.0.0.5"})["mail.outbound_mode"] == "direct"
    assert route({"relay": "10.0.0.5", "smarthost": "a b"})["mail.outbound_mode"] == "hop"  # not accepted, not past it
    assert route({"smarthost": "10.0.0.6"}) == {"mail.outbound_mode": "hop", "mail.outbound_next_hop": "[10.0.0.6]:25"}
