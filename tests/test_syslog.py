"""ADR-0039: events for a syslog server or SIEM — the queue, what an event says, the transport, the page."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import socket
import ssl
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw import admin_mail, events, syslog_out
from gw.db.models import Audit, Message, Recipient, Verdict, utcnow
from gw.db.models_events import EventOut
from gw.db.models_rejects import JournalCursor, Reject
from gw.db.models_rules import ActionLog
from gw.mail import filter as gwfilter
from gw.mail import retention
from gw.settings import SettingsService
from gw.web import auth

PATH = "/config/syslog"


def switch(session, **values):
    svc = SettingsService(session)
    errors = svc.set_many({f"syslog.{k}": v for k, v in values.items()}, "test")
    assert not errors, errors


def on(session, **values):
    switch(session, enabled="on", host="127.0.0.1", **values)
    session.execute(sa.delete(EventOut))
    session.commit()


KEY = "claude0123456789abcdefghij"


def queued(session) -> list[tuple[str, str]]:
    return [(e.kind, e.ref) for e in session.scalars(select(EventOut).order_by(EventOut.id))]


def message(session, gw_id="claude-1", people=("a@example.local",), outcome="filtering", **kw):
    session.add(Message(gw_id=gw_id, port=25, direction="in", client_ip="10.0.0.9", env_from="s@example.org",
                        size=1234, queue_id="4ABC", outcome=outcome, subject="claude тема",
                        recipients=[Recipient(address=a, status="pending") for a in people], **kw))
    session.commit()
    return gw_id


def config(session, port=0, **kw):
    from dataclasses import replace

    return replace(syslog_out.Config.load(session), host="127.0.0.1", port=port, hostname="gw.example.local", **kw)


def body(line: bytes) -> dict:
    return json.loads(line[line.index(b"{"):])


# --- into the queue ----------------------------------------------------------------------------------------
def test_nothing_is_queued_while_it_is_off(session):
    session.add(Audit(actor="a", action="setting.set", object="x"))
    message(session)
    gwfilter.set_outcome(session, "claude-1", "delivered")
    assert queued(session) == []


def test_every_kind_gets_into_the_queue_and_has_its_switch(session):
    def happen():
        session.add_all([
            Audit(actor="web:a", action="rule.set", object="r"), Audit(actor="login:a", action="login.ok", object="a"),
            Audit(actor="login:a", action="user.locked", object="a"),
            ActionLog(actor="web:a", action="release", gw_id="g", recipient="a@example.local"),
            Reject(at=utcnow(), service="in", client_ip="10.0.0.9", code="550 5.1.1", reason="no")])
        session.commit()

    on(session)
    message(session)
    gwfilter.set_outcome(session, "claude-1", "delivered")
    happen()
    assert sorted(k for k, _r in queued(session)) == ["admin", "login", "login", "message", "quarantine", "reject"]
    for kind, key in events.SWITCH.items():
        on(session, **{key.removeprefix("syslog."): "off"})
        happen()
        gwfilter.set_outcome(session, "claude-1", "delivered")
        got = {k for k, _r in queued(session)}
        assert got == set(events.SWITCH) - {kind}, kind
        switch(session, **{key.removeprefix("syslog."): "on"})


def test_a_rolled_back_change_leaves_no_event(session):
    on(session)
    session.add(Audit(actor="a", action="rule.set", object="r"))
    session.flush()
    session.rollback()
    assert queued(session) == []


def test_a_deferred_message_is_no_event_until_it_has_its_result(session):
    on(session)
    message(session)
    gwfilter.set_outcome(session, "claude-1", "deferred")
    assert queued(session) == []
    gwfilter.set_outcome(session, "claude-1", "delivered")
    assert queued(session) == [("message", "claude-1")]


def test_a_broken_queue_undoes_nothing(session, engine):
    on(session)
    EventOut.__table__.drop(engine)
    session.add(ActionLog(actor="web:a", action="release", gw_id="g", recipient="a@example.local"))
    session.add(Audit(actor="login:a", action="login.ok", object="a"))
    session.commit()
    assert session.scalars(select(ActionLog)).one() and session.scalars(
        select(Audit).where(Audit.action == "login.ok")).one()


def test_a_broken_queue_never_changes_the_result_of_a_message(session, engine):
    on(session)
    message(session)
    EventOut.__table__.drop(engine)
    gwfilter.set_outcome(session, "claude-1", "delivered")
    session.expire_all()
    m = session.get(Message, "claude-1")
    assert (m.outcome, m.recipients[0].status) == ("delivered", "delivered")


# --- what an event says ------------------------------------------------------------------------------------
def test_a_message_event(session):
    on(session)
    message(session, people=("a@example.local", "b@example.local"))
    session.add_all([Verdict(gw_id="claude-1", source="spam", result="scored", score=5.25),
                     Verdict(gw_id="claude-1", source="antivirus", result="virus")])
    session.commit()
    gwfilter.set_outcome(session, "claude-1", "quarantined")
    (row,) = session.scalars(select(EventOut)).all()
    (e,) = events.describe(session, row)
    assert e["event"] == "message.quarantined" and e["severity"] == events.WARNING
    assert e["gw_id"] == e["id"] == "claude-1" and e["client_ip"] == "10.0.0.9" and e["scores"] == {"spam": 5.25}
    assert [r["address"] for r in e["recipients"]] == ["a@example.local", "b@example.local"]
    assert "subject" not in e
    assert events.describe(session, row, True)[0]["subject"] == "claude тема"


def test_many_recipients_make_several_events_and_nobody_is_missing(session):
    on(session)
    people = [f"u{i}@example.local" for i in range(45)]
    message(session, people=people)
    got = events.describe(session, EventOut(kind="message", ref="claude-1"))
    assert [e["part"] for e in got] == ["1/3", "2/3", "3/3"] and len({e["id"] for e in got}) == 3
    assert [r["address"] for e in got for r in e["recipients"]] == people


def test_secrets_and_account_details_stay_here(session):
    on(session)
    session.add(Audit(actor="web:a", action="setting.set", object="dnsbl.sites", old_value="claude-old",
                      new_value="claude-new"))
    session.add(Reject(at=utcnow(), service="postscreen", code="550 5.7.1", dnsbl=f"{KEY}.zen.dq.spamhaus.net",
                       reason=f"Service unavailable; client [10.0.0.9] blocked using {KEY}.list.example.org"))
    session.add(Audit(actor="web:a", action="setting.set", object="spam.threshold_mid", old_value="5.0",
                      new_value="6.5"))
    session.add(Audit(actor="web:a", action="user.set", object="a", old_value="x", new_value="claude-hash"))
    session.commit()
    text = json.dumps([events.describe(session, r) for r in session.scalars(select(EventOut))])
    assert "claude-old" not in text and "claude-new" not in text and "claude-hash" not in text
    assert KEY not in text and "***.zen.dq.spamhaus.net" in text and '"new": "6.5"' in text
    line = f"addr 10.0.0.9 listed by domain {KEY}.combined.mail.abusix.zone as 127.0.0.2"
    assert events.hide_keys(line) == line.replace(KEY, "***")
    usual = "claude: message-id=<0123456789abcdef0123.example.org>, relay=mx.example.org"
    assert events.hide_keys(usual) == usual


def test_a_record_deleted_meanwhile_is_no_event(session):
    for kind, ref in (("message", "gone"), ("reject", "1"), ("quarantine", "1"), ("login", "1"), ("admin", "1")):
        assert events.describe(session, EventOut(kind=kind, ref=ref)) == []


# --- format ------------------------------------------------------------------------------------------------
EVENT = {"id": "claude-1", "event": "message.blocked", "severity": 5, "time": "2026-12-24T10:00:00.000+00:00",
         "gw_id": "claude-1", "sender": "s=1|\\@example.org", "client_ip": "10.0.0.9", "direction": "in",
         "result": "blocked", "recipients": [{"address": "a@example.local", "status": "blocked"}],
         "rules": ["Блок"], "checks": {"spam": "scored"}, "scores": {"spam": 9.0}, "subject": "a\nb\u2028\x00c"}


def test_json_line(session):
    line = syslog_out.render(EVENT, config(session, facility="local3"))
    head = b"<157>1 2026-12-24T10:00:00.000+00:00 gw.example.local mkmg - message.blocked - {"
    assert line.startswith(head) and b"\n" not in line and b"\0" not in line
    got = body(line)
    assert got["rules"] == ["Блок"] and got["gateway"] == "gw.example.local" and got["subject"] == "a\nb\u2028\x00c"


def test_cef_line(session):
    line = syslog_out.render(EVENT, config(session, format="cef")).decode()
    head, _, ext = line.partition("|message.blocked|4|")
    assert "CEF:0|MK|MK MG|" in head
    assert "suser=s\\=1|\\\\@example.org" in ext and "duser=a@example.local" in ext and "src=10.0.0.9" in ext
    assert "\n" not in line and "externalId=claude-1" in ext and "cs1Label=gatewayId cs1=claude-1" in ext


@pytest.mark.parametrize("fmt", ["json", "cef"])
def test_a_long_event_fits_and_stays_readable(session, fmt):
    many = [{"address": "ы" * 150 + f"{i}@example.local", "status": "blocked"} for i in range(20)]
    line = syslog_out.render({**EVENT, "rules": ["ж" * 200] * 60, "recipients": many, "reason": "щ" * 500},
                             config(session, format=fmt))
    assert len(line) <= syslog_out.MAX_LINE
    line.decode("utf-8")
    if fmt == "json":
        assert body(line)["cut"] is True


def test_a_forged_name_does_not_break_the_header(session):
    line = syslog_out.render({**EVENT, "event": "x y\n<1>"}, config(session))
    assert b" mkmg - x_y_<1> - {" in line


# --- transport ---------------------------------------------------------------------------------------------
class Server:
    """Takes connections until closed; keeps what each one brought."""

    def __init__(self, ctx=None, answer=True):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port, self.ctx, self.answer = self.sock.getsockname()[1], ctx, answer
        self.got: list[bytes] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _a = self.sock.accept()
            except OSError:
                return
            try:
                if not self.answer:  # goes away without reading
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0")
                    conn.recv(1)
                    continue
                if self.ctx:
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                data = b""
                while part := conn.recv(65536):
                    data += part
                self.got.append(data)
            except OSError:
                pass
            finally:
                conn.close()

    def text(self, n=1) -> bytes:
        end = time.monotonic() + 5
        while len(self.got) < n and time.monotonic() < end:
            time.sleep(0.01)
        return b"".join(self.got)

    def close(self):
        with contextlib.suppress(OSError):  # Linux: close() alone leaves the port open while accept() waits
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.thread.join(5)


@pytest.fixture()
def server():
    s = Server()
    yield s
    s.close()


def test_tcp_by_lines_and_by_length(session, server):
    syslog_out.send([b"one", b"two"], config(session, server.port, protocol="tcp"))
    assert server.text() == b"one\ntwo\n"
    syslog_out.send([b"one", b"three"], config(session, server.port, protocol="tcp", framing="length"))
    assert server.text(2) == b"one\ntwo\n3 one5 three"


def test_udp_one_datagram_per_event(session):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        syslog_out.send([b"one", b"two"], config(session, s.getsockname()[1], protocol="udp"))
        assert [s.recv(100), s.recv(100)] == [b"one", b"two"]


def test_nobody_listens(session, server):
    server.close()
    with pytest.raises(OSError):
        syslog_out.send([b"one"], config(session, server.port, protocol="tcp"))


def test_a_receiver_that_hangs_confirms_nothing(session, monkeypatch):
    monkeypatch.setattr(syslog_out, "CLOSE_WAIT", 0.3)
    with (socket.create_server(("127.0.0.1", 0)) as s,  # the kernel takes the connection, nobody reads
          pytest.raises(OSError, match=syslog_out.NOT_CONFIRMED)):
        syslog_out.send([b"one"], config(session, s.getsockname()[1], protocol="tcp"))


def certificate(tmp_path, name="siem.example.local"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=9))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path = tmp_path / f"{name}.pem"
    path.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path)
    return ctx, pem.decode()


def test_tls_checks_the_certificate_and_the_name(session, tmp_path):
    ctx, pem = certificate(tmp_path)
    _other, foreign = certificate(tmp_path, "other.example.local")
    server = Server(ctx)
    try:
        good = {"protocol": "tls", "tls_ca": pem, "tls_name": "siem.example.local"}
        syslog_out.send([b"one"], config(session, server.port, **good))
        assert server.text() == b"one\n"
        for bad in ({"tls_name": ""}, {"tls_name": "evil.example.local"}, {"tls_ca": foreign}, {"tls_ca": ""}):
            with pytest.raises(ssl.SSLCertVerificationError):
                syslog_out.send([b"secret"], config(session, server.port, **{**good, **bad}))
        assert server.got == [b"one\n"]
    finally:
        server.close()


# --- the sender --------------------------------------------------------------------------------------------
def fill(session, n):
    session.add_all([Audit(actor="web:a", action="rule.set", object=f"r{i}") for i in range(n)])
    session.commit()


def test_what_is_sent_leaves_the_queue_and_the_numbers_match(session, factory, server, tmp_path):
    on(session, port=server.port)
    fill(session, 1203)
    sender, pauses = syslog_out.Sender(factory, str(tmp_path)), []
    for _ in range(3):
        pauses.append(sender.round())
    lines = server.text(3).splitlines()
    assert len(lines) == 1203 and len({body(x)["id"] for x in lines}) == 1203
    assert [body(x)["object"] for x in lines] == [f"r{i}" for i in range(1203)]
    assert queued(session) == [] and pauses == [0, 0, syslog_out.PAUSE]
    assert syslog_out.read_state(str(tmp_path))["ok_at"]


def test_the_receiver_is_down_and_comes_back(session, factory, tmp_path):
    down = Server()
    port = down.port
    down.close()
    on(session, port=port)
    fill(session, 5)
    sender = syslog_out.Sender(factory, str(tmp_path))
    assert syslog_out.PAUSE < sender.round() <= syslog_out.MAX_PAUSE
    st = syslog_out.read_state(str(tmp_path))
    assert st["error"] and st["failing_since"] and len(queued(session)) == 5
    since = st["failing_since"]
    sender.round()
    assert syslog_out.read_state(str(tmp_path))["failing_since"] == since
    server = Server()
    try:
        switch(session, port=server.port)
        n = len(queued(session))
        sender.round()
        assert len(server.text().splitlines()) == n and queued(session) == []
        assert syslog_out.read_state(str(tmp_path))["failing_since"] is None
    finally:
        server.close()


def test_a_connection_cut_before_the_end_keeps_the_events(session, factory, tmp_path):
    server = Server(answer=False)
    try:
        on(session, port=server.port)
        fill(session, 400)
        syslog_out.Sender(factory, str(tmp_path)).round()
        assert len(queued(session)) == 400
    finally:
        server.close()


def test_above_the_limit_the_oldest_go_and_are_counted(session, factory, tmp_path):
    def refuse(_lines, _cfg):
        raise OSError("claude")

    on(session, max_pending=1000)
    fill(session, 1010)
    syslog_out.Sender(factory, str(tmp_path), out=refuse).round()
    left = [int(r) for _k, r in queued(session)]
    assert len(left) == 1000 and syslog_out.read_state(str(tmp_path))["lost"] == 10
    assert min(left) == max(left) - 999


def test_after_failures_the_portions_are_smaller(session, factory, tmp_path):
    sizes = []

    def out(lines, _cfg):
        sizes.append(len(lines))
        if len(sizes) < 4:
            raise OSError("claude")

    on(session)
    fill(session, 600)
    sender = syslog_out.Sender(factory, str(tmp_path), out=out)
    for _ in range(5):
        sender.round()
    assert sizes == [500, 250, 125, 62, 500]


def test_the_last_events_go_out_when_it_is_switched_off(session, factory, tmp_path):
    sent = []
    on(session)
    fill(session, 2)
    switch(session, enabled="off")
    syslog_out.Sender(factory, str(tmp_path), out=lambda lines, _c: sent.extend(lines)).round()
    assert [body(x)["object"] for x in sent] == ["r0", "r1", "syslog.enabled"] and body(sent[-1])["new"] == '"off"'
    assert queued(session) == []


def test_switching_off_empties_the_queue(session, factory, tmp_path):
    on(session)
    fill(session, 3)
    syslog_out.write_state(str(tmp_path), error="claude")
    session.add(JournalCursor(name=syslog_out.CURSOR, cursor="c"))
    session.commit()
    switch(session, enabled="off")

    def refuse(_lines, _cfg):
        raise OSError("claude")

    assert syslog_out.Sender(factory, str(tmp_path), out=refuse).round() == syslog_out.IDLE
    session.expire_all()
    assert queued(session) == [] and syslog_out.read_state(str(tmp_path)) == {}
    assert session.get(JournalCursor, syslog_out.CURSOR) is None


def test_an_event_nobody_can_read_does_not_hold_the_others(session, factory, server, tmp_path):
    on(session, port=server.port)
    session.add_all([EventOut(kind="reject", ref="not a number"), EventOut(kind="admin", ref="999999")])
    session.commit()
    fill(session, 1)
    syslog_out.Sender(factory, str(tmp_path)).round()
    assert [body(x)["event"] for x in server.text().splitlines()] == ["reject.unreadable", "rule.set"]
    assert queued(session) == []


class Journal:
    def __init__(self, lines=()):
        self.lines, self.calls = list(lines), []

    def __call__(self, argv, **_kw):
        self.calls.append(argv)
        if "--after-cursor" in argv:
            at = int(argv[argv.index("--after-cursor") + 1])
            got = self.lines[at:][:syslog_out.BATCH]
        else:
            got = self.lines[-1:]
        out = "\n".join(json.dumps(x) for x in got)
        return subprocess.CompletedProcess(argv, 0, out, "")

    def add(self, text):
        self.lines.append({"MESSAGE": text, "__CURSOR": str(len(self.lines) + 1), "PRIORITY": "6",
                           "__REALTIME_TIMESTAMP": "1766570400000000", "SYSLOG_IDENTIFIER": "postfix/smtpd"})


def test_the_postfix_log_goes_on_from_its_own_place(session, factory, tmp_path):
    sent, fail = [], []

    def out(lines, _cfg):
        if fail:
            raise OSError("claude")
        sent.extend(lines)

    journal = Journal()
    journal.add("claude old")
    on(session, send_postfix="on")
    sender = syslog_out.Sender(factory, str(tmp_path), run=journal, out=out)
    sender.round()
    assert sent == []  # what was there before is not sent
    journal.add("claude one")
    fail.append(1)
    sender.round()
    fail.clear()
    sender.round()
    sender.round()
    assert len(sent) == 1 and sent[0].startswith(b"<22>1 ") and sent[0].endswith(b" postfix/smtpd - - - claude one")


@pytest.mark.parametrize("answer", [(1, "", "claude failure"), (0, "", "insufficient permissions"),
                                    (0, "not json", "")], ids=["failed", "no-rights", "garbage"])
def test_a_postfix_log_that_cannot_be_read_does_not_hold_the_events(session, factory, tmp_path, answer):
    sent = []
    on(session, send_postfix="on")
    fill(session, 1)
    syslog_out.Sender(factory, str(tmp_path), run=lambda a, **_k: subprocess.CompletedProcess(a, *answer),
                      out=lambda lines, _c: sent.extend(lines)).round()
    assert len(sent) == 1 and queued(session) == []
    st = syslog_out.read_state(str(tmp_path))
    assert st["postfix_error"] and not st.get("failing_since")


def test_a_strange_line_of_the_postfix_log_is_skipped(session, factory, tmp_path):
    sent, journal = [], Journal()
    journal.add("claude old")
    on(session, send_postfix="on")
    sender = syslog_out.Sender(factory, str(tmp_path), run=journal, out=lambda lines, _c: sent.extend(lines))
    sender.round()
    journal.add(["claude", "twice"])
    journal.add([99, 255])  # bytes that are not UTF-8
    journal.add(f"blocked using {KEY}.example.org")
    sender.round()
    assert [x.split(b" - - - ")[1] for x in sent] == ["c\ufffd".encode(), b"blocked using ***.example.org"]


def test_an_error_nobody_expected_is_on_the_page_and_the_limit_holds(session, factory, tmp_path):
    def out(_lines, _cfg):
        raise TypeError("claude")

    on(session, max_pending=1000)
    fill(session, 1005)
    syslog_out.Sender(factory, str(tmp_path), out=out).round()
    st = syslog_out.read_state(str(tmp_path))
    assert st["error"] == syslog_out.INTERNAL and st["lost"] == 5 and len(queued(session)) == 1000
    assert syslog_out.shown(syslog_out.CERTIFICATE + ": claude", "ru") == "сертификат: claude"


# --- sign-ins ----------------------------------------------------------------------------------------------
@pytest.fixture()
def client(engine, starter, vault, tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "FAILED", auth._Failed())
    add_users(starter)
    c, _host = make_client(engine, vault, tmp_path)
    return c


def signs(session) -> list[tuple[str, str, dict]]:
    session.expire_all()
    return [(a.action, a.object, json.loads(a.new_value))
            for a in session.scalars(select(Audit).where(Audit.action.like("login.%")).order_by(Audit.id))]


def test_sign_ins_are_audited_and_a_typed_password_is_not(client, starter):
    login(client, "claude-admin", "wrong")
    login(client, "claude-my-secret-password", "x")
    login(client, "claude-admin")
    client.post("/logout", data={"csrf": csrf(client)})
    got = signs(starter)
    assert [(a, o) for a, o, _v in got] == [("login.failed", "claude-admin"), ("login.failed", ""),
                                            ("login.ok", "claude-admin"), ("login.out", "claude-admin")]
    assert all(v["client_ip"] == "testclient" for _a, _o, v in got) and got[1][2]["account"] == "unknown"
    rows = [(a.actor, a.object, a.new_value) for a in starter.scalars(select(Audit))]
    assert "claude-my-secret" not in str(rows)
    login(client, "claude-admin")
    page = client.get("/audit").text
    assert "Failed sign-in to the console" in page and "testclient, unknown account" in page


def test_guessing_passwords_does_not_fill_the_audit_log(starter, monkeypatch):
    limit = auth._Failed()
    monkeypatch.setattr(auth, "FAILED", limit)
    clock = [600.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock[0])
    for _ in range(limit.ALL * 2):
        auth.note_login(starter, "login.failed", None, "10.0.0.9")
    auth.note_login(starter, "login.failed", None, "10.0.0.8")
    starter.commit()
    got = signs(starter)
    assert len(got) == limit.PER_ADDRESS + 1 and got[-2][2]["reason"] == "more" and "reason" not in got[-1][2]
    for i in range(1000):
        auth.note_login(starter, "login.failed", None, f"10.1.{i // 250}.{i % 250}")
    starter.commit()
    assert len(signs(starter)) == limit.ALL
    clock[0] += 60
    auth.note_login(starter, "login.failed", None, "10.0.0.9")
    auth.note_login(starter, "login.link", "a" * 300 + "@example.local", "10.0.0.9")
    starter.commit()
    assert [a for a, _o, _v in signs(starter)[-2:]] == ["login.failed", "login.link"]
    assert all(len(a.actor) <= 128 and len(a.object) <= 256 for a in starter.scalars(select(Audit)))


def test_an_unknown_account_costs_one_check_like_a_known_one(starter, monkeypatch):
    add_users(starter)
    auth._nobody()
    calls, real = [], auth.hashlib.scrypt
    monkeypatch.setattr(auth.hashlib, "scrypt", lambda *a, **k: calls.append(1) or real(*a, **k))
    auth.login_console(starter, "claude-nobody", "x")
    unknown = len(calls)
    auth.login_console(starter, "claude-admin", "x")
    assert unknown == 1 and len(calls) == 2


def test_old_sign_ins_go_and_the_rest_of_the_audit_stays(session):
    old = utcnow() - timedelta(days=4000)
    session.add_all([Audit(at=old, actor="a", action="login.ok", object="a"),
                     Audit(at=old, actor="a", action="rule.set", object="old"),
                     Audit(actor="a", action="login.ok", object="new")])
    session.commit()
    retention.purge(session)
    assert sorted(a.object for a in session.scalars(select(Audit))) == ["new", "old"]


# --- the page ---------------------------------------------------------------------------------------------
PEM_WITH_KEY = "-----BEGIN PRIVATE KEY-----\nclaude\n-----END PRIVATE KEY-----"  # not a real key


def test_the_page_saves_checks_and_needs_the_right(client, starter):
    login(client, "claude-admin")
    page = client.get(PATH).text
    assert "Syslog/SIEM" in page and "syslog.host" in page
    token = csrf(client, PATH)
    refused = client.post(PATH, data={"csrf": token, "syslog.enabled": "on"})
    assert refused.status_code == 400 and "Enter the server first." in refused.text
    for key, value in (("host", "bad host!"), ("tls_ca", "claude"), ("port", "0"),
                       ("tls_ca", PEM_WITH_KEY)):
        assert client.post(PATH, data={"csrf": token, f"syslog.{key}": value}).status_code == 400, key
    for key, value in (("host", "siem.example.local"), ("enabled", "on"), ("format", "cef")):
        r = client.post(PATH, data={"csrf": token, f"syslog.{key}": value}, follow_redirects=False)
        assert r.status_code == 303, key
    assert client.post(PATH, data={"csrf": token, "syslog.host": ""}).status_code == 400
    starter.expire_all()
    s = SettingsService(starter)
    assert (s.get("syslog.host"), s.get("syslog.enabled"), s.get("syslog.format")) == ("siem.example.local", "on", "cef")
    login(client, "claude-audit")
    assert "Send a test event" not in client.get(PATH).text
    token = csrf(client, "/dashboard")
    assert client.post(PATH, data={"csrf": token, "syslog.enabled": "off"}).status_code == 403
    assert client.post(PATH + "/test", data={"csrf": token}).status_code == 403


def test_the_certificate_is_shown_in_words(client, starter, tmp_path):
    _ctx, pem = certificate(tmp_path)
    switch(starter, tls_ca=pem)
    login(client, "claude-admin")
    page = client.get(PATH).text
    assert "CN=siem.example.local, " in page and "<textarea" in page


def test_the_test_event(client, starter, server):
    login(client, "claude-admin")
    token = csrf(client, PATH)
    assert client.post(PATH + "/test", data={"csrf": token}).status_code == 400  # no server
    switch(starter, host="127.0.0.1", port=server.port)
    r = client.post(PATH + "/test", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("ok=event_sent")
    assert body(server.text())["event"] == "test"
    server.close()
    r = client.post(PATH + "/test", data={"csrf": token})
    assert r.status_code == 400 and "did not get through" in r.text


def test_the_state_on_the_page_and_in_the_daily_report(client, starter, tmp_path):
    on(starter)
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    syslog_out.write_state(str(data), error="claude refused", failing_since="2026-12-24T07:00:00+00:00", lost=7,
                           lost_at=utcnow().isoformat(), postfix_error="claude no journal")
    login(client, "claude-admin")
    page = client.get(PATH).text
    assert "claude refused" in page and ">7<" in page and "claude no journal" in page

    def quiet(argv, **_kw):
        return subprocess.CompletedProcess(argv, 0, "", "")

    problems = "\n".join(admin_mail.build(starter, str(data), run=quiet).problems)
    assert "claude refused" in problems and "took them: 7" in problems and "claude no journal" in problems
    syslog_out.write_state(str(data), failing_since=None, postfix_error="",
                           lost_at=(utcnow() - timedelta(days=2)).isoformat())
    assert not [x for x in admin_mail.build(starter, str(data), run=quiet).problems if "syslog server" in x]
    starter.add(EventOut(kind="admin", ref="1", at=utcnow() - timedelta(minutes=9)))
    starter.commit()
    assert "does not take them" in client.get(PATH).text


def test_migration_0013_adds_and_removes_the_table():
    path = Path(events.__file__).parent / "migrations" / "versions" / "0013_events_out.py"
    spec = importlib.util.spec_from_file_location("m0013", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    engine = sa.create_engine("sqlite://")
    with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
        module.upgrade()
        columns = {c["name"] for c in sa.inspect(conn).get_columns("events_out")}
        assert columns == set(EventOut.__table__.columns.keys())
        module.downgrade()
        assert not sa.inspect(conn).has_table("events_out")
