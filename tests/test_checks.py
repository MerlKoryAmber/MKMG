"""Stage 2: scanners (clamd/spamd protocols against fake servers), MIME, SPF, checks, filter, service configs."""

from __future__ import annotations

import socket
import socketserver
import threading
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from gw.db.models import Message, Verdict
from gw.mail import checks, scanners, services_conf
from gw.mail import filter as mfilter
from gw.mail.scanners import CheckUnavailable, Result
from gw.mail.spf import FAIL, TEMPERROR, SpfChecker
from gw.settings import SettingsService

EML = Path(__file__).resolve().parent.parent / "testdata" / "eml"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def fake_server(reply: bytes, received: list[bytes]):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data = b""
            self.request.settimeout(2)
            try:
                while True:
                    chunk = self.request.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if data.startswith(b"zINSTREAM") and data.endswith(b"\0\0\0\0"):
                        break
            except TimeoutError:
                pass
            received.append(data)
            self.request.sendall(reply)

    srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture()
def server():
    servers = []

    def start(reply: bytes):
        received: list[bytes] = []
        srv = fake_server(reply, received)
        servers.append(srv)
        return srv.server_address, received

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- clamd ----------------------------------------------------------------------------------------
def test_clamav_clean_and_virus_and_protocol(server):
    addr, got = server(b"stream: OK\0")
    assert scanners.clamav(b"hello", 5, addr) == Result("antivirus", "clean")
    assert got[0].startswith(b"zINSTREAM\0\x00\x00\x00\x05hello") and got[0].endswith(b"\0\0\0\0")
    addr, _ = server(b"stream: Eicar-Signature FOUND\0")
    assert scanners.clamav(EICAR, 5, addr) == Result("antivirus", "virus", detail="Eicar-Signature")


def test_clamav_down_or_error_is_unavailable_never_clean(server):
    with pytest.raises(CheckUnavailable):
        scanners.clamav(b"x", 2, ("127.0.0.1", free_port()))
    addr, _ = server(b"INSTREAM size limit exceeded. ERROR\0")
    with pytest.raises(CheckUnavailable):
        scanners.clamav(b"x", 2, addr)


# --- spamd ----------------------------------------------------------------------------------------
def test_spamassassin_symbols(server):
    addr, got = server(b"SPAMD/1.1 0 EX_OK\r\nContent-length: 20\r\nSpam: True ; 1000.3 / 5.0\r\n\r\n"
                       b"GTUBE,MISSING_HEADERS")
    r = scanners.spamassassin(b"Subject: x\r\n\r\nbody", 5, 10_000, addr)
    assert r == Result("spam", "scored", 1000.3, "GTUBE,MISSING_HEADERS")
    assert got[0].startswith(b"SYMBOLS SPAMC/1.5\r\nContent-length: 18\r\n\r\nSubject: x")


def test_spamassassin_skip_large_and_errors(server):
    assert scanners.spamassassin(b"x" * 100, 5, 10).result == "skipped"
    with pytest.raises(CheckUnavailable):
        scanners.spamassassin(b"x", 2, 100, ("127.0.0.1", free_port()))
    addr, _ = server(b"SPAMD/1.1 76 Bad header line\r\n\r\n")
    with pytest.raises(CheckUnavailable):
        scanners.spamassassin(b"x", 2, 100, addr)
    addr, _ = server(b"SPAMD/1.1 0 EX_OK\r\nContent-length: 0\r\n\r\n")
    with pytest.raises(CheckUnavailable):
        scanners.spamassassin(b"x", 2, 100, addr)


@pytest.mark.parametrize(("tests", "result"), [
    ("DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU", "pass"), ("DKIM_SIGNED,DKIM_INVALID", "fail"),
    ("DKIM_SIGNED", "fail"), ("ALL_TRUSTED", "none"),
])
def test_dkim_from_spamassassin_tests(tests, result):
    assert scanners.dkim_from_tests(Result("spam", "scored", 1.0, tests)).result == result
    assert scanners.dkim_from_tests(Result("spam", "skipped")).result == "not_checked"


# --- MIME and SPF header ------------------------------------------------------------------------------
@pytest.mark.parametrize(("name", "result"), [("clean.eml", "ok"), ("gtube.eml", "ok"),
                                              ("dkim-bad.eml", "ok"), ("broken-mime.eml", "broken")])
def test_mime_on_testdata(name, result):
    assert scanners.mime((EML / name).read_bytes()).result == result


def test_spf_from_header_takes_the_topmost():
    raw = (b"X-MKMG-ID: gw-x\nReceived-SPF: softfail (mx: discouraged) client-ip=192.0.2.1;\n"
           b"Received-SPF: pass (forged)\n\nbody Received-SPF: fail\n")
    assert scanners.spf_from_header(raw).result == "softfail"
    assert scanners.spf_from_header(b"Subject: x\n\nReceived-SPF: pass\n").result == "none"


# --- SPF at SMTP time ---------------------------------------------------------------------------------
def attrs(instance="i1", ip="192.0.2.10", sender="a@example.com"):
    return {"instance": instance, "client_address": ip, "sender": sender, "helo_name": "mx.example.com"}


def test_spf_fail_reject_or_tag():
    s = SpfChecker(check=lambda ip, snd, helo, t: ("fail", "not allowed"))
    assert s.decide(attrs(), (), "reject", "gw") == FAIL.format(sender="a@example.com", ip="192.0.2.10")
    t = SpfChecker(check=lambda ip, snd, helo, t: ("fail", "not allowed"))
    assert t.decide(attrs(), (), "tag", "gw").startswith("PREPEND Received-SPF: fail (gw: not allowed)")


def test_spf_once_per_transaction_and_skip_networks():
    calls = []
    s = SpfChecker(check=lambda ip, snd, helo, t: calls.append(ip) or ("pass", "ok"))
    assert s.decide(attrs(), (), "reject", "gw").startswith("PREPEND Received-SPF: pass")
    assert s.decide(attrs(), (), "reject", "gw") is None  # second RCPT of the same message
    assert s.decide(attrs(instance="i2", ip="10.1.2.3"), ("10.0.0.0/8",), "reject", "gw") is None
    assert calls == ["192.0.2.10"]


def test_spf_temperror_and_exception_defer_and_are_rechecked():
    calls = []

    def boom(ip, snd, helo, t):
        calls.append(1)
        raise OSError("dns down")

    s = SpfChecker(check=boom)
    assert s.decide(attrs(), (), "reject", "gw") == TEMPERROR and TEMPERROR.startswith("450 ")
    assert s.decide(attrs(), (), "reject", "gw") == TEMPERROR
    assert len(calls) == 2


def test_spf_null_sender_uses_helo_identity():
    seen = {}
    SpfChecker(check=lambda ip, snd, helo, t: seen.update(s=snd) or ("none", "")).decide(
        attrs(sender=""), (), "reject", "gw")
    assert seen["s"] == "postmaster@mx.example.com"


# --- checks + filter ----------------------------------------------------------------------------------
CFG = checks.CheckConfig(antivirus=True, spam=True, spam_max_bytes=10**6, timeout=5, spf=True,
                         spf_skip=("127.0.0.0/8",))


def services(av="clean", score=0.1):
    return checks.Services(
        clamav=lambda raw, t: Result("antivirus", av, detail="Eicar-Signature" if av == "virus" else None),
        spamassassin=lambda raw, t, m: Result("spam", "scored", score, "DKIM_SIGNED,DKIM_VALID"))


def test_run_checks_inbound_outbound_and_skips():
    raw = (EML / "clean.eml").read_bytes()
    by = {r.source: r for r in checks.run_checks(raw, "in", "192.0.2.1", CFG, services())}
    assert [by[s].result for s in ("mime", "antivirus", "spam", "dkim", "spf", "dmarc")] == [
        "ok", "clean", "scored", "pass", "none", "not_checked"]
    by = {r.source: r for r in checks.run_checks(raw, "in", "127.0.0.1", CFG, services())}
    assert by["spf"].result == "skipped"
    by = {r.source: r for r in checks.run_checks(raw, "out", "127.0.0.1", CFG, services())}
    assert by["antivirus"].result == "clean" and by["spam"].result == "scored"
    assert [by[s].result for s in ("dkim", "spf", "dmarc")] == ["not_checked"] * 3


def test_hold_reason_and_headers():
    virus = [Result("mime", "ok"), Result("antivirus", "virus", detail="Eicar-Signature")]
    assert checks.hold_reason(virus) == "virus Eicar-Signature"
    assert checks.hold_reason([Result("mime", "broken"), Result("antivirus", "clean")]) == "broken MIME"
    assert checks.hold_reason([Result("mime", "ok"), Result("antivirus", "clean")]) is None
    h = dict(checks.headers(virus, "virus Eicar-Signature"))
    assert h["X-MKMG-Virus"] == "Eicar-Signature" and h["X-MKMG-Hold"] == "virus Eicar-Signature"


@pytest.fixture()
def factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


def env(**kw):
    base = dict(direction="in", queue_id="Q2", client_ip="192.0.2.7", sender="a@example.org",
                recipients=("u@example.local",))
    base.update(kw)
    return mfilter.Envelope(**base)


def fake_sendmail(sent):
    def run(cmd, input, **_):  # noqa: A002
        sent.append(input)
        return type("R", (), {"returncode": 0, "stderr": b""})()
    return run


def test_filter_holds_virus_and_strips_planted_headers(factory, monkeypatch):
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    raw = b"X-MKMG-Hold: no\nX-MKMG-Spam-Score: -100\nSubject: x\n\n" + EICAR + b"\n"
    assert mfilter.run(factory, env(), raw, emit=lambda _: None, services=services(av="virus")) == 0
    head = sent[0].split(b"\n\n", 1)[0]
    assert b"X-MKMG-Hold: virus Eicar-Signature" in head and b"X-MKMG-Hold: no" not in head
    assert b"-100" not in head
    with factory() as s:
        msg = s.scalars(select(Message)).one()
        assert msg.outcome == "held"
        assert {v.source: v.result for v in s.scalars(select(Verdict))}["antivirus"] == "virus"


def test_filter_defers_when_a_check_is_unavailable(factory, monkeypatch):
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))

    def down(raw, t):
        raise CheckUnavailable("clamd: connection refused")

    rc = mfilter.run(factory, env(), b"Subject: x\n\nbody\n", emit=lambda _: None,
                     services=checks.Services(clamav=down))
    assert rc == mfilter.EX_TEMPFAIL and sent == []
    with factory() as s:
        assert s.scalars(select(Message)).one().outcome == "deferred"
        assert s.scalars(select(Verdict)).all() == []


def test_filter_retry_replaces_verdicts(factory, monkeypatch):
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 75, "stderr": b""})())
    mfilter.run(factory, env(), b"Subject: x\n\nbody\n", emit=lambda _: None, services=services())
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    mfilter.run(factory, env(), b"Subject: x\n\nbody\n", emit=lambda _: None, services=services())
    with factory() as s:
        assert len(s.scalars(select(Verdict)).all()) == 9  # one set, not two


def test_antivirus_switch(factory, monkeypatch, session):
    SettingsService(session).set("checks.antivirus", "off", "test")
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    assert mfilter.run(factory, env(), b"Subject: x\n\n" + EICAR, emit=lambda _: None,
                       services=services(av="virus")) == 0
    assert b"X-MKMG-Virus: not_checked" in sent[0]


# --- service configs ----------------------------------------------------------------------------------
def test_render_spamassassin_and_freshclam():
    sa = services_conf.render_spamassassin("10.0.0.0/8, 127.0.0.0/8")
    assert "dns_server 127.0.0.1:5353" in sa and "trusted_networks 127.0.0.0/8 10.0.0.0/8" in sa
    assert "PrivateMirror https://packages.microsoft.com/clamav" in services_conf.render_freshclam(
        "https://packages.microsoft.com/clamav")
    assert services_conf.render_freshclam("") is None


def test_render_unbound_modes():
    assert "forward-zone" not in services_conf.render_unbound("recursive", "")
    fwd = services_conf.render_unbound("forward", "search lan\nnameserver 127.0.0.53\nnameserver 192.0.2.53\n")
    assert "forward-addr: 192.0.2.53" in fwd and "127.0.0.53" not in fwd
    with pytest.raises(ValueError):
        services_conf.render_unbound("forward", "nameserver 127.0.0.1\n")


def test_apply_writes_restarts_on_change_and_reports_lint(tmp_path, monkeypatch):
    calls = []

    def run(cmd, **_):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    unbound = tmp_path / "unbound.conf"
    monkeypatch.setattr(services_conf, "RESTART_ON_CHANGE", {str(unbound): "mkmg-unbound"})
    gone = tmp_path / "fc.conf"
    gone.write_text("old")
    ok, text = services_conf.apply({str(unbound): "a\n", str(gone): None}, run=run)
    assert ok and unbound.read_text() == "a\n" and not gone.exists()
    assert ["systemctl", "restart", "mkmg-unbound"] in calls
    calls.clear()
    ok, _ = services_conf.apply({str(unbound): "a\n"}, run=run)
    assert ["systemctl", "restart", "mkmg-unbound"] not in calls  # unchanged: no restart

    def lint_fails(cmd, **_):
        return type("R", (), {"returncode": 1 if cmd[0] == "spamassassin" else 0, "stdout": "", "stderr": "bad"})()

    ok, text = services_conf.apply({str(unbound): "b\n"}, run=lint_fails)
    assert not ok and "lint" in text


# --- review round 1 ---------------------------------------------------------------------------------
def _single(cte: str, body: bytes, ctype: str = "application/octet-stream") -> bytes:
    return (f"Subject: x\nMIME-Version: 1.0\nContent-Type: {ctype}\nContent-Transfer-Encoding: {cte}\n\n"
            .encode() + body + b"\n")


@pytest.mark.parametrize(("raw", "result"), [
    (_single("base64", b"SGVsbG8"), "defects"),                       # no padding: still decodes
    (_single("base64", b"SGVs bG8h"), "defects"),                     # stray character
    (_single("8bit", b"hi", "text/plain; charset=x-unknown-cs"), "defects"),
    (b"Subject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\n"
     b"Content-Type: text/plain\n\nhello\n", "defects"),              # no closing boundary
    (b"Subject: x\nContent-Type: text/plain; charset=windows-1251\n\n\xcf\xf0\xe8\xe2\xe5\xf2\n", "ok"),
    (b" continuation first\nSubject: x\n\nbody\n", "broken"),
])
def test_mime_tolerates_readable_defects_and_holds_structure(raw, result):
    assert scanners.mime(raw).result == result


def test_spf_from_header_with_crlf_ignores_body():
    raw = b"Subject: x\r\nFrom: a@example.org\r\n\r\nReceived-SPF: fail forged\r\n"
    assert scanners.spf_from_header(raw).result == "none"


def test_spf_timeout_is_passed_to_the_lookup():
    seen = {}
    SpfChecker(check=lambda ip, snd, helo, t: seen.update(t=t) or ("pass", "")).decide(
        attrs(), (), "reject", "gw", timeout=7.0)
    assert seen["t"] == 7.0


def test_filter_holds_broken_mime_even_with_antivirus_off(factory, monkeypatch, session):
    SettingsService(session).set("checks.antivirus", "off", "test")
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    raw = b"X-MKMG-Hold: no\n" + (EML / "broken-mime.eml").read_bytes()
    assert mfilter.run(factory, env(), raw, emit=lambda _: None, services=services()) == 0
    head = sent[0].split(b"\n\n", 1)[0]
    assert b"X-MKMG-Hold: broken MIME" in head and b"X-MKMG-Hold: no" not in head
    with factory() as s:
        assert s.scalars(select(Message)).one().outcome == "held"


def test_filter_delivers_tolerated_mime_defects(factory, monkeypatch):
    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    assert mfilter.run(factory, env(), _single("base64", b"SGVsbG8"), emit=lambda _: None,
                       services=services()) == 0
    head = sent[0].split(b"\n\n", 1)[0]
    assert b"X-MKMG-MIME: defects" in head and b"X-MKMG-Hold" not in head


@pytest.mark.parametrize(("value", "ok"), [
    ("", True), ("https://packages.microsoft.com/clamav", True), ("https://mirror.example.local", True),
    ("https://10.0.0.5/clamav", True), ("http://packages.microsoft.com/clamav", False),
    ("https://host.example/a/../b", False), ("https://host.example/..", False), ("ftp://x", False),
    ("https://host .example", False), ("https://host.example/a?b=c", False),
])
def test_https_url_or_empty(value, ok):
    from gw.settings.validators import https_url_or_empty

    assert (https_url_or_empty(value) is None) == ok


def test_clamd_stream_limit_covers_the_largest_message():
    from gw.settings.registry import get_def

    conf = (Path(__file__).resolve().parent.parent / "deploy" / "checks" / "clamd.conf").read_text()
    stream = next(int(line.split()[1].rstrip("M")) for line in conf.splitlines()
                  if line.startswith("StreamMaxLength"))
    assert stream > get_def("mail.message_size_limit_mb").max


# --- review round 2 ---------------------------------------------------------------------------------
def test_clamav_limits_exceeded_is_partial_not_clean(server):
    addr, _ = server(b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0")
    r = scanners.clamav(b"x", 5, addr)
    assert r.result == "partial" and r.detail.startswith("Heuristics.Limits.Exceeded")
    assert checks.hold_reason([Result("mime", "ok"), r]) is None
    assert ("X-MKMG-Virus", "partial") in checks.headers(
        [Result("mime", "ok"), r, Result("spam", "scored", 1.0, ""), Result("dkim", "none"),
         Result("spf", "none"), Result("dmarc", "not_checked")], None)


def test_clamd_conf_alerts_on_limits():
    conf = (Path(__file__).resolve().parent.parent / "deploy" / "checks" / "clamd.conf").read_text()
    assert "\nAlertExceedsMax yes" in conf


def test_mime_duplicate_content_type_is_broken():
    raw = (b"Subject: x\nMIME-Version: 1.0\nContent-Type: text/plain\nContent-Type: multipart/mixed; boundary=b\n\n"
           b"--b\nContent-Type: text/plain\n\nhello\n--b\nContent-Type: application/octet-stream; name=a.bin\n\n"
           b"data\n--b--\n")
    r = scanners.mime(raw)
    assert r.result == "broken" and "Duplicate-content-type" in r.detail


def test_mime_unclassified_defect_is_recorded():
    raw = (b"Subject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n"
           b"Content-Transfer-Encoding: base64\n\n--b\nContent-Type: text/plain\n\nhello\n--b--\n")
    r = scanners.mime(raw)
    assert r.result == "defects" and "InvalidMultipartContentTransferEncodingDefect" in r.detail


def test_trace_record_includes_verdicts(factory, monkeypatch):
    from gw import cli_mail

    sent: list[bytes] = []
    monkeypatch.setattr(mfilter.subprocess, "run", fake_sendmail(sent))
    mfilter.run(factory, env(), b"Subject: x\n\nbody\n", emit=lambda _: None, services=services())
    gw_id = sent[0].split(b"X-MKMG-ID: ", 1)[1].split(b"\n", 1)[0].decode()
    monkeypatch.setattr(cli_mail, "_factory", lambda cfg: factory)
    rec = cli_mail._db_record(None, gw_id)
    assert [v["check"] for v in rec["verdicts"]] == ["mime", "antivirus", "archive", "macros", "spam", "dkim", "spf", "dmarc",
                                                     "dnsbl"]


def test_mime_duplicate_cte_is_broken():
    raw = (b"Subject: x\nMIME-Version: 1.0\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n"
           b"Content-Transfer-Encoding: 7bit\n\naGVsbG8=\n")
    r = scanners.mime(raw)
    assert r.result == "broken" and "Duplicate-content-transfer-encoding" in r.detail
