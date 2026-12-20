"""Stage 6 (ADR-0014): DKIM signing, disclaimer, notify / bcc, external recipients, routes, rate limit."""

from __future__ import annotations

import dkim
import pytest
from sqlalchemy import select

from gw.db.models_rules import ActionLog
from gw.mail import dkim_sign, policy, postfix
from gw.rules import modify, store
from gw.settings import SettingsService
from gw.settings import validators as v
from rules_support import Sendmail, env, run

OUT_RAW = (b"From: User <u@example.local>\nTo: <partner@example.org>\nSubject: claude out\n"
           b"Date: Sun, 20 Dec 2026 10:00:00 +0300\nMessage-ID: <claude-1@example.local>\n\nhello\n")


@pytest.fixture()
def ours(starter):
    s = SettingsService(starter)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("mail.hostname", "gw.example.local", "test")
    return starter


@pytest.fixture()
def key_dir(tmp_path, monkeypatch):
    d = tmp_path / "dkim"
    record = dkim_sign.generate("claude", 2048, d)
    monkeypatch.setattr(dkim_sign, "DKIM_DIR", d)
    return d, record.encode()


def _delivered(sm: Sendmail) -> list[bytes]:
    return [body for cmd, body in sm.calls if cmd[cmd.index("-f") + 1] != ""]


# --- DKIM ----------------------------------------------------------------------------------------------------
def test_outgoing_mail_is_signed_and_verifies_on_the_wire(ours, factory, monkeypatch, vault, key_dir):
    _d, record = key_dir
    s = SettingsService(ours)
    s.set("dkim.selector", "claude", "test")
    s.set("dkim.sign", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                         sender="u@example.local"))
    assert rc == 0
    (body,) = _delivered(sm)
    assert body.startswith(b"DKIM-Signature:") and b"d=example.local" in body and b"s=claude" in body
    wire = body.replace(b"\n", b"\r\n")  # Postfix sends CRLF
    assert dkim.verify(wire, dnsfunc=lambda name, timeout=5: record)


def test_inbound_mail_is_never_signed(ours, factory, monkeypatch, vault, key_dir):
    s = SettingsService(ours)
    s.set("dkim.selector", "claude", "test")
    s.set("dkim.sign", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("u@example.local"))
    assert rc == 0 and not any(b.startswith(b"DKIM-Signature") for b in _delivered(sm))


def test_foreign_from_domain_is_not_signed(ours, factory, monkeypatch, vault, key_dir):
    s = SettingsService(ours)
    s.set("dkim.selector", "claude", "test")
    s.set("dkim.sign", "on", "test")
    raw = OUT_RAW.replace(b"u@example.local>", b"u@other.org>")
    rc, sm = run(factory, monkeypatch, vault, raw, env("partner@example.org", direction="out"))
    assert rc == 0 and not _delivered(sm)[0].startswith(b"DKIM-Signature")


def test_signing_on_without_a_key_defers(ours, factory, monkeypatch, vault, tmp_path):
    monkeypatch.setattr(dkim_sign, "DKIM_DIR", tmp_path / "none")
    SettingsService(ours).set("dkim.sign", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                         sender="u@example.local"))
    assert rc == 75 and not sm.calls  # waits in the queue, never leaves unsigned


def test_signing_off_by_default(ours, factory, monkeypatch, vault):
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                         sender="u@example.local"))
    assert rc == 0 and not _delivered(sm)[0].startswith(b"DKIM-Signature")


def test_imported_pkcs8_key_is_accepted(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "imp.key").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    class S:
        values = {"dkim.sign": "on", "dkim.sign_all": "on", "mail.relay_domains": "example.local",
                  "dkim.selector": "imp"}

        def get(self, k):
            return self.values[k]

    signer = dkim_sign.Signer.load(S(), tmp_path)
    assert signer.sign(OUT_RAW).startswith(b"DKIM-Signature")


# --- disclaimer ----------------------------------------------------------------------------------------------
def test_disclaimer_plain_html_and_signed():
    plain, changed = modify.add_disclaimer(b"Subject: s\nContent-Type: text/plain\n\nhello\n", "Claude notice")
    assert changed and b"Claude notice" in plain and b"hello" in plain
    html = (b"Subject: s\nMIME-Version: 1.0\nContent-Type: text/html\n\n<html><body><p>hi</p></body></html>\n")
    out, changed = modify.add_disclaimer(html, "<b>x</b> & y")
    assert changed and b"mkmg-disclaimer" in out and b"&lt;b&gt;x&lt;/b&gt; &amp; y" in out.replace(b"=\n", b"")
    signed = (b"Subject: s\nMIME-Version: 1.0\nContent-Type: multipart/signed; boundary=b; "
              b"protocol=\"application/pkcs7-signature\"\n\n--b\nContent-Type: text/plain\n\nhi\n--b--\n")
    assert modify.add_disclaimer(signed, "x") == (signed, False)


def test_disclaimer_only_on_outgoing_to_external(ours, factory, monkeypatch, vault):
    store.add_missing(ours, store.starter_text(), "test", apply=True)  # no-op: the starter set is complete
    text = store.export_rules(ours).replace("enabled: false\n  from:\n  - disclaimer-senders",
                                            "enabled: true\n  from:\n  - disclaimer-senders")
    import yaml

    data = yaml.safe_load(text)
    for g in data["groups"]:
        if g["name"] == "disclaimer-senders":
            g["items"] = [{"type": "domain", "value": "example.local"}]
    for r in data["rules"]:
        if r["name"] == "Disclaimer":
            r["enabled"] = True
    store.import_rules(ours, yaml.safe_dump(data, sort_keys=False), "test", apply=True)
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", "colleague@example.local",
                                                         direction="out", sender="u@example.local"))
    assert rc == 0
    by_rcpt = {tuple(cmd[cmd.index("--") + 1:]): body for cmd, body in sm.calls}
    assert b"intended only for the named recipients" in by_rcpt[("partner@example.org",)]
    assert b"intended only" not in by_rcpt[("colleague@example.local",)]
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("u@example.local", sender="partner@example.org"))
    assert b"intended only" not in sm.calls[0][1]  # inbound: never


# --- notify / bcc ---------------------------------------------------------------------------------------------
NOTIFY_RULES = """
groups: []
rules:
  - name: Claude watch
    direction: out
    priority: 50
    actions:
      - {type: notify, to: __SENDER__}
      - {type: notify, to: __ADMIN__}
      - {type: bcc, to: archive@example.local, original: true}
      - {type: header, field: X-Claude, value: changed}
"""


def test_notify_and_bcc_are_sent_once_even_on_retry(session, factory, monkeypatch, vault):
    s = SettingsService(session)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("notify.admin_address", "admin@example.local", "test")
    store.import_rules(session, NOTIFY_RULES, "test", apply=True)
    sm = Sendmail(fail_on=4)  # notices and copy go first, then the delivery fails: exit 75, Postfix retries
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                         sender="u@example.local"), sm=sm)
    assert rc == 75
    rc, sm2 = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                          sender="u@example.local"))
    assert rc == 0
    targets = [c[c.index("--") + 1:] for c, _ in sm.calls + sm2.calls]
    assert targets.count(["u@example.local"]) == 1 and targets.count(["admin@example.local"]) == 1
    assert targets.count(["archive@example.local"]) == 1 and targets.count(["partner@example.org"]) == 2
    copy = next(b for c, b in sm.calls if c[-1] == "archive@example.local")
    assert b"X-Claude" not in copy  # the original, not the changed message
    notice = next(b for c, b in sm.calls if c[-1] == "u@example.local")
    assert b"Claude watch" in notice and b"claude out" in notice and b"hello" not in notice  # no message body
    with factory() as s2:
        assert len(s2.scalars(select(ActionLog).where(ActionLog.action.in_(("notify", "bcc")))).all()) == 3


def test_notify_admin_skipped_without_address(session, factory, monkeypatch, vault):
    SettingsService(session).set("mail.relay_domains", "example.local", "test")
    store.import_rules(session, NOTIFY_RULES, "test", apply=True)
    rc, sm = run(factory, monkeypatch, vault, OUT_RAW, env("partner@example.org", direction="out",
                                                         sender="u@example.local"))
    assert rc == 0 and not any(c[-1] == "admin@example.local" for c, _ in sm.calls)


def test_bad_side_actions_are_refused():
    from gw.rules.engine import RuleError, check_actions

    for bad in ([{"type": "notify", "to": "nobody"}], [{"type": "bcc", "to": "__SENDER__"}],
                [{"type": "disclaimer", "text": " "}]):
        with pytest.raises(RuleError):
            check_actions(bad)


# --- routes, rate limit ---------------------------------------------------------------------------------------
def test_transports_validated_and_rendered(session):
    assert v.transports("example.local=[10.0.0.5]:25, sub.example.local=[mx.example.local]") is None
    for bad in ("example.local", "example.local=10.0.0.5", "a=[x]:99999", "example.local=[a],example.local=[b]"):
        assert v.transports(bad) is not None, bad
    s = SettingsService(session)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("mail.inbound_next_hop", "[10.0.0.5]:25", "test")
    s.set("mail.transports", "example.local=[10.0.0.6]:2525", "test")
    files = postfix.render(postfix.MailSettings.from_service(s), "gw.example.local")
    assert "example.local relay:[10.0.0.6]:2525" in files[postfix.TRANSPORT]
    assert "transport_maps = texthash:/etc/postfix/mkmg_transport" in files["main.cf"]
    s.set("mail.transports", "", "test")
    main_cf = postfix.render(postfix.MailSettings.from_service(s), "gw.example.local")["main.cf"]
    (line,) = [x for x in main_cf.splitlines() if x.startswith("transport_maps")]
    assert line.strip() == "transport_maps =" and "mkmg_transport" not in main_cf


def test_rate_limit_per_sender_domain_on_port_26(session, factory):
    SettingsService(session).set("out.rate_limit_per_domain", 2, "test")
    clock = [1000.0]
    pol = policy.Policy(factory, "/nonexistent", clock=lambda: clock[0])

    def ask(instance, sender="u@example.local"):
        return pol.decide({"protocol_state": "RCPT", "server_port": "26", "sender": sender,
                           "recipient": "x@example.org", "instance": instance})

    assert ask("m1") == policy.DUNNO and ask("m1") == policy.DUNNO  # 2nd recipient of m1: still one message
    assert ask("m2") == policy.DUNNO
    assert ask("m3").startswith("450 4.7.1")
    assert ask("m4", sender="x@other.local") == policy.DUNNO  # another domain has its own count
    clock[0] += 61
    assert ask("m5") == policy.DUNNO  # a minute later


def test_rate_limit_forgets_quiet_domains(session, factory):
    SettingsService(session).set("out.rate_limit_per_domain", 2, "test")
    clock = [1000.0]
    pol = policy.Policy(factory, "/nonexistent", clock=lambda: clock[0])
    for i in range(50):
        pol.decide({"protocol_state": "RCPT", "server_port": "26", "sender": f"u@d{i}.example.local",
                    "recipient": "x@example.org", "instance": f"i{i}"})
    assert len(pol._sent) == 50
    clock[0] += 120
    pol.decide({"protocol_state": "RCPT", "server_port": "26", "sender": "u@new.example.local",
                "recipient": "x@example.org", "instance": "fresh"})
    assert list(pol._sent) == ["new.example.local"]


def test_resigning_replaces_our_own_signature(tmp_path):
    record = dkim_sign.generate("claude", 1024, tmp_path)

    class S:
        values = {"dkim.sign": "on", "dkim.sign_all": "on", "mail.relay_domains": "example.local",
                  "dkim.selector": "claude"}

        def get(self, k):
            return self.values[k]

    signer = dkim_sign.Signer.load(S(), tmp_path)
    foreign = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.local; s=other; b=abc\n"
    twice = signer.sign(signer.sign(foreign + OUT_RAW))
    assert twice.count(b"s=claude;") == 1 and b"s=other" in twice
    assert dkim.verify(twice.replace(b"\n", b"\r\n"), dnsfunc=lambda name, timeout=5: record.encode())


def test_keygen_refuses_float_bits(tmp_path):
    from gw import rootreq

    with pytest.raises(rootreq.RequestError):
        rootreq.check("dkim-keygen", {"selector": "mkmg", "bits": 1024.0})
    with pytest.raises(dkim_sign.DkimError):
        dkim_sign.generate("mkmg", 1024.0, tmp_path)


def test_disclaimer_unknown_charset_reports_no_change():
    raw = b"Subject: s\nContent-Type: text/plain; charset=x-claude-unknown\n\nhello\n"
    assert modify.add_disclaimer(raw, "text") == (raw, False)


def test_rule_list_shows_no_raw_action_codes(engine, starter, vault, tmp_path):
    from console_support import add_users, login, make_client

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    page = client.get("/rules").text
    assert "Уведомить" in page and "Дисклеймер" in page
    import re as _re

    cells = " ".join(_re.findall(r"<td[^>]*>(.*?)</td>", page, _re.S))
    assert not _re.search(r"(?<![\w-])(notify|disclaimer|bcc)(?![\w-])", cells)


# --- console ---------------------------------------------------------------------------------------------------
def test_console_dkim_tab_keygen_and_rule_side_actions(engine, starter, vault, tmp_path):
    import json

    from console_support import add_users, csrf, login, make_client
    from gw.db.models_rules import Rule

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    for tab in ("dkim", "transports"):
        assert client.get(f"/config/mailproxy?tab={tab}").status_code == 200
    page = client.get("/config/mailproxy?tab=dkim").text
    assert "Создать ключ" in page  # no key yet for the selector
    token = csrf(client, "/config/mailproxy?tab=dkim")
    r = client.post("/config/dkim/keygen", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    (req,) = (tmp_path / "data" / "requests").glob("*.json")
    body = json.loads(req.read_text())
    assert body["kind"] == "dkim-keygen" and body["args"] == {"selector": "mkmg", "bits": 2048}
    for name, data in (("claude-disc", {"type": "disclaimer", "text": "Claude text", "separator": "1"}),
                       ("claude-tell", {"type": "notify", "target": "__SENDER__"}),
                       ("claude-copy", {"type": "bcc", "to": "archive@example.local", "original": "1"})):
        r = client.post("/objects/action", data={"csrf": token, "name": name, **data}, follow_redirects=False)
        assert r.status_code == 303, r.text[:400]
    r = client.post("/rules", data={"csrf": token, "action": "create", "name": "claude-side", "direction": "out"},
                    follow_redirects=False)
    rid = int(r.headers["location"].split("id=")[1].split("&")[0])
    for name in ("claude-disc", "claude-tell", "claude-copy"):
        client.post("/rules", data={"csrf": token, "action": "add", "id": str(rid), "field": "actions",
                                    "name": name})
    starter.expire_all()
    rule = starter.get(Rule, rid)
    assert rule.body["actions"] == ["claude-disc", "claude-tell", "claude-copy"]
    page = client.get(f"/rules?id={rule.id}").text
    assert "archive@example.local" in page and "Claude text" in page
    assert "Claude text" in client.get("/objects/action").text
    login(client, "claude-audit")
    r = client.post("/config/dkim/keygen", data={"csrf": csrf(client, "/dashboard")})
    assert r.status_code == 403
