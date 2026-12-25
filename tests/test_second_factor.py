"""The second factor of the console through MK 2FA (ADR-0047)."""

from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import select

from console_support import PASSWORD, add_users, csrf, login, make_client
from gw import backup_db, mfa, rootreq
from gw.db.models import Audit
from gw.db.models_console import ConsoleUser, WebSession
from gw.settings import SettingsService
from gw.web import auth
from mfa_support import FakeMfa

NAME, SECOND = "claude-admin", "/login/second"
DOWN = mfa.MfaError("down", "timeout")


@pytest.fixture()
def fake():
    return FakeMfa()


@pytest.fixture()
def client(engine, session, vault, tmp_path, fake):
    add_users(session)
    SettingsService(session).set("mfa.url", "https://2fa.example.local", "test")
    secret = tmp_path / "mfa.secret"
    secret.write_text("mfa_claude-secret\n")
    auth.update_user(session, NAME, "test", second_factor=True)
    c, _host = make_client(engine, vault, tmp_path, mfa_call=fake, mfa_secret_file=str(secret))
    c.secret = secret
    return c


def go(c, path=SECOND):
    return c.get(path, follow_redirects=False)


def signed_in(session) -> bool:
    session.expire_all()
    return session.scalars(select(WebSession)).first() is not None


def reasons(session) -> list:
    session.expire_all()
    rows = session.scalars(select(Audit).where(Audit.action.like("login.%")).order_by(Audit.id))
    return [(r.action, json.loads(r.new_value).get("reason")) for r in rows]


def test_the_button_in_express(client, session, fake):
    r = login(client, NAME, lang="ru")
    assert r.status_code == 303 and r.headers["location"] == SECOND
    assert "mkmg_session" not in r.cookies and not signed_in(session)
    assert reasons(session) == [("login.password", None)]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/login/second" in cookie
    assert go(client, "/dashboard").headers["location"].startswith("/login")
    page = go(client)
    assert 'http-equiv="refresh" content="3"' in page.text and "Express" in page.text
    assert fake.last["username"] == NAME and fake.last["client_ip"]
    fake.last["status"] = "approved"
    r = go(client)
    assert r.status_code == 303 and signed_in(session) and client.get("/dashboard").status_code == 200
    assert reasons(session)[1:] == [("login.ok", None)]
    assert go(client).headers["location"] == "/login?out=1"  # used up


def test_the_code(client, session, fake):
    fake.first = "pending_code"
    login(client, NAME)
    page = go(client).text
    assert 'name="code"' in page and "http-equiv" not in page
    for typed, text in (("abc", "Type the digits"), ("000000", "does not fit")):
        assert client.post(SECOND, data={"code": typed}, follow_redirects=False).status_code == 303
        assert text in go(client).text and text not in go(client).text  # said once
    assert not any(c[2] == {"code": "abc"} for c in fake.calls) and not signed_in(session)
    r = client.post(SECOND, data={"code": " 123 456 "}, follow_redirects=False)
    assert r.status_code == 303 and signed_in(session)


def test_no_codes_left_and_denied_count_as_a_wrong_password(client, session, fake):
    SettingsService(session).set("web.login_max_failures", 3, "test")
    fake.first, fake.tries = "pending_code", 1
    login(client, NAME)
    r = client.post(SECOND, data={"code": "000000"})
    assert r.status_code == 401 and "not confirmed" in r.text
    fake.first = "pending_push"
    for _ in range(2):  # a right password in between does not start the count again
        login(client, NAME)
        fake.last["status"] = "denied"
        assert go(client).status_code == 401
    assert login(client, NAME).status_code == 401 and not signed_in(session)
    session.expire_all()
    assert auth.get_user(session, NAME).locked_until is not None
    assert [r for r in reasons(session) if r[0] != "login.password"][:3] == [("login.failed", "second_factor")] * 3


def test_wrong_codes_lock_the_account_whatever_mk_2fa_says(client, session, fake):
    SettingsService(session).set("web.login_max_failures", 3, "test")
    fake.first, fake.tries = "pending_code", 99
    for _ in range(3):  # a new attempt each time
        login(client, NAME)
        r = client.post(SECOND, data={"code": "000000"}, follow_redirects=False)
        client.post(SECOND + "/cancel") if r.status_code == 303 else None
    assert r.status_code == 401 and "locked" in r.text and fake.last["status"] == "cancelled"
    assert login(client, NAME).status_code == 401


def test_the_secret_changed_meanwhile(client, session, fake):
    login(client, NAME)
    fake.fail = [(401, {"error": {"code": "unauthorized"}}, 0)]
    r = go(client)
    assert r.status_code == 401 and "does not answer" in r.text and not signed_in(session)


@pytest.mark.parametrize(("answer", "status", "text", "reason"), [
    ([DOWN, DOWN], 503, "does not answer", "mfa_down"),
    ([(503, {}, 0), (503, {}, 0)], 503, "does not answer", "mfa_down"),
    ([(401, {}, 0)], 503, "does not answer", "mfa_down"),
    ([(403, {}, 0)], 401, "Ask your administrator", "mfa_refused"),
    ([(429, {}, 9)], 503, "Too many requests", "mfa_busy"),
    ([(201, {"challenge_id": "../x", "status": "pending_push"}, 0)], 503, "does not answer", "mfa_down"),
    ([(201, {"challenge_id": "x", "status": "approved"}, 0)], 503, "does not answer", "mfa_down")])
def test_no_way_in_without_mk_2fa(client, session, fake, answer, status, text, reason):
    fake.fail = answer
    r = login(client, NAME)
    assert r.status_code == status and text in r.text and not signed_in(session)
    assert reasons(session) == [("login.failed", reason)]
    assert auth.get_user(session, NAME).failed_logins == 0  # not the fault of the person


def test_a_wrong_password_sends_nothing_to_mk_2fa(client, fake):
    assert login(client, NAME, "wrong-password-x").status_code == 401
    assert login(client, "claude-audit").status_code == 303  # no second factor: as before
    assert fake.calls == []


def test_a_lost_answer_is_asked_for_again_under_the_same_key(client, session, fake):
    fake.lose = 1
    assert login(client, NAME).status_code == 303 and len(fake.items) == 1  # one push
    fake.last["status"] = "approved"
    fake.fail = [(200, {"status": "approved"}, 0), DOWN, DOWN]
    assert "does not answer" in go(client).text and not signed_in(session)
    assert go(client).status_code == 303 and signed_in(session)
    assert len({c[3] for c in fake.calls if c[1].endswith("/consume")}) == 1


def test_a_result_taken_with_both_answers_lost_still_lets_in(client, session, fake):
    login(client, NAME)
    fake.last["status"] = "approved"
    real = fake._do

    def lossy(method, parts, body):
        out = real(method, parts, body)
        if parts[1:] == ["consume"]:
            fake.answers[fake.calls[-1][3]] = out
            fake.fail = [DOWN]
            raise DOWN
        return out

    fake._do = lossy
    assert go(client).status_code == 200 and fake.last["status"] == "consumed"
    assert go(client).status_code == 303 and signed_in(session)


@pytest.mark.parametrize("change", ["name", "context", "status"])
def test_only_this_person_and_this_attempt(client, session, fake, change):
    login(client, NAME)
    fake.last["status"] = "approved"
    good = {"status": "consumed", "username": NAME, "context": fake.last["context"]}
    bad = {"name": {"username": "ivanov"}, "context": {"context": "x"}, "status": {"status": "approved"}}[change]
    fake.fail = [(200, {"status": "approved"}, 0), (200, good | bad, 0)]
    assert go(client).status_code == 401 and not signed_in(session)


@pytest.mark.parametrize("state", ["expired", "cancelled", "consumed", "odd"])
def test_other_states_start_again(client, session, fake, state):
    login(client, NAME)
    fake.last["status"] = state
    r = go(client)
    assert r.status_code == 401 and "Sign in again" in r.text and not signed_in(session)


@pytest.mark.parametrize("change", [{"password": PASSWORD + "2"}, {"enabled": False}, {"role": "audit"},
                                    {"mfa_login": "other"}])
def test_an_account_changed_meanwhile(client, session, fake, change):
    auth.add_user(session, "claude-second", "admin", PASSWORD, "test")
    login(client, NAME)
    auth.update_user(session, NAME, "test", **change)
    fake.last["status"] = "approved"
    assert go(client).status_code == 401 and not signed_in(session)


def test_an_account_locked_meanwhile(client, session, fake):
    SettingsService(session).set("web.login_max_failures", 3, "test")
    login(client, NAME)
    for _ in range(3):
        auth.login_console(session, NAME, "wrong")
    fake.last["status"] = "approved"
    assert go(client).status_code == 401 and not signed_in(session)


def test_cancel_and_a_new_attempt_end_the_old_one(client, fake):
    login(client, NAME)
    login(client, NAME)
    first, second = fake.items.values()
    assert (first["status"], second["status"]) == ("cancelled", "pending_push")
    assert first["context"] != second["context"]
    r = client.post(SECOND + "/cancel", follow_redirects=False)
    assert r.status_code == 303 and second["status"] == "cancelled"
    assert go(client).headers["location"] == "/login?out=1"


def test_an_attempt_ends_by_itself():
    t = [0.0]
    store = mfa.Attempts(lambda: t[0])

    def one(name):
        return mfa.Attempt(name, "", name, "en", "", "", t[0] + mfa.LIFE)

    token, _ = store.add(one("a"))
    assert store.get(token) and store.get(None) is None and store.get("x") is None
    t[0] = mfa.LIFE
    assert store.get(token) is None
    for i in range(mfa.MAX_ATTEMPTS + 5):
        store.add(one(f"u{i}"))
    assert len(store._rows) == mfa.MAX_ATTEMPTS


def test_one_login_in_all_its_forms():
    assert mfa.same_person("CORP\\Ivanov", "ivanov@corp.example")
    assert not mfa.same_person("ivanov", "ivanov2") and not mfa.same_person("", "")
    assert not mfa.same_person("@x", "@x")


# --- the console --------------------------------------------------------------------------------------
def test_accounts_and_the_tab(client, session, fake, tmp_path):
    login(client, NAME)
    fake.last["status"] = "approved"
    go(client)
    tab = "/config/users?tab=mfa"

    def post(path=tab, **data):
        return client.post(path, data={"csrf": csrf(client, tab), **data}, follow_redirects=False)

    assert post(action="mfa_check").status_code == 200 and "are right" in post(action="mfa_check").text
    for answer, text in (((401, {}, 0), "refuses this gateway"), ((404, {"x": 1}, 0), "does not answer"),
                         ((200, {}, 0), "does not answer"), (DOWN, "timeout")):
        fake.fail = [answer]
        r = post(action="mfa_check")
        assert r.status_code == 400 and text in r.text
    assert "mfa_claude-secret" not in client.get(tab).text
    assert post(action="mfa_secret", secret="mfa_new-secret").status_code == 303
    (req,) = rootreq.dirs(str(tmp_path / "data"))[0].glob("*.json")
    assert json.loads(req.read_text())["args"] == {"secret": "mfa_new-secret"}
    assert post(action="mfa_secret", secret="with space").status_code == 400
    who = {"action": "update", "name": "claude-audit", "role": "audit", "enabled": "1"}
    assert post("/config/users", **who, second_factor="1", mfa_login="CORP\\ivanov").status_code == 303
    session.expire_all()
    u = auth.get_user(session, "claude-audit")
    assert u.second_factor and u.mfa_login == "CORP\\ivanov"
    assert post("/config/users", **who, second_factor="1", mfa_login="a b").status_code == 400
    client.secret.write_text("")  # not set up: nobody new, but who has it keeps it
    page = client.get(tab).text
    assert "cannot sign in until" in page and "claude-audit" in page
    assert post("/config/users", **who, second_factor="1").status_code == 303
    who["name"], who["role"] = "claude-helpdesk", "helpdesk"
    assert post("/config/users", **who, second_factor="1").status_code == 400
    other, _ = login(client, "claude-qmanager"), None
    assert other.status_code == 303 and client.get(tab).status_code == 403


def test_turned_off_on_the_server(client, session, fake, monkeypatch, capsys):
    import argparse

    from gw import cli_console

    monkeypatch.setattr(cli_console, "_session", lambda _cfg: session)
    args = argparse.Namespace(name=NAME, role=None, enable=False, disable=False, no_second_factor=True, actor="t")
    assert cli_console.cmd_users_set(None, args) == 0
    assert login(client, NAME).status_code == 303 and fake.calls == []


@pytest.mark.parametrize("bad", ["", "short", "with space inside", "две-буквы-и-ещё", "a" * 513, "a\r\nX: y1234", 5])
def test_the_secret_goes_into_a_header(bad):
    with pytest.raises(rootreq.RequestError):
        rootreq.check("mfa-secret", {"secret": bad})


def test_a_backup_keeps_the_second_factor(session, client):
    db = json.loads(json.dumps(backup_db.export(session)))
    auth.update_user(session, NAME, "test", second_factor=False)
    login(client, NAME)
    assert signed_in(session)
    users = db["users"]
    backup_db._users(session, users, "test")
    session.commit()
    assert not signed_in(session)  # opened by the password alone
    row = session.scalars(select(Audit).where(Audit.action == "user.set").order_by(Audit.id.desc())).first()
    assert (row.old_value, row.new_value) == ("admin enabled=True", "admin enabled=True second_factor")
    assert auth.get_user(session, NAME).second_factor
    for u in users:  # as an older release wrote it
        del u["second_factor"], u["mfa_login"]
    backup_db._users(session, users, "test")
    assert auth.get_user(session, NAME).second_factor
    assert session.query(ConsoleUser).count() == 4


# --- the real client ----------------------------------------------------------------------------------
def test_over_tls(tmp_path):
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(UTC)
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    crt = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
           .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
           .sign(key, hashes.SHA256())).public_bytes(serialization.Encoding.PEM)
    pem = tmp_path / "s.pem"
    pem.write_bytes(crt + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    seen, plan = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers["Authorization"]))
            code, headers, body = plan.pop(0)
            self.send_response(code)
            for k, val in headers.items():
                self.send_header(k, val)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"https://localhost:{server.server_port}{mfa.API}"
        cfg = mfa.Config(url, crt.decode(), 5, "mfa_s")
        plan[:] = [(404, {}, b'{"error": {"code": "not_found"}}')]
        mfa.check(cfg)
        assert seen[0][0].startswith(mfa.API + "/challenges/mkmg-check-") and seen[0][1] == "Bearer mfa_s"
        for answer in ((302, {"Location": url + "/else"}, b"{}"), (404, {}, b"<html>not found</html>"),
                       (200, {}, b"[]"), (200, {}, b'"' + b"a" * mfa.MAX_ANSWER + b'"')):
            seen.clear()
            plan[:] = [answer]
            with pytest.raises(mfa.MfaError):
                mfa.check(cfg)
            assert len(seen) == 1  # a redirect is not followed
        plan[:] = [(429, {"Retry-After": "7"}, b"{}")]
        assert mfa.request(cfg, "GET", "/x") == (429, {}, 7)
        seen.clear()
        with pytest.raises(mfa.MfaError, match="certificate"):
            mfa.request(mfa.Config(url, "", 5, "mfa_s"), "GET", "/x")
        assert not seen  # an unknown server never sees the secret
        with pytest.raises(mfa.MfaError) as e:
            mfa.request(mfa.Config(url, crt.decode(), 5, "bad\nsecret"), "GET", "/x")
        assert "secret" not in str(e.value)
    finally:
        server.shutdown()
        server.server_close()
