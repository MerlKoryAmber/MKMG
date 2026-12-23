"""Server console (ADR-0030): who may open it, tickets, limits, what is carried and what is recorded."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time

import pytest
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from console_support import add_users, csrf, login, make_client
from gw import terminal
from gw.db.models import Audit
from gw.settings import SettingsService
from gw.web import pages_terminal

ORIGIN = {"origin": "https://testserver"}
# @xterm/xterm 5.5.0 and @xterm/addon-fit 0.10.0 without the source map line
LIBRARY = {
    "xterm.js": "7a88e46a58847d3f17109e3d48cc8aa056a01997d00ceb76035f63370712d858",
    "xterm.css": "ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6",
    "addon-fit.js": "3e9ae6f6965ee1269d5574b905cf1bf559c2f44c784255b0034a71387e7719c9",
}


class Login:
    """The root end: says "login: ", then echoes frames; "exit" ends it."""

    def __init__(self) -> None:
        self.heads: list[dict] = []
        self.got: list[tuple[bytes, bytes]] = []
        self.gone = 0

    async def connect(self):
        async def serve(reader, writer):
            self.heads.append(json.loads(await reader.readline()))
            writer.write(b"login: ")
            buf = bytearray()
            while data := await reader.read(65536):
                buf += data
                for kind, payload in terminal.frames(buf):
                    self.got.append((kind, payload))
                    if payload == b"exit":
                        writer.close()
                        self.gone += 1
                        return
                    if kind == b"d":
                        writer.write(payload)
            self.gone += 1
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        return await asyncio.open_connection(*server.sockets[0].getsockname()[:2])


@pytest.fixture
def far():
    return Login()


@pytest.fixture
def client(engine, session, vault, tmp_path, far):
    add_users(session)
    SettingsService(session).set("terminal.enabled", "on", "test")
    c, _host = make_client(engine, vault, tmp_path, terminal_connect=far.connect, terminal_check=0.05)
    login(c, "claude-admin")
    return c


def ticket(client) -> str:
    return client.post("/admin/terminal/ticket", data={"csrf": csrf(client)}).json()["ticket"]


def ws(client, headers=ORIGIN):
    # the cookies of this client; TestClient does not add them to a WebSocket of another scheme
    cookie = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    return client.websocket_connect("wss://testserver/admin/terminal/ws", headers={"cookie": cookie, **headers})


def hello(s, value) -> None:
    s.send_text(json.dumps({"ticket": value, "rows": 24, "cols": 80}))


def reason(s) -> str:
    with pytest.raises(WebSocketDisconnect) as e:
        while True:
            s.receive_bytes()
    assert e.value.code == 4000
    return e.value.reason


def wait(check) -> None:
    until = time.monotonic() + 5
    while not check():
        assert time.monotonic() < until
        time.sleep(0.02)


def test_window_carries_text_and_size(client, far, session):
    with ws(client) as s:
        hello(s, ticket(client))
        assert s.receive_bytes() == b"login: "
        s.send_text(json.dumps({"d": "claude-пароль"}))
        assert s.receive_bytes().decode() == "claude-пароль"
        s.send_text(json.dumps({"r": [30, 100]}))
        s.send_text("not json")
        s.send_text(json.dumps({"r": [0, 100]}))
        s.send_text(json.dumps({"d": "exit"}))
        assert reason(s) == "ended"
    assert far.heads == [{"host": "127.0.0.1", "rows": 24, "cols": 80}]
    assert [p for k, p in far.got if k == b"r"] == [b"30,100"]
    lines = list(session.scalars(select(Audit).where(Audit.action.like("terminal.%")).order_by(Audit.id)))
    assert [(a.actor, a.action) for a in lines] == [("web:claude-admin", "terminal.open"),
                                                    ("web:claude-admin", "terminal.close")]
    assert json.loads(lines[1].new_value)["reason"] == "ended"
    assert not any("claude-пароль" in str(a.new_value) + str(a.old_value) for a in session.scalars(select(Audit)))


def test_ticket_is_for_one_window_of_one_session(client, far, monkeypatch):
    value = ticket(client)
    with ws(client) as s:
        hello(s, value)
        assert s.receive_bytes() == b"login: "
    with ws(client) as s:
        hello(s, value)
        assert reason(s) == "ticket"
    mine = ticket(client)
    login(client, "claude-admin")  # another session of the same person
    with ws(client) as s:
        hello(s, mine)
        assert reason(s) == "ticket"
    monkeypatch.setattr(pages_terminal, "TICKET_SECONDS", -1)
    with ws(client) as s:
        hello(s, ticket(client))
        assert reason(s) == "ticket"
    with ws(client) as s:
        s.send_text("{}")
        assert reason(s) == "ticket"
    assert len(far.heads) == 1


@pytest.mark.parametrize("headers", [{}, {"origin": "https://evil.example"}, {"origin": "http://testserver"},
                                     {"origin": "null"}, {"origin": "https://testserver.evil.example"},
                                     {"origin": "https://testserver:8443"}])
def test_foreign_page_cannot_connect(client, headers):
    with pytest.raises(WebSocketDisconnect), ws(client, headers):
        pass


@pytest.mark.parametrize("role", ["audit", "helpdesk", "qmanager"])
def test_only_administrators(client, role):
    client.cookies.clear()
    login(client, f"claude-{role}")
    assert client.get("/admin/terminal").status_code == 403
    page = client.get("/dashboard" if role == "qmanager" else "/admin").text
    assert "/admin/terminal" not in page
    assert client.post("/admin/terminal/ticket", data={"csrf": csrf(client)}).status_code == 403
    with pytest.raises(WebSocketDisconnect), ws(client):
        pass


def test_without_a_session(client):
    client.cookies.clear()
    assert client.get("/admin/terminal", follow_redirects=False).status_code == 303
    with pytest.raises(WebSocketDisconnect), ws(client):
        pass


def test_off_by_default(engine, session, vault, tmp_path):
    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    assert "/admin/terminal" not in c.get("/admin").text and "Server console" in c.get("/admin").text
    assert c.get("/admin/terminal").status_code == 403
    assert c.post("/admin/terminal/ticket", data={"csrf": csrf(c)}).json() == {"error": "off"}
    with pytest.raises(WebSocketDisconnect), ws(c):
        pass


def test_page_policy(client):
    r = client.get("/admin/terminal")
    policy = r.headers["content-security-policy"]
    assert "script-src 'self';" in policy and "frame-ancestors 'none'" in policy
    assert "style-src 'self' 'unsafe-inline'" in policy  # xterm.js sets its styles itself
    assert "unsafe-inline" not in client.get("/admin").headers["content-security-policy"]
    assert 'href="/admin/terminal"' in client.get("/admin").text
    for part in ("xterm.js", "addon-fit.js", "terminal.js", "xterm.css"):
        assert part in r.text and client.get(f"/static/xterm/{part}").status_code == 200
    assert "http://" not in r.text and "https://" not in r.text
    assert client.post("/admin/terminal/ticket", data={"csrf": "x"}).status_code == 403


def test_library_files_are_whole():
    """xterm.js holds unusual line separators inside its strings: one careless copy breaks the window."""
    from hashlib import sha256
    from pathlib import Path

    folder = Path(pages_terminal.__file__).parent / "static" / "xterm"
    assert {f: sha256((folder / f).read_bytes()).hexdigest() for f in LIBRARY} == LIBRARY


def test_two_windows_and_no_more(client):
    with ws(client) as a, ws(client) as b:
        for s in (a, b):
            hello(s, ticket(client))
            assert s.receive_bytes() == b"login: "
        with ws(client) as c:
            hello(c, ticket(client))
            assert reason(c) == "busy"
    wait(lambda: client.app.state.terminals.open == 0)
    with ws(client) as s:
        hello(s, ticket(client))
        assert s.receive_bytes() == b"login: "


def test_no_more_than_six_windows_a_minute(client):
    for _ in range(pages_terminal.MAX_OPENINGS):
        with ws(client) as s:
            hello(s, ticket(client))
            assert s.receive_bytes() == b"login: "
        wait(lambda: client.app.state.terminals.open == 0)
    with ws(client) as s:
        hello(s, ticket(client))
        assert reason(s) == "often"


@pytest.mark.parametrize("how", ["signout", "off", "role"])
def test_window_ends_with_the_session_and_the_setting(client, session, far, how):
    from gw.web import auth

    with ws(client) as s:
        hello(s, ticket(client))
        assert s.receive_bytes() == b"login: "
        if how == "signout":
            client.post("/logout", data={"csrf": csrf(client)})
        elif how == "off":
            SettingsService(session).set("terminal.enabled", "off", "test")
        else:
            auth.add_user(session, "claude-admin2", "admin", "claude-Password-2", "test")
            auth.update_user(session, "claude-admin", "test", role="audit")
        assert reason(s) == ("off" if how == "off" else "signout")
    wait(lambda: far.gone == 1)


def test_idle_window_is_closed_typing_keeps_it(client, monkeypatch):
    look = pages_terminal._look
    monkeypatch.setattr(pages_terminal, "_look", lambda *a: (*look(*a)[:2], 2.0))  # wide: a busy machine may stall
    with ws(client) as s:
        hello(s, ticket(client))
        assert s.receive_bytes() == b"login: "
        start = time.monotonic()
        for _ in range(5):
            time.sleep(0.5)
            s.send_text(json.dumps({"d": "x"}))
            assert s.receive_bytes() == b"x"
        assert time.monotonic() - start > 2.4
        assert reason(s) == "idle"


def test_short_absence_of_the_database_keeps_the_window(client, monkeypatch):
    from sqlalchemy.exc import OperationalError

    look, down = pages_terminal._look, []

    def flaky(*a):
        if down:
            raise OperationalError("claude", {}, Exception())
        return look(*a)

    monkeypatch.setattr(pages_terminal, "_look", flaky)
    with ws(client) as s:
        hello(s, ticket(client))
        assert s.receive_bytes() == b"login: "
        down.append(1)
        time.sleep(0.4)
        s.send_text(json.dumps({"d": "x"}))
        assert s.receive_bytes() == b"x"
        client.app.state.web.extra["terminal_patience"] = 0.1
        assert reason(s) == "signout"


def test_close_is_recorded_once_the_database_is_back(client, session, monkeypatch):
    from sqlalchemy.exc import OperationalError

    record, fails = pages_terminal._record, [1, 1]

    def flaky(w, who, action, *a):
        if action == "terminal.close" and fails:
            fails.pop()
            raise OperationalError("claude", {}, Exception())
        record(w, who, action, *a)

    monkeypatch.setattr(pages_terminal, "_record", flaky)
    with ws(client) as s:
        hello(s, ticket(client))
        s.receive_bytes()
        s.send_text(json.dumps({"d": "exit"}))
        assert reason(s) == "ended"
    assert "The session has ended. Open for 0.0 min." in client.get("/audit").text


def test_only_typing_keeps_the_console_session_alive(engine, session):
    from datetime import timedelta

    from gw.db.models import utcnow
    from gw.web import auth

    add_users(session)
    token = auth.new_session(session, "console", "claude-admin", "admin", "en")
    later = utcnow() + timedelta(minutes=40)
    assert auth.find_session(session, token, later, touch=False)
    assert auth.find_session(session, token, later + timedelta(minutes=40), touch=False) is None
    token = auth.new_session(session, "console", "claude-admin", "admin", "en")
    assert auth.find_session(session, token, later)
    assert auth.find_session(session, token, later + timedelta(minutes=40), touch=False)


def test_no_service(engine, session, vault, tmp_path):
    async def refuse():
        raise FileNotFoundError

    add_users(session)
    SettingsService(session).set("terminal.enabled", "on", "test")
    c, _host = make_client(engine, vault, tmp_path, terminal_connect=refuse)
    login(c, "claude-admin")
    with ws(c) as s:
        hello(s, ticket(c))
        assert reason(s) == "service"
    assert c.app.state.terminals.open == 0


# --- the root end ------------------------------------------------------------------------------------------
def test_header_and_frames():
    assert terminal.header(b'{"host":"10.0.0.9","rows":24,"cols":80}\n') == ("10.0.0.9", 24, 80)
    assert terminal.header(b'{"host":"fe80::1%eth0","rows":24,"cols":80}')[0] == "fe80::1"
    for bad in (b"", b"[]", b'{"host":"-f root","rows":24,"cols":80}', b'{"host":"10.0.0.9","rows":0,"cols":80}',
                b'{"host":"10.0.0.9","rows":true,"cols":80}', b'{"host":1,"rows":24,"cols":80}',
                b'{"host":"10.0.0.9","rows":24,"cols":99999}'):
        with pytest.raises(terminal.Bad):
            terminal.header(bad)
    buf = bytearray(terminal.frame(b"d", b"abc") + terminal.frame(b"r", b"1,2") + b"d\0\0")
    assert terminal.frames(buf) == [(b"d", b"abc"), (b"r", b"1,2")] and bytes(buf) == b"d\0\0"
    for bad in (b"x\0\0\0\1a", b"d\xff\xff\xff\xff"):
        with pytest.raises(terminal.Bad):
            terminal.frames(bytearray(bad))


@pytest.mark.skipif(os.name != "posix", reason="pseudo-terminals are POSIX; the lab gate runs the real login")
def test_real_pty(tmp_path, monkeypatch):
    prog = tmp_path / "login"
    prog.write_text('#!/bin/sh\necho "$1 $2"; stty size; read x; echo "got $x"\n')
    prog.chmod(0o755)
    monkeypatch.setattr(terminal, "LOGIN", str(prog))
    a, b = socket.socketpair()
    t = threading.Thread(target=terminal.serve, args=(b,))
    t.start()
    a.sendall(b'{"host":"10.0.0.9","rows":31,"cols":99}\n' + terminal.frame(b"d", b"hi\n"))
    out = b""
    a.settimeout(10)
    while b"got hi" not in out:
        out += a.recv(1000)
    t.join(10)
    assert b"-h 10.0.0.9" in out and not t.is_alive()


@pytest.mark.skipif(os.name != "posix", reason="pseudo-terminals are POSIX; the lab gate runs the real login")
def test_terminal_closed_for_a_moment_and_a_program_left_behind(tmp_path, monkeypatch):
    """login closes its terminal and opens it again; a detached program does not hold the window."""
    prog = tmp_path / "login"
    prog.write_text('#!/bin/sh\nt=$(tty)\nexec <&- >&- 2>&-\nsleep 0.5\nexec <"$t" >"$t" 2>&1\n'
                    'echo again\nread x\n(trap "" HUP; sleep 30) &\n')
    prog.chmod(0o755)
    monkeypatch.setattr(terminal, "LOGIN", str(prog))
    a, b = socket.socketpair()
    t = threading.Thread(target=terminal.serve, args=(b,))
    t.start()
    a.sendall(b'{"host":"10.0.0.9","rows":31,"cols":99}\n')
    a.settimeout(10)
    out = b""
    while b"again" not in out:
        got = a.recv(1000)
        assert got, "closed while login reopened the terminal"
        out += got
    a.sendall(terminal.frame(b"d", b"x\n"))
    t.join(10)
    assert not t.is_alive()
