"""Helpers for console tests: an app with fake host commands, users of every role, sign-in."""

from __future__ import annotations

import html
import re
import subprocess

from fastapi.testclient import TestClient

from gw.web import auth
from gw.web.app import create_app

PASSWORD = "claude-Test-pass-123"
QUEUE_JSON = ('{"queue_name": "deferred", "queue_id": "4ABCDEF123", "arrival_time": 1766200000, '
              '"message_size": 1234, "sender": "a@example.org", "recipients": '
              '[{"address": "u@example.local", "delay_reason": "connection refused"}]}\n')


class FakeHost:
    """Stands for systemctl / journalctl / postqueue; records every argv."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.sent: list[tuple[list[str], bytes]] = []

    def sendmail(self, argv, input=None, **_kw):  # noqa: A002 — mirrors subprocess.run
        self.sent.append((list(argv), input))
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def __call__(self, argv, **_kw):
        self.calls.append(list(argv))
        out = ""
        if argv[0].endswith("systemctl"):
            out = "\n".join("active" for _ in argv[2:])
        elif argv[0].endswith("journalctl"):
            out = "2026-12-20T10:00:00+0300 host postfix/smtpd[1]: claude-test line\n"
        elif argv[0].endswith("postqueue"):
            out = QUEUE_JSON
        return subprocess.CompletedProcess(argv, 0, out, "")


def make_client(engine, vault, tmp_path, **extra) -> tuple[TestClient, FakeHost]:
    host = FakeHost()
    extra.setdefault("sendmail_run", host.sendmail)
    app = create_app(engine, vault=lambda: vault, console=True, data_dir=str(tmp_path / "data"), run=host,
                     **extra)
    return TestClient(app, base_url="https://testserver"), host


def add_users(session) -> None:
    for role in auth.ROLES:
        auth.add_user(session, f"claude-{role}", role, PASSWORD, "test")


def login(client: TestClient, name: str, password: str = PASSWORD, lang: str = "en"):
    return client.post("/login", data={"name": name, "password": password, "lang": lang},
                       follow_redirects=False)


def csrf(client: TestClient, path: str = "/dashboard") -> str:
    page = client.get(path).text
    m = re.search(r'name="csrf" value="([^"]+)"', page)
    assert m, f"no csrf token on {path}"
    return m.group(1)


def rule_form(client: TestClient, rule_id: int) -> dict:
    """The form of a rule as the browser would send it: hidden objects are disabled, so they do not go."""
    page = client.get(f"/rules?id={rule_id}").text
    text = page.split('id="rule-form"')[1].split("</form>")[0]
    out: dict = {}
    for tag in re.findall(r"<input[^>]*>", text):
        if " disabled" in tag or ('type="checkbox"' in tag and " checked" not in tag):
            continue
        name = html.unescape(re.search(r'name="([^"]*)"', tag)[1])
        value = html.unescape(re.search(r'value="([^"]*)"', tag)[1])
        if name.endswith("[]"):
            out.setdefault(name, []).append(value)
        else:
            out[name] = value
    out["direction"] = re.search(r'<option value="(\w+)" selected>', text.split('name="direction"')[1])[1]
    return out


def save_rule(client: TestClient, rule_id: int, add=(), remove=(), **props):
    """Change the open rule and press Save. ``add`` / ``remove``: (block, object); a value of None is not sent."""
    data = rule_form(client, rule_id)
    for field, name in add:
        data.setdefault(f"{field}[]", []).append(name)
    for field, name in remove:
        data[f"{field}[]"].remove(name)
    data.update(props)
    return client.post("/rules", data={k: v for k, v in data.items() if v is not None}, follow_redirects=False)
