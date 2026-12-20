"""Lab mode: console sign-in without a password (install.sh --dev-passwordless on), as in MK FW."""

from __future__ import annotations

from sqlalchemy import select

from gw import config
from gw.db.models import Audit
from gw.web import auth


def test_flag_comes_only_from_the_bootstrap_file():
    assert config.load({}).dev_passwordless is False
    assert config.load({"MKMG_DEV_PASSWORDLESS": "on"}).dev_passwordless is True
    assert config.load({"MKMG_DEV_PASSWORDLESS": "yes"}).dev_passwordless is False


def test_off_by_default_no_buttons_and_no_endpoint(engine, starter, vault, tmp_path):
    from console_support import add_users, make_client

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path)
    page = client.get("/login").text
    assert "/login/dev" not in page and "dev-banner" not in page
    r = client.post("/login/dev", data={"name": "claude-admin"}, follow_redirects=False)
    assert r.status_code == 404 and "mkmg_session" not in r.cookies
    assert client.get("/login/dev", follow_redirects=False).status_code == 404


def test_on_buttons_banner_sign_in_and_audit(engine, starter, vault, tmp_path):
    from console_support import add_users, make_client

    add_users(starter)
    auth.update_user(starter, "claude-audit", "test", enabled=False)
    client, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    page = client.get("/login?lang=ru&out=1").text
    assert "dev-banner" in page and "Войти как" in page and "claude-admin" in page
    assert "claude-audit" not in page  # a disabled account gets no button
    r = client.post("/login/dev", data={"name": "claude-admin", "lang": "ru"}, follow_redirects=False)
    assert r.status_code == 303
    dash = client.get("/dashboard")
    assert dash.status_code == 200 and "dev-banner" in dash.text and "claude-admin" in dash.text
    assert starter.scalars(select(Audit).where(Audit.action == "login.dev")).first().object == "claude-admin"
    log = client.get("/audit").text
    assert "Вход без пароля (режим разработки)" in log and "login:claude-admin" not in log
    # unknown or disabled: no session
    fresh, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    for name in ("claude-nobody", "claude-audit"):
        r = fresh.post("/login/dev", data={"name": name}, follow_redirects=False)
        assert r.headers["location"] == "/login?out=1"
    assert fresh.get("/dashboard", follow_redirects=False).status_code in (302, 303)


def test_portal_untouched_role_kept_buttons_after_typo(engine, starter, vault, tmp_path):
    from console_support import add_users, login, make_client

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    portal = client.get("/portal/login").text
    assert "dev-banner" not in portal and "/login/dev" not in portal
    wrong = login(client, "claude-admin", "claude-wrong-password")
    assert wrong.status_code == 401 and "/login/dev" in wrong.text  # the buttons stay after a typo
    assert client.get("/login/dev", follow_redirects=False).headers["location"] == "/login?out=1"
    r = client.post("/login/dev", data={"name": "claude-qmanager"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/config/users", follow_redirects=False).status_code == 403  # the account's own role
    assert "dev-banner" in client.get(r.headers["location"]).text
    audit = client.get("/audit")
    assert audit.status_code == 403  # a quarantine manager does not read the audit


def test_lab_mode_opens_the_console_without_any_sign_in_page(engine, starter, vault, tmp_path):
    from console_support import add_users, csrf, make_client

    add_users(starter)
    client, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    r = client.get("/dashboard", follow_redirects=True)  # no session → /login → straight in as an admin
    assert r.status_code == 200 and str(r.url).endswith("/dashboard") and "claude-admin" in r.text
    assert "dev-banner" in r.text
    token = csrf(client)
    out = client.post("/logout", data={"csrf": token}, follow_redirects=False)
    assert out.headers["location"] == "/login?out=1"  # after sign-out: choose an account, not an instant sign-in
    page = client.get("/login?out=1").text
    assert page.count('class="login-box"') == 1 and "/login/dev" in page  # one box, the buttons inside it
    off, _ = make_client(engine, vault, tmp_path)
    assert off.get("/login", follow_redirects=False).status_code == 200  # mode off: the sign-in page as before
