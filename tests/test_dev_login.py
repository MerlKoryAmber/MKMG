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


def test_on_buttons_banner_sign_in_and_audit(engine, starter, vault, tmp_path):
    from console_support import add_users, make_client

    add_users(starter)
    auth.update_user(starter, "claude-audit", "test", enabled=False)
    client, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    page = client.get("/login?lang=ru").text
    assert "dev-banner" in page and "Войти как" in page and "claude-admin" in page
    assert "claude-audit" not in page  # a disabled account gets no button
    r = client.post("/login/dev", data={"name": "claude-admin", "lang": "ru"}, follow_redirects=False)
    assert r.status_code == 303
    dash = client.get("/dashboard")
    assert dash.status_code == 200 and "dev-banner" in dash.text and "claude-admin" in dash.text
    assert starter.scalars(select(Audit).where(Audit.action == "login.dev")).first().object == "claude-admin"
    # unknown or disabled: no session
    fresh, _ = make_client(engine, vault, tmp_path, dev_passwordless=True)
    for name in ("claude-nobody", "claude-audit"):
        r = fresh.post("/login/dev", data={"name": name}, follow_redirects=False)
        assert r.headers["location"] == "/login"
    assert fresh.get("/dashboard", follow_redirects=False).status_code in (302, 303)
