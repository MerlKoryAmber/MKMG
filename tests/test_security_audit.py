"""Fixes after the security audit of 25.12.2026."""

import pytest
from fastapi.testclient import TestClient

from console_support import make_client
from gw.mail.postfix import MailSettings, render_main
from gw.settings import SettingsService
from gw.web.app import create_app


@pytest.fixture()
def console_client(engine, vault, tmp_path):
    return make_client(engine, vault, tmp_path)[0]


def test_a_lone_newline_does_not_end_a_message(session):
    main = render_main(MailSettings.from_service(SettingsService(session)), "mx.example.local")
    assert "smtpd_forbid_bare_newline = normalize\n" in main
    assert "smtpd_forbid_bare_newline_exclusions = \n" in main  # the outbound port too


@pytest.mark.parametrize("path", ["/login", "/portal/login"])
@pytest.mark.parametrize("headers, ok", [
    ({"Sec-Fetch-Site": "cross-site"}, False),
    ({"Sec-Fetch-Site": "same-site"}, False),
    ({"Origin": "https://evil.example"}, False),
    ({"Origin": "null"}, False),
    ({"Origin": "http://["}, False),
    ({"Origin": "https://mx.example.local:8006", "Host": "mx.example.local:8006"}, True),
    ({"Origin": "https://mx.example.local:8007", "Host": "mx.example.local:8006"}, False),
    ({"Sec-Fetch-Site": "same-origin", "Origin": "https://behind-a-proxy.example"}, True),
    ({"Origin": "http://testserver"}, True),
    ({}, True),
])
def test_only_our_own_page_signs_in(console_client, path, headers, ok):
    r = console_client.post(path, data={"name": "nobody", "password": "wrong"}, headers=headers,
                            follow_redirects=False)
    assert (r.status_code != 403) is ok


def test_the_pages_of_the_links_have_the_same_headers(engine):
    r = TestClient(create_app(engine)).get("/health")
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "same-origin"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.json()["version"]


def test_a_refused_sign_in_speaks_the_language_of_the_page(console_client):
    r = console_client.post("/login?lang=ru", headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403 and "Форма устарела" in r.text


def test_the_console_does_not_tell_its_version(console_client):
    assert "version" not in console_client.get("/health").json()
