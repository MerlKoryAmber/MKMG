"""Mail Proxy → DNSBL: a table of lists (zone, return codes, weight, comment) and a catalogue of open lists."""

from __future__ import annotations

import re

from gw.mail import dnsbl_catalog, postfix
from gw.settings import SettingsService
from gw.settings import validators as v
from gw.web import setting_forms as sf

ZEN = "zen.spamhaus.org=127.0.0.[2..11]*3"


def test_entries_round_trip_and_validation():
    value = f"{ZEN} list.dnswl.org=127.0.[0..255].[2..3]*-2 bl.spamcop.net"
    rows = sf.rows(sf.DNSBL, value, '{"zen.spamhaus.org=127.0.0.[2..11]": "main list"}')
    assert rows[0] == ["zen.spamhaus.org", "127.0.0.[2..11]", "3", "main list"]
    assert rows[2] == ["bl.spamcop.net", "", "1", ""]
    joined, notes = sf.join_rows(sf.DNSBL, rows)
    assert joined == value and "main list" in notes
    assert v.dnsbl_sites(value) is None
    for bad in ("a.example.org*50", "a.example.org a.example.org*2", "not a zone", "x.example.org=abc",
                "x.example.org;reject"):
        assert v.dnsbl_sites(bad) is not None, bad


def test_catalogue_entries_are_valid_and_nothing_is_on_by_default(session):
    for k in dnsbl_catalog.CATALOG:
        entry = sf.join_rows(sf.DNSBL, [[k.zone, k.codes, str(k.weight), ""]])[0]
        assert v.dnsbl_sites(entry) is None, entry
    assert not {"dnsbl.sorbs.net", "ix.dnsbl.manitu.net"} & {k.zone for k in dnsbl_catalog.CATALOG}
    svc = SettingsService(session)
    assert svc.get("dnsbl.sites") == ""
    main = postfix.render(postfix.MailSettings.from_service(svc), "gw.example.local")["main.cf"]
    assert "postscreen_dnsbl_sites = \n" in main
    svc.set("dnsbl.sites", ZEN, "test")
    svc.set("dnsbl.threshold", 3, "test")
    main = postfix.render(postfix.MailSettings.from_service(svc), "gw.example.local")["main.cf"]
    assert f"postscreen_dnsbl_sites = {ZEN}\n" in main and "postscreen_dnsbl_threshold = 3\n" in main


def test_console_adds_from_the_catalogue(engine, starter, vault, tmp_path):
    from console_support import add_users, login, make_client

    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/config/mailproxy?tab=dnsbl")
    assert page.status_code == 200 and "Known open lists" in page.text and "zen.spamhaus.org" in page.text
    form = re.search(r'<form method="post" action="([^"]+)">\s*<input[^>]*name="csrf" value="([^"]+)"[^<]*'
                     r'(?:<input[^>]*>\s*)*?<input type="hidden" name="c0" value="zen.spamhaus.org">', page.text)
    assert form, "catalogue row form with its own CSRF token"
    data = {"csrf": form.group(2), "__key": "dnsbl.sites", "__op": "add", "__idx": "",
            "c0": "zen.spamhaus.org", "c1": "127.0.0.[2..11]", "c2": "3", "c3": ""}
    r = client.post(form.group(1).replace("&amp;", "&"), data=data, follow_redirects=False)
    assert r.status_code == 303
    starter.expire_all()
    assert SettingsService(starter).get("dnsbl.sites") == ZEN
    page = client.get("/config/mailproxy?tab=dnsbl").text
    assert 'name="c0" value="zen.spamhaus.org"' not in page  # no longer offered
    assert "dnsbl.sites" not in client.get("/config/mailproxy?tab=options").text  # moved to its own tab
