"""Settings in the the other gateway manner: property grid + edit window, grids of entries, lists one per row."""

from __future__ import annotations

from gw.settings import SettingsService
from gw.web import setting_forms as sf


def test_hop_and_routes_round_trip():
    assert sf.split_hop("[10.0.0.5]:2525") == ("10.0.0.5", "2525")
    assert sf.join_hop(" 10.0.0.5 ", "") == "[10.0.0.5]" and sf.join_hop("", "25") == ""
    value = "example.local=[10.0.0.5]:25 other.local=[mx.example.local]"
    assert sf.rows(sf.ROUTES, value) == [["example.local", "10.0.0.5", "25"], ["other.local", "mx.example.local", ""]]
    assert sf.join_rows(sf.ROUTES, sf.rows(sf.ROUTES, value)) == value
    assert sf.join_rows("rules.dangerous_extensions", [["exe"], [" js "], [""]]) == "exe,js"


def test_grid_operations():
    cur = "a.example.local b.example.local"
    key = "mail.relay_domains"
    assert sf.apply_op(key, cur, {"__op": "add", "c0": "c.example.local"}) == cur + " c.example.local"
    assert sf.apply_op(key, cur, {"__op": "edit", "__idx": "1", "c0": "x.example.local"}) == \
        "a.example.local x.example.local"
    assert sf.apply_op(key, cur, {"__op": "remove", "__idx": "0"}) == "b.example.local"
    assert sf.apply_op(key, cur, {"__op": "remove", "__idx": "9"}) is None  # no such entry: nothing changes
    assert sf.apply_op(key, cur, {"__op": "add", "c0": " "}) is None
    assert sf.apply_op(sf.ROUTES, "", {"__op": "add", "c0": "Example.Local", "c1": "10.0.0.5", "c2": ""}) == \
        "example.local=[10.0.0.5]"


def test_collect_one_field_list_or_hop_only():
    keys = ["mail.inbound_next_hop", "dnsbl.sites", "mail.hostname"]
    cur = {"dnsbl.sites": "zen.example.org"}.get
    assert sf.collect({"mail.inbound_next_hop.host": "10.0.0.5", "mail.inbound_next_hop.port": "25"}, keys, cur) \
        == {"mail.inbound_next_hop": "[10.0.0.5]:25"}
    assert sf.collect({"__key": "dnsbl.sites", "dnsbl.sites[]": ["a.example.org", "b.example.org*2"]}, keys, cur) \
        == {"dnsbl.sites": "a.example.org b.example.org*2"}
    assert sf.collect({"__key": "dnsbl.sites"}, keys, cur) == {"dnsbl.sites": ""}  # every row removed
    assert sf.collect({"mail.hostname": "gw.example.local"}, keys, cur) == {"mail.hostname": "gw.example.local"}


def test_console_property_grid_and_entry_grid(engine, starter, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client

    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin", lang="ru")
    page = client.get("/config/mailproxy?tab=options").text
    assert "data-props" in page and 'data-dialog="mail.hostname"' in page and "Изменить" in page
    token = csrf(client, "/config/mailproxy?tab=relaying")
    r = client.post("/config/mailproxy?tab=relaying", data={"csrf": token, "mail.inbound_next_hop.host": "10.0.0.5",
                                                            "mail.inbound_next_hop.port": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    svc = SettingsService(starter)
    starter.expire_all()
    assert svc.get("mail.inbound_next_hop") == "[10.0.0.5]" and svc.get("mail.outbound_next_hop") == ""
    url = "/config/mailproxy?tab=domains"
    for name in ("claude-a.example.local", "claude-b.example.local"):
        client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "add", "c0": name})
    client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "remove", "__idx": "0"})
    starter.expire_all()
    assert svc.get("mail.relay_domains") == "claude-b.example.local"
    bad = client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "add", "c0": "not a domain"})
    assert bad.status_code == 400 and "claude-b.example.local" in bad.text
    starter.expire_all()
    assert svc.get("mail.relay_domains") == "claude-b.example.local"
    page = client.get(url).text
    assert "data-list-grid" in page and "Создать" in page and "claude-b.example.local" in page
