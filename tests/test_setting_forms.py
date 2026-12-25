"""Settings in the the other gateway manner: property grid + edit window, grids of entries, lists one per row."""

from __future__ import annotations

from gw.settings import SettingsService
from gw.web import setting_forms as sf


def test_hop_mx_and_routes_round_trip():
    assert sf.split_hop("[10.0.0.5]:2525") == ("10.0.0.5", "2525", False)
    assert sf.split_hop("mx.example.local:25") == ("mx.example.local", "25", True)
    assert sf.join_hop(" 10.0.0.5 ", "") == "[10.0.0.5]" and sf.join_hop("", "25") == ""
    assert sf.join_hop("mx.example.local", "", True) == "mx.example.local"
    assert sf.join_hop("10.0.0.5", "25", True) == "[10.0.0.5]:25"  # an IP is never looked up in MX
    value = "example.local=[10.0.0.5]:25 other.local=mx.example.local"
    notes = '{"example.local": "head office"}'
    rows = sf.rows(sf.ROUTES, value, notes)
    assert rows == [["example.local", "10.0.0.5", "25", "", "head office"], ["other.local", "mx.example.local", "", "1", ""]]
    assert sf.join_rows(sf.ROUTES, rows) == (value, notes)
    assert sf.join_rows("rules.dangerous_extensions", [["exe"], [" js "], [""]]) == ("exe,js", "")
    from gw.settings.validators import next_hop

    assert next_hop("mx.example.local:25") is None and next_hop("10.0.0.5") is not None  # IP: no MX


def test_grid_operations_keep_comments_with_their_entry():
    key = "mail.relay_domains"
    cur, notes = "a.example.local b.example.local", '{"b.example.local": "branch"}'
    assert sf.apply_op(key, cur, {"__op": "add", "c0": "c.example.local", "c1": "new"}, notes) == (
        cur + " c.example.local", '{"b.example.local": "branch", "c.example.local": "new"}')
    assert sf.apply_op(key, cur, {"__op": "remove", "__idx": "0"}, notes) == ("b.example.local", notes)
    assert sf.apply_op(key, cur, {"__op": "remove", "__idx": "1"}, notes) == ("a.example.local", "")
    assert sf.apply_op(key, cur, {"__op": "edit", "__idx": "1", "c0": "x.example.local", "c1": "branch"}, notes) == (
        "a.example.local x.example.local", '{"x.example.local": "branch"}')
    assert sf.apply_op(key, cur, {"__op": "remove", "__idx": "9"}, notes) is None  # no such entry: nothing changes
    assert sf.apply_op(key, cur, {"__op": "add", "c0": " ", "c1": "only a comment"}) is None
    assert sf.apply_op(sf.ROUTES, "", {"__op": "add", "c0": "Example.Local", "c1": "mx.example.local", "c2": "",
                                       "c3": "1", "c4": ""}) == ("example.local=mx.example.local", "")


def test_collect_one_field_list_or_hop_only():
    keys = ["mail.inbound_next_hop", "dnsbl.sites", "mail.hostname"]
    cur = {"dnsbl.sites": "zen.example.org"}.get
    assert sf.collect({"mail.inbound_next_hop.host": "10.0.0.5", "mail.inbound_next_hop.port": "25"}, keys, cur) \
        == {"mail.inbound_next_hop": "[10.0.0.5]:25"}
    assert sf.collect({"mail.inbound_next_hop.host": "mx.example.local", "mail.inbound_next_hop.mx": "1"}, keys, cur) \
        == {"mail.inbound_next_hop": "mx.example.local"}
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
        client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "add", "c0": name,
                               "c1": f"claude note {name[7]}"})
    client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "remove", "__idx": "0"})
    starter.expire_all()
    assert svc.get("mail.relay_domains") == "claude-b.example.local"
    assert svc.get("mail.relay_domains.comments") == '{"claude-b.example.local": "claude note b"}'
    bad = client.post(url, data={"csrf": token, "__key": "mail.relay_domains", "__op": "add", "c0": "not a domain"})
    assert bad.status_code == 400 and "claude-b.example.local" in bad.text
    # the refused entry's window is open again with what was typed (no hidden class), only for that grid
    assert 'class="modal-overlay" data-refused="1" data-dialog="grid-mail.relay_domains"' in bad.text
    assert 'value="not a domain"' in bad.text
    starter.expire_all()
    assert svc.get("mail.relay_domains") == "claude-b.example.local"
    page = client.get(url).text
    assert "data-list-grid" in page and "Создать" in page and "claude note b" in page and "Комментарий" in page
